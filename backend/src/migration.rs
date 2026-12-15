//! Cross-realm source transfer and checkpointed migration of open cases.
//! Imported source can only enter the receiving authority as a new draft.
use crate::common::*;
use crate::{assurance, cases, designer, dispatch};

pub fn init(state: &mut V, _user: &V, _options: &V) -> Result<()> {
    state["migrations"] = json!({"batches":[],"imports":[]});
    Ok(())
}

fn source(state: &V, process: &str) -> Result<V> {
    let d = &state["designer"];
    let definition = find(&d["definitions"], "object", process)
        .filter(|_| process != "process-change" && !process.is_empty())
        .ok_or_else(|| err(422, "Select a published business process."))?;
    let release = arr(&d["releases"])
        .iter()
        .rev()
        .find(|r| r["process"] == process)
        .unwrap_or(&V::Null);
    let level = find(&d["drafts"], "id", text(&release["draftId"]))
        .and_then(|v| v["level"].as_str())
        .unwrap_or("standard");
    Ok(
        json!({"definition":designer::compile(definition)?,"packet":release["packet"],
        "firstParty":release["firstParty"]==true,"level":level,"suite":"ML-DSA-65"}),
    )
}

pub fn export_command(state: &V, process: &str) -> Result<V> {
    Ok(merge(
        &source(state, process)?,
        &json!({"type":"migration.export","profile":"web5.definition/1"}),
    ))
}

pub fn inspect(file: &V, pin: &str, realm: &str) -> Result<V> {
    let key = &file["publicKey"];
    let event = &file["event"];
    require(
        hash(key) == pin && key == &public_jwk(key) && valid_ml_dsa(key),
        "Expected the independently trusted signing key.",
    )?;
    let body = &event["body"];
    let cmd = &body["command"];
    require(
        !realm.is_empty()
            && body["realm"] == realm
            && cmd["profile"] == "web5.definition/1"
            && cmd["suite"] == "ML-DSA-65"
            && cmd["type"] == "migration.export",
        "Unexpected realm or package suite.",
    )?;
    require(
        body["signingKid"].is_null() || body["signingKid"] == pin,
        "Signing key does not match the exporting authority.",
    )?;
    require(
        event["digest"] == hash(body)
            && verify_ml_dsa(key, canonical(body).as_bytes(), text(&event["signature"])),
        "Package signature failed.",
    )?;
    let request = json!(["web5.command.v1","/api/org/command",{
        "realm":realm,"head":body["previous"],"id":body["id"],"cmd":cmd}]);
    let proof = &body["proof"];
    require(
        proof["userId"] == body["actor"]
            && proof["type"] == "web5.approve.v1"
            && proof["digest"] == hash(&request)
            && crate::auth::verify_device_receipt(proof).is_ok(),
        "Package approval does not match the exported source.",
    )?;
    require(
        matches!(
            text(&cmd["level"]),
            "standard" | "enhanced" | "high" | "formal"
        ) && designer::compile(&cmd["definition"])? == cmd["definition"]
            && cmd["definition"]["object"] != "process-change",
        "Unsupported definition, assurance level or process.",
    )?;
    Ok(cmd.clone())
}

fn row(item: &V, target: &V, time: &str) -> Result<V> {
    let current = cases::project(item, time)?;
    let mut retained = Vec::new();
    if item["definition"]["objective"] == target["objective"] {
        // Compiler order puts prerequisites first. A changed prerequisite
        // withdraws every dependent observation even if its own rule matches.
        for step in arr(&target["actions"]) {
            let id = text(&step["id"]);
            if !current["facts"][id].is_null()
                && find(&item["definition"]["actions"], "id", id) == Some(step)
                && arr(&step["requires"]).iter().all(|r| retained.contains(r))
            {
                retained.push(step["id"].clone());
            }
        }
    }
    let mut invalidated: Vec<&str> = item["facts"]
        .as_object()
        .ok_or_else(|| err(422, "Case facts missing."))?
        .keys()
        .map(String::as_str)
        .filter(|id| !retained.iter().any(|r| r == *id))
        .collect();
    invalidated.sort_unstable();
    let blocked = if item["lock"] != hash(&item["definition"]) {
        Some("Invalid source lock")
    } else if current["status"] != "open"
        || ["denial", "returned", "appeal"]
            .iter()
            .any(|k| !current[*k].is_null())
    {
        Some("Disposition or correction requires review")
    } else if arr(&current["effects"])
        .iter()
        .any(|e| e["status"] != "cancelled")
    {
        Some("Prior effects require reconciliation outside migration")
    } else if retained.len() == arr(&target["actions"]).len() {
        Some("Migration cannot complete a case")
    } else {
        None
    };
    Ok(
        json!({"id":item["id"],"revision":item["revision"],"lock":item["lock"],"input":hash(item),
        "retained":retained,"invalidated":invalidated,"blocked":blocked}),
    )
}

fn commitments(state: &V) -> V {
    let orders = arr(&state["resources"]["orders"])
        .iter()
        .filter(|o| num(&o["held"]) > 0 || matches!(text(&o["status"]), "dispatched" | "uncertain"))
        .map(|o| json!({"id":o["id"],"amount":o["held"],"status":o["status"]}))
        .collect::<Vec<_>>();
    let missions = arr(&state["work"]["missions"])
        .iter()
        .filter(|m| num(&m["reserved"]) > 0)
        .map(|m| json!({"id":m["id"],"amount":m["reserved"]}))
        .collect::<Vec<_>>();
    json!({"orders":orders,"missions":missions})
}

pub fn preview(state: &V, process: &str, time: &str) -> Result<V> {
    let release = source(state, process)?;
    let target = hash(&release["definition"]);
    let rows = arr(&state["cases"]["items"])
        .iter()
        .filter(|c| c["definition"]["object"] == process && c["lock"] != target)
        .map(|c| row(c, &release["definition"], time))
        .collect::<Result<Vec<V>>>()?;
    Ok(
        json!({"process":process,"target":target,"release":hash(&release),"commitments":commitments(state),"rows":rows}),
    )
}

fn role(actor: &V, name: &str) -> Result<()> {
    require(
        actor["kind"] == "person"
            && !text(&actor["controller"]).is_empty()
            && has(&actor["roles"], name),
        &format!("Requires a human {name}."),
    )
}

pub fn apply(state: &mut V, cmd: &V, ctx: &V) -> Result<bool> {
    let op = text(&cmd["type"]);
    if !op.starts_with("migration.") {
        return Ok(false);
    }
    let actor = &ctx["actor"];
    let time = text(&ctx["now"]);
    let id = &ctx["id"];
    require(
        state["migrations"].is_object(),
        "Migrations unavailable in this workspace.",
    )?;
    match op {
        "migration.export" => {
            role(actor, "publisher")?;
            require(
                cmd["firstParty"] != true,
                "First-party notes cannot cross organizational boundaries.",
            )?;
            require(
                cmd == &export_command(state, text(&cmd["definition"]["object"]))?,
                "Package changed. Export the active release again.",
            )?;
        }
        "migration.import" => {
            role(actor, "designer")?;
            let src = inspect(&cmd["file"], text(&cmd["pin"]), text(&cmd["sourceRealm"]))?;
            let definition = &src["definition"];
            let process = text(&definition["object"]);
            dispatch::validate_definition(state, definition)?;
            require(
                src["firstParty"] != true
                    && !arr(&state["designer"]["drafts"])
                        .iter()
                        .any(|d| d["process"] == process && d["firstParty"] == true),
                "First-party notes cannot cross organizational boundaries.",
            )?;
            let digest = text(&cmd["file"]["event"]["digest"]);
            require(
                find(&state["migrations"]["imports"], "digest", digest).is_none(),
                "Source package already imported.",
            )?;
            let draft = json!({"type":"design.draft","draftId":cmd["draftId"],"definition":definition,
                "process":process,"name":format!("Imported {process}"),"level":src["level"],
                "reason":format!("Review signed source {digest}")});
            designer::apply(&mut state["designer"], &draft, ctx)?;
            push(
                &mut state["migrations"]["imports"],
                json!({"digest":digest,"draftId":cmd["draftId"],
                "pin":cmd["pin"],"sourceRealm":cmd["sourceRealm"]}),
            );
        }
        "migration.plan" => {
            role(actor, "designer")?;
            let plan = preview(state, text(&cmd["process"]), time)?;
            require(
                arr(&plan["rows"]).iter().any(|r| r["blocked"].is_null())
                    && cmd["preview"] == hash(&plan),
                "Review an up-to-date preview with at least one eligible row.",
            )?;
            let packet = json!({"id":id,"author":actor["id"],"controller":actor["controller"],"at":time,"policy":ctx["policy"],"plan":plan});
            let batch = merge(
                &packet,
                &json!({"digest":hash(&packet),"status":"proposed","checkpoint":0,"results":[]}),
            );
            state["migrations"]["batches"]
                .as_array_mut()
                .ok_or_else(|| err(422, "Missing batches."))?
                .insert(0, batch);
        }
        _ => advance(state, cmd, ctx)?,
    }
    Ok(true)
}

fn advance(state: &mut V, cmd: &V, ctx: &V) -> Result<()> {
    let actor = &ctx["actor"];
    let time = text(&ctx["now"]);
    let id = &ctx["id"];
    let batches = &state["migrations"]["batches"];
    let i = arr(batches)
        .iter()
        .position(|b| {
            b["id"] == cmd["batch"]
                && b["digest"] == cmd["digest"]
                && matches!(text(&b["status"]), "proposed" | "running")
        })
        .ok_or_else(|| err(422, "Unknown, stale or closed batch."))?;
    let batch = &batches[i];
    if cmd["type"] == "migration.stop" {
        role(actor, "publisher")?;
        let b = &mut state["migrations"]["batches"][i];
        b["status"] = json!("stopped");
        b["stop"] = json!({"actor":actor["id"],"now":time});
        return Ok(());
    }
    let plan = &batch["plan"];
    let process = text(&plan["process"]);
    assurance::guard(state, &json!({"type":"case.open","process":process}), ctx)?;
    let release = source(state, process)?;
    require(
        hash(&release) == plan["release"] && ctx["policy"] == batch["policy"],
        "Release or authority changed. Replan remaining cases.",
    )?;
    let author = find(&ctx["actors"], "id", text(&batch["author"])).unwrap_or(&V::Null);
    role(author, "designer")?;
    require(
        author["controller"] == batch["controller"],
        "Author control changed.",
    )?;
    role(actor, "publisher")?;
    require(
        actor["controller"] != author["controller"],
        "An independent publisher must approve the migration.",
    )?;
    if cmd["type"] == "migration.approve" {
        require(
            batch["status"] == "proposed" && preview(state, process, time)? == *plan,
            "Preview changed. Prepare another plan.",
        )?;
        let b = &mut state["migrations"]["batches"][i];
        b["approval"] =
            json!({"actor":actor["id"],"controller":actor["controller"],"now":time,"id":id});
        b["status"] = json!("running");
        return Ok(());
    }
    require(
        cmd["type"] == "migration.next"
            && batch["status"] == "running"
            && batch["checkpoint"] == cmd["checkpoint"],
        "Stale checkpoint or missing approval.",
    )?;
    require(
        actor["id"] == batch["approval"]["actor"]
            && actor["controller"] == batch["approval"]["controller"],
        "Only the approving publisher can advance this batch.",
    )?;
    require(
        commitments(state) == plan["commitments"],
        "Outstanding reservations changed. Replan the remaining cases.",
    )?;
    let checkpoint = num(&batch["checkpoint"]) as usize;
    let r = arr(&plan["rows"])
        .get(checkpoint)
        .ok_or_else(|| err(422, "Invalid checkpoint."))?;
    let mut result =
        json!({"id":r["id"],"at":time,"command":id,"status":"skipped","reason":r["blocked"]});
    let pos = arr(&state["cases"]["items"])
        .iter()
        .position(|item| item["id"] == r["id"]);
    if let Some(j) = pos
        && row(&state["cases"]["items"][j], &release["definition"], time)? == *r
    {
        if result["reason"].is_null() {
            let item = &state["cases"]["items"][j];
            require(
                (item["assurance"] == "first-party") == release["firstParty"],
                "Assurance mode changed.",
            )?;
            dispatch::validate_definition(state, &release["definition"])?;
            let revision = num(&item["revision"]) + 1;
            let support = arr(&r["retained"])
                .iter()
                .map(|k| item["facts"][text(k)]["id"].clone())
                .collect::<Vec<_>>();
            let event = json!({"id":id,"type":"case.migrate","action":"migrate","actor":actor["id"],
                "controller":actor["controller"],"caseId":r["id"],"evidence":batch["digest"],"revision":revision,
                "at":time,"outcome":"migrated","support":support,"invalidated":r["invalidated"],"from":r["lock"],"to":plan["target"]});
            let mut next = item.clone();
            next["definition"] = release["definition"].clone();
            next["lock"] = plan["target"].clone();
            for k in arr(&r["invalidated"]) {
                if let Some(facts) = next["facts"].as_object_mut() {
                    facts.remove(text(k));
                }
            }
            next["updatedAt"] = json!(time);
            next["revision"] = json!(revision);
            push(&mut next["history"], event);
            next["status"] = json!("open");
            state["cases"]["items"][j] = next;
            result["status"] = json!("migrated");
        }
    } else {
        result["reason"] = json!("Source case changed. Replan.")
    }
    let b = &mut state["migrations"]["batches"][i];
    push(&mut b["results"], result);
    b["checkpoint"] = json!(checkpoint + 1);
    if checkpoint + 1 == arr(&b["plan"]["rows"]).len() {
        b["status"] = json!("finished")
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const AT: &str = "2026-12-15T00:00:00.000Z";
    fn setup() -> Result<V> {
        let d = designer::compile(
            &json!({"profile":"process/1","object":"translation","objective":"Publish a reviewed translation","actions":[
            {"id":"draft","kind":"person","role":"member","requires":[],"independentOf":[],"evidence":["memo"]},
            {"id":"check","kind":"person","role":"member","requires":["draft"],"independentOf":[],"evidence":["memo"]},
            {"id":"accept","kind":"person","role":"member","requires":["check"],"independentOf":[],"evidence":["memo"]}]}),
        )?;
        let mut next = d.clone();
        next["actions"][1]["evidence"] = json!(["review"]);
        let item = json!({"id":"a","definition":d,"lock":hash(&d),"history":[],"revision":3,"status":"open","effects":[],
            "facts":{"draft":{"id":"a1","action":"draft","support":[]},"check":{"id":"a2","action":"check","support":["a1"]}}});
        let mut other = item.clone();
        other["id"] = json!("b");
        let mut s = json!({"designer":{"definitions":[next],"releases":[],"drafts":[]},"cases":{"items":[item,other]},
            "resources":{"orders":[{"id":"order","held":500,"status":"held"}]},"work":{"missions":[{"id":"m","reserved":50}]}});
        init(&mut s, &V::Null, &V::Null)?;
        Ok(s)
    }
    fn ctx(id: &str, index: usize) -> V {
        let actors = json!([{"id":"designer","controller":"first","roles":["designer","publisher"],"kind":"person"},
            {"id":"publisher","controller":"second","roles":["publisher"],"kind":"person"}]);
        json!({"actor":actors[index],"actors":actors,"id":id,"now":AT,"policy":"constitution"})
    }
    #[test]
    fn batch_checkpoint_preserves_reserves_and_skips_stale_rows() -> Result<()> {
        let mut s = setup()?;
        let plan = preview(&s, "translation", AT)?;
        // Independent reference evaluator digests. Both the proposed mapping
        // and the state after one signed step must replay across implementations.
        assert_eq!(
            hash(&plan),
            "sha256:c3f6c384b003de086376b2eba92d88098dde1cdf7f024a1e454b0ca8d8147996"
        );
        assert_eq!(plan["rows"][0]["retained"], json!(["draft"]));
        assert_eq!(plan["rows"][0]["invalidated"], json!(["check"]));
        apply(
            &mut s,
            &json!({"type":"migration.plan","process":"translation","preview":hash(&plan)}),
            &ctx("plan", 0),
        )?;
        let mut cmd = json!({"type":"migration.approve","batch":"plan","digest":s["migrations"]["batches"][0]["digest"]});
        assert!(apply(&mut s, &cmd, &ctx("self", 0)).is_err());
        apply(&mut s, &cmd, &ctx("approve", 1))?;
        cmd["type"] = json!("migration.next");
        cmd["checkpoint"] = json!(0);
        apply(&mut s, &cmd, &ctx("first", 1))?;
        assert_eq!(
            hash(&s),
            "sha256:e5b4c0dad4025be44fc0aa9ffa9da51f342134d29c344592c88797cfa1219fc3"
        );
        assert_eq!(s["cases"]["items"][0]["lock"], plan["target"]);
        assert!(s["cases"]["items"][0]["facts"].get("check").is_none());
        assert!(apply(&mut s, &cmd, &ctx("stale", 1)).is_err());
        cmd["checkpoint"] = json!(1);
        s["resources"]["orders"][0]["held"] = json!(100);
        assert!(apply(&mut s, &cmd, &ctx("changed", 1)).is_err());
        s["resources"]["orders"][0]["held"] = json!(500);
        s["cases"]["items"][1]["revision"] = json!(4);
        apply(&mut s, &cmd, &ctx("second", 1))?;
        let batch = &s["migrations"]["batches"][0];
        assert_eq!(batch["results"][1]["status"], "skipped");
        assert_eq!(batch["status"], "finished");
        assert_eq!(commitments(&s), plan["commitments"]);
        Ok(())
    }

    #[test]
    fn pin_origin_command_and_signature_must_all_match() -> Result<()> {
        let s = setup()?;
        let command = export_command(&s, "translation")?;
        let secret = gen_jwk();
        let key = public_jwk(&secret);
        let pin = hash(&key);
        let request = json!(["web5.command.v1","/api/org/command",{"realm":"source","head":"old","id":"export","cmd":command}]);
        let actor = token(32);
        let proof = crate::auth::tests::signed_approval(&actor, &hash(&request));
        let mut body = json!({"command":command,"realm":"source","previous":"old","id":"export","actor":actor,"signingKid":pin,"proof":proof});
        let sign = |b: &V| -> Result<V> {
            let signature = sign_ml_dsa(&secret, canonical(b).as_bytes())?;
            Ok(json!({"publicKey":key,"event":{"body":b,"digest":hash(b),"signature":signature}}))
        };
        let mut package = sign(&body)?;
        assert_eq!(inspect(&package, &pin, "source")?, command);
        assert!(inspect(&package, &pin, "other").is_err());
        assert!(inspect(&package, "bad", "source").is_err());
        package["event"]["body"]["command"]["level"] = json!("formal");
        assert!(inspect(&package, &pin, "source").is_err());
        // Even the pinned service cannot strip the device signature.
        let mut stripped = body.clone();
        stripped["proof"]["deviceSignature"] = V::Null;
        assert!(inspect(&sign(&stripped)?, &pin, "source").is_err());
        let mut unknown_suite = body.clone();
        unknown_suite["command"]["suite"] = json!("unsupported");
        assert!(inspect(&sign(&unknown_suite)?, &pin, "source").is_err());
        body["proof"]["digest"] = json!("swapped");
        assert!(inspect(&sign(&body)?, &pin, "source").is_err());
        Ok(())
    }
}
