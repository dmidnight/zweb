//! Signed live state machine. The journal authenticates commands, obtains
//! custody signatures outside the write lock, then witnesses the sealed book.
use crate::{cases, common::*, designer, extensions, formation, governance, work};
use std::collections::HashSet;

pub fn allowed_roles() -> V {
    json!([
        "member",
        "designer",
        "board",
        "reviewer",
        "publisher",
        "steward",
        "applicant",
        "officer",
        "examiner",
        "analyst",
        "developer",
        "auditor",
        "appeals",
        "reconciler",
        "buyer",
        "director",
        "registrar",
        "runner",
        "custodian",
        "oracle"
    ])
}

fn validate(v: &V, depth: usize) -> Result<()> {
    require(depth <= 32, "Input nested too deeply.")?;
    if let Some(fields) = v.as_object() {
        for (key, item) in fields {
            require(
                !matches!(key.as_str(), "constructor" | "prototype" | "__proto__"),
                "Reserved key.",
            )?;
            validate(item, depth + 1)?;
        }
    }
    for item in arr(v) {
        validate(item, depth + 1)?
    }
    Ok(())
}
fn participant(user: &V, roles: &V) -> Result<V> {
    require(
        !text(&user["id"]).is_empty() && !text(&user["name"]).trim().is_empty(),
        "Unknown member.",
    )?;
    Ok(
        json!({"id":user["id"],"name":user["name"],"kind":"person","roles":roles,"controller":user["id"]}),
    )
}

fn start(realm: &str, user: &V, time: &str, options: &V) -> Result<V> {
    let name = text(&options["name"]);
    require(
        name.trim().encode_utf16().count() >= 3 && name.encode_utf16().count() <= 90,
        "Name must have 3–90 characters.",
    )?;
    let mut roles = json!(["owner"]);
    for role in arr(&allowed_roles()) {
        if !matches!(text(role), "director" | "runner" | "custodian" | "oracle") {
            push(&mut roles, role.clone())
        }
    }
    let founder = participant(user, &roles)?;
    let mut g = governance::initial(
        &json!([founder]),
        &json!({"name":name.trim(),"formed":true,"nonce":realm,"now":time}),
    )?;
    g["formation"]["consents"] = json!([{"actor":user["id"],"at":time}]);
    g["history"] = json!([{"actor":user["id"],"version":1,"at":time,"charter":g["charter"],"digest":g["formation"]["digest"]}]);
    let procedure: V = serde_json::from_str(include_str!("../../examples/process-change.json"))
        .expect("embedded process definition");
    let mut state = json!({"mode":"live","live":true,"now":time,"invitations":[],"governance":g,"cases":cases::initial(),"designer":designer::initial(&json!([procedure])),"work":{"missions":[]}});
    if options["version"] == 2 {
        if !options["formation"].is_null() {
            state["governance"] =
                formation::joint_governance(&options["formation"], realm, name, user, time)?;
        }
        state["governance"]["requireHealth"] = json!(true);
        extensions::init(
            &mut state,
            user,
            &merge(options, &json!({"realm":realm,"now":time})),
        )?;
    }
    Ok(state)
}
fn protected(roles: &V) -> bool {
    arr(roles).iter().any(|r| {
        matches!(
            text(r),
            "board" | "executive" | "publisher" | "director" | "steward" | "registrar" | "owner"
        )
    })
}
fn owner(g: &V, id: &str) -> bool {
    find(&g["actors"], "id", id).is_some_and(|a| has(&a["roles"], "owner"))
}

fn member_change(s: &mut V, c: &V, user: &V, actor: &V) -> Result<()> {
    let g = &s["governance"];
    let kind = text(&c["type"]);
    let id = text(&c["userId"]);
    let roles = &c["roles"];
    if g["joint"] == true || g["collective"].is_object() {
        require(
            !protected(roles),
            "Constitutional appointments require governance.",
        )?;
        if kind == "member.remove" {
            require(
                !find(&g["actors"], "id", id).is_some_and(|a| protected(&a["roles"]))
                    && find(&g["boardSeats"], "actor", id).is_none()
                    && find(&g["collective"]["board"], "actor", id).is_none()
                    && !has(&g["continuity"]["reviewers"], id)
                    && !has(&g["continuity"]["voters"], id),
                "Handle protected appointments through governance.",
            )?;
        }
    }
    if kind != "member.join" {
        require(has(&actor["roles"], "owner"), "Owner required.")?
    }
    let digest = text(&c["tokenHash"]);
    if kind != "member.remove" {
        require(
            digest.strip_prefix("sha256:").is_some_and(|d| {
                d.len() == 64
                    && d.bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            }),
            "Missing invitation digest.",
        )?;
    }
    if matches!(kind, "member.invite" | "member.join") {
        let allowed = allowed_roles();
        let mut unique = HashSet::new();
        require(
            !arr(roles).is_empty()
                && arr(roles)
                    .iter()
                    .all(|r| has(&allowed, text(r)) && unique.insert(text(r))),
            "Invalid roles.",
        )?;
        require(
            !(has(roles, "director") && has(roles, "publisher")),
            "Keep director and publisher separate.",
        )?;
    }
    let clock = parse_time(&s["now"]);
    let grant = find(&s["invitations"], "tokenHash", digest);
    if kind == "member.invite" {
        require(
            parse_time(&c["expiresAt"]) > clock && grant.is_none(),
            "Invalid invitation.",
        )?;
        push(
            &mut s["invitations"],
            json!({"issuer":user["id"],"roles":roles,"tokenHash":digest,"expiresAt":c["expiresAt"]}),
        );
        return Ok(());
    }
    if matches!(kind, "member.join" | "member.revoke") {
        let invite = grant
            .filter(|i| parse_time(&i["expiresAt"]) > clock && owner(g, text(&i["issuer"])))
            .ok_or_else(|| err(422, "Invitation unavailable."))?;
        if kind == "member.join" {
            require(invite["roles"] == *roles, "Invitation roles changed.")?
        }
        s["invitations"]
            .as_array_mut()
            .unwrap()
            .retain(|i| i["tokenHash"] != digest);
        if kind == "member.revoke" {
            return Ok(());
        }
    }
    match kind {
        "member.join" => {
            require(actor.is_null(), "Already a member.")?;
            push(&mut s["governance"]["actors"], participant(user, roles)?)
        }
        "member.remove" => {
            let g = &mut s["governance"];
            require(
                find(&g["actors"], "id", id).is_some_and(|m| !has(&m["roles"], "owner")),
                "Cannot remove this member.",
            )?;
            require(
                !arr(&g["inquiries"])
                    .iter()
                    .any(|i| i["status"] == "covered" && (i["from"] == id || i["to"] == id)),
                "Resolve temporary coverage first.",
            )?;
            g["actors"]
                .as_array_mut()
                .unwrap()
                .retain(|m| m["id"] != id);
            for mission in s["work"]["missions"].as_array_mut().into_iter().flatten() {
                for task in mission["tasks"].as_array_mut().into_iter().flatten() {
                    if task["lease"]["actor"] == id && task["status"] == "running" {
                        task["status"] = json!("uncertain");
                        task["fence"] = json!(num(&task["fence"]) + 1);
                    }
                }
            }
        }
        _ => return Err(err(422, "Unknown membership command.")),
    }
    let g = &mut s["governance"];
    g["roster"] = json!(num(&g["roster"]) + 1);
    for field in ["proposals", "inquiries"] {
        for item in g[field].as_array_mut().into_iter().flatten() {
            if matches!(text(&item["status"]), "open" | "challenged") {
                item["status"] = json!("stale")
            }
        }
    }
    Ok(())
}

fn apply(original: &V, b: &V, public_key: &V) -> Result<V> {
    let time = text(&b["time"]);
    require(
        original["live"] == true && parse_time(&b["time"]) >= parse_time(&original["now"]),
        "Invalid workspace or clock regression.",
    )?;
    let mut state = original.clone();
    state["now"] = json!(time);
    let g = &state["governance"];
    let mut actors = governance::actors_at(g, time);
    for a in arr(&extensions::extra_actors(&state, time)?) {
        push(&mut actors, a.clone())
    }
    let actor = find(&actors, "id", text(&b["actor"])).unwrap_or(&V::Null);
    let c = &b["command"];
    let kind = text(&c["type"]);
    let prefix = kind.split('.').next().unwrap_or_default();
    let policy = hash(
        &json!({"version":g["version"],"roster":g["roster"],"epochs":g["epochs"],"people":actors,"charter":g["charter"]}),
    );
    let mut ctx = json!({"id":b["id"],"actor":actor,"actors":actors,"now":time,"definitions":state["designer"]["definitions"],"cases":state["cases"],"proof":b["proof"],"realm":b["realm"],"head":b["previous"],"state":state,"publicKey":public_key,"runtime":b["runtime"],"policy":policy});
    ctx["assurance"] = state["assurance"].clone();
    extensions::guard(&state, c, &ctx)?;
    if prefix == "member" {
        member_change(
            &mut state,
            c,
            &json!({"id":b["actor"],"name":b["participantName"]}),
            actor,
        )?;
    } else {
        require(!actor.is_null(), "Membership required.")?;
        if prefix == "gov" {
            require(
                c["role"] != "member" && (c["role"] != "owner" || g["collective"].is_object()),
                "Membership cannot be transferred as an office.",
            )?
        }
        if kind == "case.open" {
            require(
                c["process"] != "process-change",
                "Use the governed process editor.",
            )?
        }
        if prefix == "design" || kind == "migration.import" {
            push(
                &mut ctx["actors"],
                json!({"id":"internal:revision","kind":"agent","controller":"internal:revision","roles":["designer"]}),
            );
            push(
                &mut ctx["actors"],
                json!({"id":"internal:compiler","kind":"system","controller":"internal:compiler","roles":["compiler","runner","registry"]}),
            );
        }
        if !extensions::apply(&mut state, c, &ctx)? {
            match prefix {
                "gov" => governance::apply(&mut state["governance"], c, &ctx)?,
                "case" => cases::apply(&mut state["cases"], c, &ctx)?,
                "design" => designer::apply(&mut state["designer"], c, &ctx)?,
                "work" => work::apply(&mut state["work"], c, &ctx)?,
                _ => return Err(err(422, "Unsupported workspace command.")),
            }
        }
        if prefix == "design" {
            if let Some(d) = find(&state["designer"]["drafts"], "id", text(&c["draftId"]))
                .filter(|d| d["process"] != "process-change")
            {
                extensions::validate_definition(&state, &d["definition"])?;
            }
        }
        if kind == "case.open"
            && arr(&state["designer"]["releases"])
                .iter()
                .rev()
                .find(|r| r["process"] == c["process"])
                .is_some_and(|r| r["firstParty"] == true)
        {
            if let Some(item) = state["cases"]["items"]
                .as_array_mut()
                .into_iter()
                .flatten()
                .find(|item| item["id"] == c["caseId"])
            {
                item["assurance"] = json!("first-party");
            }
        }
        if prefix == "gov" {
            let g = &state["governance"];
            state["invitations"] = V::Array(
                arr(&state["invitations"])
                    .iter()
                    .filter(|inv| {
                        let id = text(&inv["issuer"]);
                        owner(g, id)
                            && governance::epoch(g, id, "owner")
                                == governance::epoch(&original["governance"], id, "owner")
                    })
                    .cloned()
                    .collect(),
            );
        }
    }
    ctx["state"] = state.clone();
    extensions::after_apply(&mut state, c, &ctx)?;
    Ok(state)
}

fn proof_bound(proof: &V, actor: &str) -> Result<()> {
    let kind = if actor.starts_with("machine:") {
        "web5.machine.v1"
    } else {
        "web5.approve.v1"
    };
    require(
        !actor.is_empty()
            && proof["type"] == kind
            && proof["userId"] == actor
            && !text(&proof["digest"]).is_empty(),
        "Missing actor approval.",
    )
}

fn seal(book: &V) -> V {
    json!({"profile":book["profile"],"realm":book["realm"],"head":book["head"],"count":arr(&book["events"]).len()})
}

fn append(book: &V, key: &V, state: V, mut body: V) -> Result<V> {
    let cmd = &body["command"];
    if arr(&state["designer"]["drafts"])
        .iter()
        .any(|d| d["id"] == cmd["draftId"] && d["firstParty"] == true)
        || arr(&state["cases"]["items"])
            .iter()
            .any(|c| c["id"] == cmd["caseId"] && c["assurance"] == "first-party")
    {
        body["assurance"] = json!("first-party");
    }
    body["seq"] = json!(arr(&book["events"]).len() + 1);
    body["stateDigest"] = json!(hash(&state));
    if !key["kid"].is_null() {
        body["signingKid"] = key["kid"].clone()
    }
    let sign = |v: &V| -> Result<V> {
        if !key["history"].is_null() {
            return Ok(V::Null);
        }
        sign_es256(&key["privateKey"], canonical(v).as_bytes()).map(V::String)
    };
    let mut next = omit(book, &["witness"]);
    if !key["history"].is_null() {
        next["keyHistory"] = key["history"].clone()
    }
    let head = hash(&body);
    let signature = sign(&body)?;
    push(
        &mut next["events"],
        json!({"body":body,"signature":signature,"digest":head}),
    );
    next["head"] = json!(head);
    next["state"] = state;
    next["seal"] = sign(&seal(&next))?;
    Ok(next)
}

fn envelope(o: &V, cmd: &V, id: &str, realm: &V, head: &V) -> Result<V> {
    let user = &o["user"];
    proof_bound(&o["proof"], text(&user["id"]))?;
    Ok(
        json!({"runtime":RUNTIME,"realm":realm,"id":id,"time":now(),"actor":user["id"],"participantName":user["name"],"command":cmd,"proof":o["proof"],"previous":head}),
    )
}

pub fn create(key: &V, o: &V) -> Result<V> {
    let realm = o.get("realm").cloned().unwrap_or_else(|| json!(uuid()));
    let mut cmd = json!({"type":"org.create","name":o["name"],"version":2});
    for field in ["selfManaged", "formation"] {
        if !o[field].is_null() {
            cmd[field] = o[field].clone()
        }
    }
    let body = envelope(o, &cmd, "genesis", &realm, &V::Null)?;
    let state = start(
        text(&realm),
        &o["user"],
        text(&body["time"]),
        &merge(&cmd, &json!({"runtime":RUNTIME})),
    )?;
    let book = json!({"profile":"web5-local/1","realm":realm,"publicKey":key["publicKey"],"events":[],"head":null});
    append(&book, key, state, body)
}

pub fn execute(book: &V, key: &V, o: &V) -> Result<V> {
    let id = text(&o["id"]);
    let cmd = &o["cmd"];
    require(
        (1..=128).contains(&id.len())
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            && cmd["type"].is_string(),
        "Invalid command identifier.",
    )?;
    validate(cmd, 0)?;
    let body = envelope(o, cmd, id, &book["realm"], &book["head"])?;
    verify(book, &hash(&key["publicKey"]), "")?;
    if let Some(e) = arr(&book["events"]).iter().find(|e| e["body"]["id"] == id) {
        check(
            e["body"]["actor"] == body["actor"] && hash(&e["body"]["command"]) == hash(cmd),
            409,
            "Request ID conflict",
        )?;
        return Ok(book.clone());
    }
    check(
        o["head"] == book["head"],
        409,
        "Workspace changed. Refresh and review.",
    )?;
    let state = apply(&book["state"], &body, &book["publicKey"])?;
    append(book, key, state, body)
}

fn validate_public(key: &V) -> Result<()> {
    require(
        key["kty"] == "EC" && key["crv"] == "P-256" && key.get("d").is_none(),
        "Invalid public key",
    )
}

fn valid(key: &V, signature: &V, data: &V) -> bool {
    verify_es256(key, canonical(data).as_bytes(), text(signature))
}

pub fn verify(book: &V, pin: &str, head: &str) -> Result<()> {
    let events = arr(&book["events"]);
    let root = &book["publicKey"];
    require(
        book["profile"] == "web5-local/1" && !events.is_empty() && pin == hash(root),
        "Unexpected signer or profile",
    )?;
    validate_public(root)?;
    let mut keys = vec![(pin, root)];
    if let Some(history) = book.get("keyHistory") {
        require(
            history[0]["kid"] == pin && history[0]["publicKey"] == *root,
            "Invalid key history",
        )?;
        for k in arr(history).iter().skip(1) {
            let (previous, key) = keys[keys.len() - 1];
            let kid = text(&k["kid"]);
            let public = &k["publicKey"];
            let t = &k["transition"];
            let body = json!({"type":"web5.rotate.v1","purpose":"journal","previousKid":previous,"kid":kid,"publicKey":public});
            require(
                !keys.iter().any(|(id, _)| *id == kid)
                    && hash(public) == kid
                    && t["body"] == body
                    && valid(key, &t["signature"], &body),
                "Invalid signer transition",
            )?;
            validate_public(public)?;
            keys.push((kid, public));
        }
    }
    let mut previous = &V::Null;
    let mut ids = HashSet::new();
    let mut generation = 0;
    for (i, e) in events.iter().enumerate() {
        let b = &e["body"];
        let kid = b.get("signingKid").map(text).unwrap_or(pin);
        generation += keys[generation..]
            .iter()
            .position(|(id, _)| *id == kid)
            .ok_or_else(|| err(422, "Unexpected signing key"))?;
        require(
            b["seq"] == i + 1
                && b["id"].is_string()
                && ids.insert(text(&b["id"]))
                && b["previous"] == *previous
                && b["realm"] == book["realm"]
                && e["digest"] == hash(b)
                && valid(keys[generation].1, &e["signature"], b),
            &format!("Invalid event {}", i + 1),
        )?;
        previous = &e["digest"];
    }
    require(generation + 1 == keys.len(), "Signer rollback")?;
    require(
        *previous == book["head"]
            && valid(keys[generation].1, &book["seal"], &seal(book))
            && events[events.len() - 1]["body"]["stateDigest"] == hash(&book["state"]),
        "Snapshot or seal mismatch",
    )?;
    require(
        head.is_empty() || book["head"] == head,
        "Head differs from trusted receipt",
    )
}

pub fn replay(book: &V) -> Result<V> {
    verify(book, &hash(&book["publicKey"]), "")?;
    let events = arr(&book["events"]);
    let mut state = V::Null;
    for (i, event) in events.iter().enumerate() {
        let b = &event["body"];
        let cmd = &b["command"];
        proof_bound(&b["proof"], text(&b["actor"]))?;
        validate(cmd, 0)?;
        state = if i == 0 {
            require(
                b["id"] == "genesis" && cmd["type"] == "org.create",
                "Invalid genesis.",
            )?;
            let user = json!({"id":b["actor"],"name":b["participantName"]});
            let mut options = cmd.clone();
            if let Some(rt) = b.get("runtime") {
                options["runtime"] = rt.clone()
            }
            start(text(&book["realm"]), &user, text(&b["time"]), &options)?
        } else {
            apply(&state, b, &book["publicKey"])?
        };
        require(
            hash(&state) == b["stateDigest"],
            &format!("State mismatch at event {}.", i + 1),
        )?;
    }
    Ok(json!({"valid":true,"replayed":true,"count":events.len(),"head":book["head"]}))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn approval(id: &str) -> V {
        json!({"type":"web5.approve.v1","userId":id,"digest":hash(&json!(uuid()))})
    }
    fn pair() -> V {
        let k = gen_jwk();
        json!({"publicKey":public_jwk(&k),"privateKey":k})
    }
    fn genesis(key: &V) -> Result<V> {
        create(
            key,
            &json!({"name":"Test workspace","user":{"id":"u1","name":"Founder"},"proof":approval("u1")}),
        )
    }
    fn request(book: &V, id: &str, cmd: V) -> V {
        json!({"user":{"id":id,"name":id},"cmd":cmd,"id":uuid(),"proof":approval(id),"head":book["head"]})
    }
    #[test]
    fn invitations_and_approval() -> Result<()> {
        let key = pair();
        let first = genesis(&key)?;
        assert_eq!(first["state"]["cases"]["items"], json!([]));
        let grant = json!({"roles":["reviewer"],"tokenHash":hash(&json!(uuid()))});
        let req = request(
            &first,
            "u1",
            merge(
                &grant,
                &json!({"type":"member.invite","expiresAt":iso(millis()+3600000)}),
            ),
        );
        let invited = execute(&first, &key, &req)?;
        let join = merge(&grant, &json!({"type":"member.join"}));
        let accepted = execute(&invited, &key, &request(&invited, "u2", join.clone()))?;
        assert_eq!(execute(&accepted, &key, &req)?, accepted);
        assert!(execute(&accepted, &key, &request(&accepted, "u3", join)).is_err());
        let removal = request(
            &accepted,
            "u1",
            json!({"type":"member.remove","userId":"u2"}),
        );
        assert!(execute(
            &accepted,
            &key,
            &merge(&removal, &json!({"proof":approval("u2")}))
        )
        .is_err());
        let end = execute(&accepted, &key, &removal)?;
        assert_eq!(arr(&end["state"]["governance"]["actors"]).len(), 1);
        replay(&end)?;
        let pin = hash(&key["publicKey"]);
        assert!(verify(&end, &pin, text(&first["head"])).is_err());
        let mut altered = end;
        altered["events"][0]["body"]["actor"] = json!("u2");
        assert!(verify(&altered, &pin, "").is_err());
        Ok(())
    }
    #[test]
    fn signer_continuity() -> Result<()> {
        let key = pair();
        let next = pair();
        let first = genesis(&key)?;
        let root = &key["publicKey"];
        let pubkey = &next["publicKey"];
        let pin = hash(root);
        let kid = hash(pubkey);
        let rotation = json!({"type":"web5.rotate.v1","purpose":"journal","previousKid":pin,"kid":kid,"publicKey":pubkey});
        let signature = sign_es256(&key["privateKey"], canonical(&rotation).as_bytes())?;
        let remote = json!({"publicKey":root,"kid":kid,"history":[{"kid":pin,"publicKey":root},{"kid":kid,"publicKey":pubkey,"transition":{"body":rotation,"signature":signature}}]});
        let req = request(
            &first,
            "u1",
            json!({"type":"member.invite","roles":["member"],"tokenHash":hash(&json!("invitation")),"expiresAt":iso(millis()+60000)}),
        );
        let mut second = execute(&first, &remote, &req)?;
        assert!(second["events"][1]["signature"].is_null());
        let sign = |v: &V| sign_es256(&next["privateKey"], canonical(v).as_bytes()).map(V::String);
        second["events"][1]["signature"] = sign(&second["events"][1]["body"])?;
        second["seal"] = sign(&seal(&second))?;
        verify(&second, &pin, "")?;
        second["keyHistory"][1]["transition"]["signature"] = json!("tampered");
        assert!(verify(&second, &pin, "").is_err());
        Ok(())
    }
}

/// A pre-migration book generated with disposable service keys by the
/// JavaScript reference. All 14 transitions must reproduce their signed
/// commitments, including publication, execution and membership changes.
#[cfg(test)]
#[test]
fn pre_migration_history() -> Result<()> {
    let book: V = serde_json::from_str(include_str!("../tests/kernel-history.json")).unwrap();
    verify(
        &book,
        "sha256:bd89eda1107df859792da38893a9ebd7c0c3be386ed6a816dd81c51466179d7b",
        "sha256:10267e9e5789569756881cb4edf5ff374bd8c940bb08173cf371fab7343f0789",
    )?;
    assert_eq!(replay(&book)?["count"], 14);
    Ok(())
}
