//! Deterministic process compilation and governed publication. All probes run on disposable cases.
use crate::{assurance, cases, common::*};
use std::collections::{BTreeMap, BTreeSet};
const CHANGE: &str = "process-change";
const LEVELS: [&str; 4] = ["standard", "enhanced", "high", "formal"];

fn valid(v: &V) -> bool {
    let s = text(v);
    (1..=63).contains(&s.len())
        && s.as_bytes()[0].is_ascii_lowercase()
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        && !matches!(s, "constructor" | "prototype")
}
fn fields(v: &V, keys: &[&str]) -> Result<()> {
    let obj = v
        .as_object()
        .ok_or_else(|| err(422, "Expected an object"))?;
    for k in obj.keys() {
        require(
            keys.contains(&k.as_str()),
            &format!("Unsupported field: {k}"),
        )?;
    }
    Ok(())
}
fn symbols(v: &V, label: &str) -> Result<V> {
    let list = arr(v);
    let names: BTreeSet<_> = list.iter().map(text).collect();
    require(
        v.is_array() && list.len() <= 48 && list.iter().all(valid) && names.len() == list.len(),
        &format!("{label} requires unique lowercase identifiers"),
    )?;
    Ok(json!(names))
}

type Names<'a> = BTreeSet<&'a str>;
fn visit<'a>(
    id: &'a str,
    actions: &'a BTreeMap<&str, V>,
    ancestors: &mut BTreeMap<&'a str, Names<'a>>,
    waiting: &mut Names<'a>,
    ordered: &mut Vec<V>,
) -> Result<Names<'a>> {
    if let Some(found) = ancestors.get(id) {
        return Ok(found.clone());
    }
    let a = actions
        .get(id)
        .ok_or_else(|| err(422, format!("Missing dependency: {id}")))?;
    require(waiting.insert(id), &format!("Circular dependency at {id}"))?;
    let mut prior = Names::new();
    for r in arr(&a["requires"]).iter().map(text) {
        prior.insert(r);
        prior.extend(visit(r, actions, ancestors, waiting, ordered)?);
    }
    for r in arr(&a["independentOf"]).iter().map(text) {
        require(
            prior.contains(r),
            &format!("{id} must depend on {r} to require independence"),
        )?;
    }
    waiting.remove(id);
    ancestors.insert(id, prior.clone());
    ordered.push(a.clone());
    Ok(prior)
}

pub fn compile(def: &V) -> Result<V> {
    fields(def, &["profile", "object", "objective", "actions"])?;
    require(
        def["profile"] == "process/1" && valid(&def["object"]),
        "Use process/1 and a valid process ID",
    )?;
    let objective = text(&def["objective"]);
    require(
        !objective.trim().is_empty() && objective.encode_utf16().count() <= 2000,
        "Provide an objective (up to 2,000 characters)",
    )?;
    require(
        (1..=48).contains(&arr(&def["actions"]).len()),
        "Define 1 to 48 actions",
    )?;
    let mut actions = BTreeMap::new();
    for a in arr(&def["actions"]) {
        fields(
            a,
            &[
                "id",
                "kind",
                "role",
                "evidence",
                "requires",
                "independentOf",
                "effect",
            ],
        )?;
        let id = text(&a["id"]);
        require(
            valid(&a["id"]) && !actions.contains_key(id),
            "Action IDs must be unique lowercase identifiers",
        )?;
        require(
            valid(&a["role"]) && matches!(text(&a["kind"]), "person" | "agent" | "system"),
            &format!("{id} needs a valid role and actor kind"),
        )?;
        require(
            a.get("effect").is_none_or(valid),
            &format!("{id} has an invalid effect"),
        )?;
        let mut row = a.clone();
        for (key, label) in [
            ("evidence", "evidence"),
            ("requires", "inputs"),
            ("independentOf", "independence"),
        ] {
            row[key] = symbols(&a[key], &format!("{id} {label}"))?;
            if key == "evidence" {
                require(
                    !arr(&row[key]).is_empty(),
                    &format!("{id} needs at least one evidence type"),
                )?
            }
        }
        actions.insert(id, row);
    }
    let mut ancestors = BTreeMap::new();
    let mut waiting = Names::new();
    let mut ordered = vec![];
    for id in actions.keys() {
        visit(id, &actions, &mut ancestors, &mut waiting, &mut ordered)?;
    }
    Ok(
        json!({"profile":"process/1","object":def["object"],"objective":objective.trim(),"actions":ordered}),
    )
}

fn diff(base: &V, target: &V) -> V {
    let mut changes = json!([]);
    if base["objective"] != target["objective"] {
        push(
            &mut changes,
            json!({"id":"Objective","field":"text","before":base["objective"],"after":target["objective"]}),
        );
    }
    let ids: BTreeSet<_> = arr(&base["actions"])
        .iter()
        .chain(arr(&target["actions"]))
        .map(|a| text(&a["id"]))
        .collect();
    for id in ids {
        let a = find(&base["actions"], "id", id).unwrap_or(&V::Null);
        let b = find(&target["actions"], "id", id).unwrap_or(&V::Null);
        if a.is_null() || b.is_null() {
            push(
                &mut changes,
                json!({"id":id,"field":"action","before":a,"after":b}),
            );
            continue;
        }
        for key in [
            "kind",
            "role",
            "requires",
            "independentOf",
            "evidence",
            "effect",
        ] {
            if a[key] != b[key] {
                push(
                    &mut changes,
                    json!({"id":id,"field":key,"before":a[key],"after":b[key]}),
                )
            }
        }
    }
    changes
}

fn roster<'a>(def: &V, actors: &'a V) -> Result<BTreeMap<String, &'a V>> {
    let actions = arr(&def["actions"]);
    let matches: Vec<Vec<_>> = actions
        .iter()
        .map(|a| {
            arr(actors)
                .iter()
                .filter(|x| {
                    (def["object"] == CHANGE || !text(&x["id"]).starts_with("internal:"))
                        && !text(&x["controller"]).is_empty()
                        && x["kind"] == a["kind"]
                        && has(&x["roles"], text(&a["role"]))
                })
                .collect()
        })
        .collect();
    fn assign<'a>(
        actions: &[V],
        matches: &[Vec<&'a V>],
        result: &mut BTreeMap<String, &'a V>,
        budget: &mut i32,
        i: usize,
    ) -> bool {
        if i == actions.len() {
            return true;
        }
        *budget -= 1;
        if *budget < 0 {
            return false;
        }
        let a = &actions[i];
        let id = text(&a["id"]);
        for actor in &matches[i] {
            if arr(&a["independentOf"])
                .iter()
                .any(|p| result[text(p)]["controller"] == actor["controller"])
            {
                continue;
            }
            result.insert(id.to_owned(), *actor);
            if assign(actions, matches, result, budget, i + 1) {
                return true;
            }
            result.remove(id);
            if *budget < 0 {
                return false;
            }
        }
        false
    }
    let mut result = BTreeMap::new();
    let mut budget = 5000;
    if !assign(actions, &matches, &mut result, &mut budget, 0) {
        let missing: Vec<_> = actions
            .iter()
            .zip(&matches)
            .filter(|(_, m)| m.is_empty())
            .map(|(a, _)| format!("{} · {}", text(&a["kind"]), text(&a["role"])))
            .collect();
        return Err(err(
            422,
            if !missing.is_empty() {
                format!("No assigned actor for {}", missing.join(", "))
            } else if budget < 0 {
                "Assignment search limit reached".into()
            } else {
                "No independent assignment satisfies all actions".into()
            },
        ));
    }
    Ok(result)
}

fn run(source: &V, ctx: &V) -> Result<V> {
    let def = compile(source)?;
    let assigned = roster(&def, &ctx["actors"])?;
    let mut data = cases::initial();
    let mut env = ctx.clone();
    let actors = arr(&ctx["actors"]);
    let now = "2026-01-01T12:00:00.000Z";
    env["now"] = json!(now);
    env["definitions"] = json!([def]);
    let mut index = 0;
    let mut attempt = |trial: &mut V, command: &V, principal: &V, mode: &str| -> Result<()> {
        index += 1;
        env["id"] = json!(format!("{mode}-{index}"));
        env["actor"] = principal.clone();
        cases::apply(trial, command, &env)
    };
    attempt(
        &mut data,
        &json!({"type":"case.open","title":"Process simulation","caseId":"simulation","process":def["object"]}),
        actors
            .iter()
            .find(|a| a["kind"] == "person")
            .unwrap_or(&ctx["actor"]),
        "sim",
    )?;
    let mut trace = json!([]);
    for a in arr(&def["actions"]) {
        let id = text(&a["id"]);
        let actor = assigned[id];
        let revision = num(&data["items"][0]["revision"]);
        let cmd = json!({"type":"case.act","caseId":"simulation","revision":revision,"action":id,"outcome":"accept","evidence":format!("Fixture: {}",arr(&a["evidence"]).iter().map(text).collect::<Vec<_>>().join(", "))});
        let mut denied = vec![];
        let mut scenarios = vec![];
        let mut refusal = |label: &'static str, code: &str, attempt: Result<()>| -> Result<()> {
            match attempt {
                Ok(()) => return Err(err(422, format!("Expected refusal: {id} · {label}"))),
                Err(e) if cases::error_code(&e) != code => return Err(e),
                _ => denied.push(label),
            }
            Ok(())
        };
        refusal(
            "missing evidence",
            "invalid",
            attempt(
                &mut data.clone(),
                &merge(&cmd, &json!({"evidence":""})),
                actor,
                "probe",
            ),
        )?;
        refusal(
            "missing role",
            "blocked",
            attempt(
                &mut data.clone(),
                &cmd,
                &merge(actor, &json!({"roles":[]})),
                "probe",
            ),
        )?;
        refusal(
            "expired authority",
            "forbidden",
            attempt(
                &mut data.clone(),
                &cmd,
                &merge(actor, &json!({"validUntil":now})),
                "probe",
            ),
        )?;
        refusal(
            "stale revision",
            "stale",
            attempt(
                &mut data.clone(),
                &merge(&cmd, &json!({"revision":revision-1})),
                actor,
                "probe",
            ),
        )?;
        if let Some(p) = arr(&a["independentOf"]).first() {
            refusal(
                "controller conflict",
                "blocked",
                attempt(
                    &mut data.clone(),
                    &cmd,
                    &merge(
                        actor,
                        &json!({"controller":assigned[text(p)]["controller"]}),
                    ),
                    "probe",
                ),
            )?;
        }
        if let Some(p) = arr(&a["requires"]).first() {
            let mut expired = data.clone();
            expired["items"][0]["facts"][text(p)]["validUntil"] = json!(now);
            refusal(
                "expired dependency",
                "blocked",
                attempt(&mut expired, &cmd, actor, "probe"),
            )?;
            let mut returned = data.clone();
            attempt(
                &mut returned,
                &merge(&cmd, &json!({"outcome":"return"})),
                actor,
                "probe",
            )?;
            refusal(
                "unchanged return",
                "blocked",
                attempt(
                    &mut returned,
                    &merge(&cmd, &json!({"revision":revision+1})),
                    actor,
                    "probe",
                ),
            )?;
            scenarios.push("return");
            if a["kind"] == "person" {
                let mut trial = data.clone();
                attempt(
                    &mut trial,
                    &merge(&cmd, &json!({"outcome":"deny"})),
                    actor,
                    "probe",
                )?;
                scenarios.push("denial");
                for (role, scenario, command) in [
                    (
                        "appeal",
                        "appeal",
                        json!({"type":"case.appeal","caseId":"simulation","revision":revision+1,"evidence":"Fixture appeal"}),
                    ),
                    (
                        "resolve",
                        "reopen",
                        json!({"type":"case.resolve","caseId":"simulation","revision":revision+2,"evidence":"Fixture remand","outcome":"reopen"}),
                    ),
                ] {
                    let mut eligible = None;
                    for candidate in actors {
                        if cases::permissions(&trial["items"][0], candidate, now)?[role] == true {
                            eligible = Some(candidate);
                            break;
                        }
                    }
                    let Some(principal) = eligible else { break };
                    attempt(&mut trial, &command, principal, "probe")?;
                    scenarios.push(scenario);
                }
            }
        }
        attempt(&mut data, &cmd, actor, "sim")?;
        require(
            !data["items"][0]["facts"][id].is_null(),
            &format!("{id} did not establish a milestone"),
        )?;
        push(
            &mut trace,
            json!({"action":id,"actor":actor["id"],"denied":denied,"scenarios":scenarios,"effect":a["effect"]}),
        );
    }
    Ok(trace)
}
pub fn initial(definitions: &V) -> V {
    json!({"definitions":definitions,"drafts":[],"releases":[]})
}
fn active<'a>(state: &'a V, key: &str) -> &'a V {
    find(&state["definitions"], "object", key).unwrap_or(&V::Null)
}
fn lock(state: &V, key: &str) -> String {
    hash(
        &json!({"definition":active(state,key),"generation":arr(&state["releases"]).iter().filter(|r|r["process"]==key).count()}),
    )
}
fn check_procedure(def: &V) -> Result<()> {
    let gates = [
        ("revise", "agent", "designer", "draft-revision"),
        ("compare", "system", "compiler", "semantic-diff"),
        ("simulate", "system", "runner", "comparison-report"),
        ("review", "person", "reviewer", "independent-verdict"),
        ("approve", "person", "publisher", "signed-packet"),
        ("activate", "system", "registry", "activation-check"),
    ];
    require(
        arr(&def["actions"]).len() == gates.len(),
        "Publication requires all six supported gates.",
    )?;
    for (i, (id, kind, role, proof)) in gates.into_iter().enumerate() {
        let a = find(&def["actions"], "id", id).unwrap_or(&V::Null);
        require(
            a["kind"] == kind
                && a["role"] == role
                && a["effect"].is_null()
                && a["evidence"] == json!([proof])
                && (i == 0 || has(&a["requires"], gates[i - 1].0))
                && (kind != "person" || has(&a["independentOf"], "revise")),
            &format!("Unsupported publication rule for {id}. Preserve the publication boundary."),
        )?;
    }
    Ok(())
}

fn open_change(state: &V, d: &V, ctx: &V) -> Result<V> {
    let procedure = active(state, CHANGE);
    require(!procedure.is_null(), "Missing process-change authority")?;
    check_procedure(procedure)?;
    let mut data = cases::initial();
    let env = merge(
        ctx,
        &json!({"definitions":[procedure],"id":format!("{}-open",text(&ctx["id"]))}),
    );
    cases::apply(
        &mut data,
        &json!({"type":"case.open","caseId":d["id"],"process":CHANGE,"title":d["name"]}),
        &env,
    )?;
    Ok(data["items"][0].take())
}

fn advance(item: &V, ctx: &V, action: &str, evidence: &str, outcome: &str) -> Result<V> {
    let rule = find(&item["definition"]["actions"], "id", action)
        .ok_or_else(|| err(422, "Unsupported publication action"))?;
    let mut data = json!({"items":[item]});
    let mut env = ctx.clone();
    if rule["kind"] != "person" {
        let internal = find(&ctx["actors"], "id", "internal:compiler").is_some();
        let mut found = false;
        for a in arr(&ctx["actors"]) {
            if a["kind"] != rule["kind"]
                || (internal && !text(&a["id"]).starts_with("internal:"))
                || !has(&a["roles"], text(&rule["role"]))
            {
                continue;
            }
            env["actor"] = a.clone();
            let available = cases::available(&data, text(&item["id"]), &env)?;
            if arr(&available)
                .iter()
                .any(|step| step["id"] == action && step["eligible"] == true)
            {
                found = true;
                break;
            }
        }
        require(
            found,
            &format!("No eligible {} for {action}.", text(&rule["kind"])),
        )?;
    }
    env["id"] = json!(format!("{}-{action}", text(&ctx["id"])));
    cases::apply(
        &mut data,
        &json!({"type":"case.act","caseId":item["id"],"action":action,"evidence":evidence,"outcome":outcome,"revision":item["revision"]}),
        &env,
    )?;
    Ok(data["items"][0].take())
}

fn first_party(state: &V, d: &V, ctx: &V, definition: &V) -> Result<()> {
    if d["firstParty"] != true {
        return Ok(());
    }
    let actor = &ctx["actor"];
    require(
        actor["kind"] == "person"
            && actor["id"] == state["selfManagedOwner"]
            && has(&actor["roles"], "owner")
            && actor["controller"] == d["firstPartyOwner"],
        "Only the self-managed founding owner can change this record process.",
    )?;
    require(d["level"]=="standard"&&text(&d["process"]).strip_prefix("notes-").is_some_and(|s|s.as_bytes().first().is_some_and(u8::is_ascii_lowercase))&&
 arr(&definition["actions"]).iter().all(|a|a["kind"]=="person"&&a["role"]=="member"&&a["effect"].is_null()&&a["evidence"]==json!(["note"])&&a["independentOf"]==json!([])),
 "First-party publication is restricted to internal notes. Use a notes- process ID, person steps, member role and note evidence only.")?;
    require(
        arr(&d["authors"])
            .iter()
            .all(|id| id == &d["firstPartyOwner"]),
        "This revision has an independent contributor.",
    )
}
fn policy(ctx: &V) -> &str {
    ctx["policy"].as_str().unwrap_or("local")
}
fn assured(ctx: &V) -> bool {
    ctx["assurance"].is_object() || ctx["state"]["assurance"].is_object()
}
fn report(state: &V, d: &V, ctx: &V) -> Result<V> {
    let process = text(&d["process"]);
    require(
        d["base"] == lock(state, process),
        "The base changed. Fork against the current release.",
    )?;
    require(
        d["governance"] == lock(state, CHANGE) && d["policy"] == policy(ctx),
        "Policy changed. Rebase by forking a new draft.",
    )?;
    if !assured(ctx) {
        require(
            ctx["level"].as_str().unwrap_or("standard") == "standard" && d["level"] == "standard",
            "Unsupported verification level. No downgrade allowed.",
        )?
    }
    let target = compile(&d["definition"])?;
    first_party(state, d, ctx, &target)?;
    if process == CHANGE {
        check_procedure(&target)?
    }
    let baseline = active(state, process);
    let trace = run(&target, ctx)?;
    let (changes, previous) = if baseline.is_null() {
        (diff(&V::Null, &target), V::Null)
    } else {
        (
            diff(&compile(baseline)?, &target),
            run(baseline, ctx).unwrap_or_else(|e| json!({"blocked":e.message})),
        )
    };
    let ir = json!({"profile":"process-ir/1-compact","object":process,"steps":target["actions"]});
    let mut subject = json!({"source":hash(&d["definition"]),"ir":hash(&ir),"dependencies":hash(&json!([d["base"],d["governance"]])),
  "compiler":hash(&json!("compact/1")),"target":hash(&target),"semantics":hash(&json!("case/1:accept")),
  "policy":hash(&json!([d["policy"],d["governance"],d["base"],d["level"]])),"assumptions":hash(&json!("fixture inputs; no live delivery"))});
    if d["firstParty"] == true {
        subject["policy"] = json!(hash(&json!([
            subject["policy"],
            "first-party",
            d["firstPartyOwner"]
        ])))
    }
    let statement="Complete all milestones in order and reject missing evidence, roles and conflicting controllers.";
    let bundle = json!({"subject":hash(&subject),"trace":trace,"previous":previous,"changes":changes,"statement":statement});
    let manifest = json!({"profile":"verification-manifest/1","level":"standard","subject":subject,"obligations":[
 {"id":"case-trace","method":"vectors","statement":hash(&json!(statement)),"evidence":hash(&bundle)}]});
    assurance::assure(
        &json!({"manifest":manifest,"bundle":bundle,"ir":ir}),
        d,
        ctx,
    )
}
fn packet(d: &V) -> String {
    hash(
        &json!({"profile":"local-publication/1","draftId":d["id"],"head":d["head"],"governance":d["governance"],"policy":d["policy"],"base":d["base"],"review":d["review"],"report":d["report"],"reviewFact":d["changeCase"]["facts"]["review"]}),
    )
}
fn may(actor: &V, role: &str) -> Result<()> {
    require(
        !text(&actor["controller"]).is_empty() && has(&actor["roles"], role),
        &format!("This action requires the {role} role."),
    )
}
fn independent(d: &V, actor: &V) -> Result<()> {
    if d["firstParty"] == true
        && actor["kind"] == "person"
        && actor["controller"] == d["firstPartyOwner"]
    {
        return Ok(());
    }
    require(
        !has(&d["authors"], text(&actor["controller"])),
        "Choose an actor independent of every draft author.",
    )
}
fn note(x: &V) -> bool {
    !text(x).trim().is_empty() && text(x).encode_utf16().count() <= 1000
}
fn record(d: &mut V, cmd: &V, ctx: &V, mut info: V) {
    if d["firstParty"] == true {
        info["assurance"] = json!("first-party")
    }
    d["revision"] = json!(num(&d["revision"]) + 1);
    let entry = merge(
        &json!({"revision":d["revision"],"at":ctx["now"],"by":ctx["actor"]["id"],"type":cmd["type"]}),
        &info,
    );
    push(&mut d["history"], entry)
}
fn save(state: &V, d: &mut V, cmd: &V, ctx: &V, other: &V) -> Result<()> {
    let definition = compile(&cmd["definition"])?;
    first_party(state, d, ctx, &definition)?;
    require(
        definition["object"] == d["process"],
        "Changing the process ID requires a new process",
    )?;
    require(
        note(&cmd["reason"]),
        "Provide the reason for this change (up to 1,000 characters).",
    )?;
    let mut authors = d["authors"].clone();
    for id in arr(&other["authors"])
        .iter()
        .chain([&ctx["actor"]["controller"]])
    {
        if !arr(&authors).contains(id) {
            push(&mut authors, id.clone())
        }
    }
    let mut next = json!({"parent":d["head"],"definition":definition,"reason":cmd["reason"],"by":ctx["actor"]["id"],"at":ctx["now"],"command":ctx["id"],"authors":authors,"changes":diff(&d["definition"],&definition)});
    if !other.is_null() {
        next["mergeParent"] = other["head"].clone();
        next["secondParentChanges"] = diff(&other["definition"], &definition)
    }
    let head = hash(&next);
    d["changeCase"] = advance(&d["changeCase"], ctx, "revise", &head, "accept")?;
    d["authors"] = authors;
    d["head"] = json!(head);
    next["digest"] = json!(head);
    push(&mut d["versions"], next);
    d["definition"] = definition;
    d["stage"] = json!("draft");
    for k in ["report", "review", "packet", "approval"] {
        d[k] = V::Null
    }
    record(d, cmd, ctx, json!({"head":head,"note":cmd["reason"]}));
    Ok(())
}
fn level(d: &V) -> Option<usize> {
    LEVELS.iter().position(|l| d["level"] == *l)
}
fn coalesce(values: &[&V]) -> V {
    values
        .iter()
        .find(|v| !v.is_null())
        .map(|v| (*v).clone())
        .unwrap_or(V::Null)
}
fn draft(state: &V, cmd: &V, ctx: &V) -> Result<V> {
    let actor = &ctx["actor"];
    may(actor, "designer")?;
    let id = text(&cmd["draftId"]);
    require(
        (1..=80).contains(&id.len())
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            && find(&state["drafts"], "id", id).is_none(),
        "Use a unique draft ID.",
    )?;
    require(
        valid(&cmd["process"]),
        "Process ID must start with a lowercase letter.",
    )?;
    let process = text(&cmd["process"]);
    let source = find(&state["drafts"], "id", text(&cmd["from"]["draftId"])).unwrap_or(&V::Null);
    let fork =
        find(&source["versions"], "digest", text(&cmd["from"]["version"])).unwrap_or(&V::Null);
    if !cmd["from"].is_null() {
        require(
            !fork.is_null() && source["process"] == process,
            "Unknown parent revision",
        )?
    }
    let baseline = active(state, process);
    let definition = coalesce(&[&cmd["definition"], &fork["definition"], baseline]);
    require(
        !definition.is_null(),
        "Supply the first definition for a new process",
    )?;
    let name = coalesce(&[&cmd["name"], &cmd["process"]]);
    require(
        note(&name) && text(&name).encode_utf16().count() <= 100,
        "Enter a short branch name.",
    )?;
    let mut d = json!({"id":id,"name":name,"process":process,"level":coalesce(&[&cmd["level"],&source["level"],&json!("standard")]),
 "policy":policy(ctx),"governance":lock(state,CHANGE),"base":lock(state,process),"versions":[],"authors":coalesce(&[&fork["authors"],&json!([])]),"head":fork["digest"],"revision":0,"history":[]});
    let peers: Vec<_> = arr(&state["drafts"])
        .iter()
        .filter(|p| p["process"] == process)
        .collect();
    let first = coalesce(&[
        &cmd["firstParty"],
        &source["firstParty"],
        &peers.first().copied().unwrap_or(&V::Null)["firstParty"],
        &json!(false),
    ]);
    require(
        first.is_boolean()
            && peers
                .iter()
                .all(|p| (p["firstParty"] == true) == (first == true)),
        "A process cannot switch approval modes. Use the original review requirements.",
    )?;
    if first == true {
        require(
            baseline.is_null()
                || arr(&state["releases"])
                    .iter()
                    .any(|r| r["process"] == process && r["firstParty"] == true),
            "Existing independent definitions cannot be reclassified.",
        )?;
        d["firstParty"] = first;
        d["firstPartyOwner"] = actor["controller"].clone();
    }
    require(level(&d).is_some(), "Invalid verification level.")?;
    require(level(&d) >= level(source), "Cannot downgrade a fork.")?;
    d["changeCase"] = open_change(state, &d, ctx)?;
    let reason = coalesce(&[
        &cmd["reason"],
        &json!(if fork.is_null() {
            "Opened draft"
        } else {
            "Forked a revision"
        }),
    ]);
    let command = merge(cmd, &json!({"definition":definition,"reason":reason}));
    save(state, &mut d, &command, ctx, &V::Null)?;
    Ok(d)
}

pub fn apply(state: &mut V, cmd: &V, ctx: &V) -> Result<()> {
    let actor = &ctx["actor"];
    let op = text(&cmd["type"]);
    if op == "design.draft" {
        let d = draft(state, cmd, ctx)?;
        push(&mut state["drafts"], d);
        return Ok(());
    }
    let index = arr(&state["drafts"])
        .iter()
        .position(|x| x["id"] == cmd["draftId"])
        .ok_or_else(|| err(422, "Unknown draft"))?;
    let mut d = state["drafts"][index].clone();
    first_party(state, &d, ctx, &d["definition"])?;
    require(
        d["stage"] != "withdrawn",
        "A withdrawn branch is immutable. Fork to resume.",
    )?;
    require(
        d["stage"] != "active",
        "Published revisions are immutable. Start a new draft.",
    )?;
    require(
        cmd["revision"] == d["revision"],
        "Draft changed. Refresh before retrying.",
    )?;
    let info = match op {
        "design.withdraw" => {
            may(actor, "designer")?;
            require(
                has(&d["authors"], text(&actor["controller"])),
                "Only a draft author can withdraw it.",
            )?;
            require(note(&cmd["reason"]), "Provide a withdrawal reason.")?;
            d["stage"] = json!("withdrawn");
            json!({"note":cmd["reason"]})
        }
        "design.merge" | "design.save" => {
            may(actor, "designer")?;
            let mut other = &V::Null;
            if op == "design.merge" {
                other =
                    find(&state["drafts"], "id", text(&cmd["from"]["draftId"])).unwrap_or(&V::Null);
                require(
                    !other.is_null()
                        && other["id"] != d["id"]
                        && other["process"] == d["process"]
                        && other["head"] == cmd["from"]["version"],
                    "Select a current revision of another branch for this process.",
                )?;
                require(
                    level(&d) >= level(other),
                    "Cannot downgrade a merged branch.",
                )?;
                require(
                    cmd["resolved"] == true,
                    "Review differences from both parents and confirm your resolution.",
                )?;
            }
            save(state, &mut d, cmd, ctx, other)?;
            state["drafts"][index] = d;
            return Ok(());
        }
        "design.simulate" => {
            may(actor, "designer")?;
            require(
                d["stage"] == "draft",
                "Save a revision before running another simulation.",
            )?;
            require(
                d["changeCase"]["returned"].is_null(),
                "Save a revision that addresses the review before submitting again.",
            )?;
            if assured(ctx) {
                d["checks"] = cmd["checks"].clone()
            }
            let result = report(state, &d, ctx)?;
            let compared = advance(
                &d["changeCase"],
                ctx,
                "compare",
                &hash(&result["bundle"]["changes"]),
                "accept",
            )?;
            d["changeCase"] = advance(&compared, ctx, "simulate", &hash(&result), "accept")?;
            d["report"] = result;
            d["stage"] = json!("review");
            json!({"report":d["report"]})
        }
        "design.review" => {
            may(actor, "reviewer")?;
            independent(&d, actor)?;
            require(
                d["stage"] == "review" && matches!(text(&cmd["decision"]), "accept" | "return"),
                "A simulation must precede review.",
            )?;
            if matches!(text(&d["level"]), "high" | "formal") {
                require(
                    cmd["report"] == hash(&d["report"]),
                    "Review must bind verification evidence.",
                )?
            }
            require(note(&cmd["note"]), "Explain the review decision.")?;
            let reviewed = advance(
                &d["changeCase"],
                ctx,
                "review",
                text(&cmd["note"]),
                text(&cmd["decision"]),
            )?;
            if cmd["decision"] == "return" {
                d["changeCase"] = reviewed;
                d["stage"] = json!("draft");
                d["report"] = V::Null;
                d["review"] = V::Null;
            } else {
                require(
                    hash(&report(state, &d, ctx)?) == hash(&d["report"]),
                    "Verification changed",
                )?;
                d["changeCase"] = reviewed;
                d["review"] = json!({"by":actor["id"],"controller":actor["controller"],"note":cmd["note"],"at":ctx["now"],"report":hash(&d["report"]),"command":ctx["id"]});
                d["packet"] = json!(packet(&d));
                d["stage"] = json!("approval");
            }
            json!({"note":cmd["note"],"decision":cmd["decision"],"packet":d["packet"]})
        }
        "design.approve" | "design.activate" => {
            may(actor, "publisher")?;
            require(actor["kind"] == "person", "Publication requires a person")?;
            independent(&d, actor)?;
            let approve = op == "design.approve";
            require(
                d["stage"] == if approve { "approval" } else { "approved" },
                "Check the current approval stage.",
            )?;
            let reviewer = find(&ctx["actors"], "id", text(&d["review"]["by"])).unwrap_or(&V::Null);
            may(reviewer, "reviewer")?;
            require(
                reviewer["controller"] == d["review"]["controller"],
                "Reviewer changed",
            )?;
            independent(&d, reviewer)?;
            require(
                hash(&report(state, &d, ctx)?) == hash(&d["report"])
                    && d["packet"] == packet(&d)
                    && d["packet"] == cmd["packet"],
                "Signature must bind the exact reviewed packet.",
            )?;
            require(
                d["firstParty"] == true || reviewer["controller"] != actor["controller"],
                "Publication requires a human independent of the reviewer.",
            )?;
            if approve {
                d["changeCase"] = advance(
                    &d["changeCase"],
                    ctx,
                    "approve",
                    text(&cmd["packet"]),
                    "accept",
                )?;
                d["approval"] = json!({"by":actor["id"],"controller":actor["controller"],"packet":d["packet"],"at":ctx["now"],"command":ctx["id"]});
                d["stage"] = json!("approved");
                json!({"approval":d["approval"]})
            } else {
                require(
                    d["approval"]["packet"] == cmd["packet"]
                        && d["approval"]["by"] == actor["id"]
                        && d["approval"]["controller"] == actor["controller"],
                    "Only the current signatory can activate this packet.",
                )?;
                let activated = advance(
                    &d["changeCase"],
                    ctx,
                    "activate",
                    text(&cmd["packet"]),
                    "accept",
                )?;
                require(
                    activated["status"] == "completed",
                    "Pending change-case obligations",
                )?;
                d["changeCase"] = activated;
                d["stage"] = json!("active");
                let pos = arr(&state["definitions"])
                    .iter()
                    .position(|x| x["object"] == d["process"]);
                if let Some(i) = pos {
                    state["definitions"][i] = d["definition"].clone()
                } else {
                    push(&mut state["definitions"], d["definition"].clone())
                }
                let previous = arr(&state["releases"])
                    .iter()
                    .rev()
                    .find(|x| x["process"] == d["process"]);
                let generation = previous
                    .map(|r| num(&r["generation"]) + 1)
                    .unwrap_or(if pos.is_none() { 1 } else { 2 });
                let mut release = json!({"process":d["process"],"generation":generation,"draftId":d["id"],"head":d["head"],"at":ctx["now"],"packet":cmd["packet"]});
                if d["firstParty"] == true {
                    release["firstParty"] = json!(true);
                    release["assurance"] = json!("first-party")
                }
                push(&mut state["releases"], release);
                json!({"packet":cmd["packet"]})
            }
        }
        _ => return Err(err(422, "Unknown designer command")),
    };
    record(&mut d, cmd, ctx, info);
    state["drafts"][index] = d;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn example() -> V {
        json!({"profile":"process/1","object":"permit","objective":"Grant permit","actions":[{"id":"file","kind":"person","role":"member","requires":[],"independentOf":[],"evidence":["form"]},{"id":"approve","kind":"person","role":"reviewer","requires":["file"],"independentOf":["file"],"evidence":["check"]}]})
    }
    #[test]
    fn compiler_validates_graph_and_field_boundaries() {
        let mut def = example();
        def["actions"].as_array_mut().unwrap().reverse();
        assert_eq!(compile(&def).unwrap(), example());
        for patch in [
            json!({"requires":["missing"]}),
            json!({"requires":["approve"]}),
            json!({"requires":[]}),
            json!({"independentOf":["approve"]}),
            json!({"role":"prototype"}),
            json!({"extra":true}),
            json!({"evidence":["file","file"]}),
        ] {
            let mut bad = def.clone();
            bad["actions"][0] = merge(&bad["actions"][0], &patch);
            assert!(compile(&bad).is_err());
        }
    }
    #[test]
    fn publication_matches_reference_after_every_command() {
        // Commitments from the independent TypeScript-compatible process/1 evaluator.
        let expected = [
            "7f42648b27acf3f4440e00fca01ea95d452998eb1ecfcf430b25504b7a5a21c0",
            "6a320f453276691a7b40d003b8bd5f5f60249752db20b0e854791813bd8b41c5",
            "3d22f7d8c81fd8cc2113105bc414a82cb69f4fb644cace3c8ab6e98466243992",
            "eee927c8c4fc44ab1c320f0804be8869b1a89e53c761c88b27816d7fcb9a239c",
            "e34dd000ad560471fede0c269fbb4b9d8525fb1638ec48b86d7bfd1dfe3f082d",
        ];
        let change: V =
            serde_json::from_str(include_str!("../../examples/process-change.json")).unwrap();
        let mut state = initial(&json!([change]));
        let actors:Vec<_>=["designer","reviewer","publisher","designer","compiler"].iter().enumerate().map(|(i,role)|json!({"id":format!("actor{i}"),"kind":if i<3{"person"}else if i==3{"agent"}else{"system"},"controller":format!("actor{i}"),"roles":if i==4{json!(["compiler","registry","runner"])}else{json!([role,"member"])} })).collect();
        for (i, action) in ["draft", "simulate", "review", "approve", "activate"]
            .iter()
            .enumerate()
        {
            let d = &state["drafts"][0];
            let cmd = json!({"type":format!("design.{action}"),"draftId":"a","revision":d["revision"],"packet":d["packet"],"decision":"accept","note":"Good","process":"permit","definition":example()});
            let ctx = json!({"policy":"k1","actors":actors,"actor":actors[[0,0,1,2,2][i]],"id":format!("cmd{i}"),"now":"2026-12-14T00:00:00Z"});
            if i >= 3 {
                let before = state.clone();
                let bad = merge(&cmd, &json!({"packet":"forged"}));
                assert!(apply(&mut state, &bad, &ctx).is_err());
                assert_eq!(state, before);
            }
            apply(&mut state, &cmd, &ctx).unwrap();
            assert_eq!(hash(&state), format!("sha256:{}", expected[i]), "{action}");
        }
    }
}

#[cfg(test)]
mod governed_changes {
    use super::*;
    fn setup() -> V {
        let change: V =
            serde_json::from_str(include_str!("../../examples/process-change.json")).unwrap();
        let mut state = initial(&json!([change]));
        state["selfManagedOwner"] = json!("a");
        state
    }
    fn notes() -> V {
        json!({"process":"notes-delivery","firstParty":true,"definition":{"profile":"process/1","object":"notes-delivery","objective":"Keep a personal note","actions":[
    {"id":"record","role":"member","kind":"person","evidence":["note"],"requires":[],"independentOf":[]}]}})
    }
    fn step(state: &mut V, id: &str, branch: &str, action: &str, extra: V) -> Result<()> {
        let mut actors:Vec<_>=["a","b","c"].iter().map(|who|json!({"id":who,"kind":"person","controller":who,"roles":["designer","reviewer","publisher","member"]})).collect();
        push(&mut actors[0]["roles"], json!("owner"));
        let actor = actors.iter().find(|x| x["id"] == id).unwrap().clone();
        actors.push(json!({"id":"internal:revision","kind":"agent","roles":["designer"],"controller":"internal:revision"}));
        actors.push(json!({"id":"internal:compiler","kind":"system","roles":["compiler","runner","registry"],"controller":"internal:compiler"}));
        let d = find(&state["drafts"], "id", branch).unwrap_or(&V::Null);
        let cmd = merge(
            &json!({"type":format!("design.{action}"),"draftId":branch,"revision":d["revision"],"packet":d["packet"],"decision":"accept","note":"Inspected every step"}),
            &extra,
        );
        let ctx = json!({"id":format!("{branch}-{action}"),"actor":actor,"actors":actors,"policy":"policy","now":"2026-12-14T20:00:00Z",
      "assurance":{"floor":"standard","version":1,"pins":[],"revoked":[]}});
        apply(state, &cmd, &ctx)
    }
    #[test]
    fn self_approval_is_limited_to_disclosed_reversible_notes() {
        let mut state = setup();
        assert!(step(&mut state, "b", "branch", "draft", notes()).is_err());
        step(&mut state, "a", "branch", "draft", notes()).unwrap();
        for patch in [
            json!({"role":"owner"}),
            json!({"effect":"mail"}),
            json!({"kind":"agent"}),
            json!({"triggers":["purchase"]}),
            json!({"evidence":["credit-score"]}),
        ] {
            let mut command = notes();
            command["reason"] = json!("add step");
            command["definition"]["actions"][0] =
                merge(&command["definition"]["actions"][0], &patch);
            assert!(step(&mut state, "a", "branch", "save", command).is_err());
        }
        step(&mut state, "a", "branch", "simulate", V::Null).unwrap();
        assert!(step(&mut state, "b", "branch", "review", V::Null).is_err());
        for action in ["review", "approve", "activate"] {
            step(&mut state, "a", "branch", action, V::Null).unwrap()
        }
        assert!(arr(&state["drafts"][0]["history"])
            .iter()
            .all(|v| v["assurance"] == "first-party"));
        assert_eq!(state["releases"][0]["firstParty"], true);
        assert!(step(
            &mut state,
            "a",
            "other",
            "draft",
            merge(&notes(), &json!({"firstParty":false}))
        )
        .is_err());
    }
    #[test]
    fn amendment_invalidates_approval_under_predecessor() {
        let mut state = setup();
        step(
            &mut state,
            "a",
            "sibling",
            "draft",
            merge(&notes(), &json!({"firstParty":false})),
        )
        .unwrap();
        for (who, action) in [("a", "simulate"), ("b", "review"), ("c", "approve")] {
            step(&mut state, who, "sibling", action, V::Null).unwrap()
        }
        let mut change = state["definitions"][0].clone();
        push(&mut change["actions"][4]["independentOf"], json!("review"));
        step(
            &mut state,
            "a",
            "amend",
            "draft",
            json!({"process":"process-change","definition":change}),
        )
        .unwrap();
        for (who, action) in [
            ("a", "simulate"),
            ("b", "review"),
            ("c", "approve"),
            ("c", "activate"),
        ] {
            step(&mut state, who, "amend", action, V::Null).unwrap()
        }
        assert!(step(&mut state, "c", "sibling", "activate", V::Null)
            .unwrap_err()
            .message
            .contains("Policy changed"));
    }
}
