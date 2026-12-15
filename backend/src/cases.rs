//! Compact process/1 evaluator. The caller supplies authenticated context, pinned
//! definitions and time. Mutate only after the entire transition succeeds.
use crate::common::*;
use std::collections::{HashMap, HashSet};

pub fn initial() -> V {
    json!({"items":[]})
}

fn name(s: &str) -> bool {
    (1..=63).contains(&s.len())
        && s.as_bytes()[0].is_ascii_lowercase()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}
fn names(xs: &V) -> bool {
    let mut seen = HashSet::new();
    xs.is_array()
        && arr(xs)
            .iter()
            .all(|x| name(text(x)) && seen.insert(text(x)))
}
fn kind(v: &V) -> bool {
    matches!(text(v), "agent" | "system" | "person")
}
fn instant(s: &str) -> Result<i64> {
    DateTime::parse_from_rfc3339(s)
        .ok()
        .filter(|_| s.contains('T'))
        .map(|dt| dt.timestamp_millis())
        .ok_or_else(|| err(422, "Provide a timestamp with a time zone."))
}
fn field<'a>(v: &'a V, label: &str, max: usize) -> Result<&'a str> {
    let s = text(v);
    require(
        !s.trim().is_empty() && s.encode_utf16().count() <= max,
        &format!("{label} is required (maximum {max} characters)."),
    )?;
    Ok(s.trim())
}
fn validate_definition(d: &V) -> Result<()> {
    let actions = arr(&d["actions"]);
    let mut seen = HashSet::new();
    require(
        d["profile"] == "process/1"
            && name(text(&d["object"]))
            && (1..=128).contains(&actions.len())
            && actions
                .iter()
                .all(|a| name(text(&a["id"])) && seen.insert(text(&a["id"]))),
        "Invalid process definition.",
    )?;
    fn visit<'a>(
        actions: &'a [V],
        id: &'a str,
        stack: &mut HashSet<&'a str>,
        memo: &mut HashMap<&'a str, HashSet<&'a str>>,
    ) -> Result<HashSet<&'a str>> {
        if let Some(done) = memo.get(id) {
            return Ok(done.clone());
        }
        let a = actions
            .iter()
            .find(|a| a["id"] == id)
            .filter(|_| stack.insert(id))
            .ok_or_else(|| err(422, format!("Unknown or cyclic requirement at {id}")))?;
        require(
            name(text(&a["role"]))
                && kind(&a["kind"])
                && names(&a["evidence"])
                && !arr(&a["evidence"]).is_empty()
                && names(&a["requires"])
                && names(&a["independentOf"])
                && a.get("effect").is_none_or(|x| name(text(x))),
            &format!("Invalid rule for {id}"),
        )?;
        let mut parents = HashSet::new();
        for dep in arr(&a["requires"]).iter().map(text) {
            parents.insert(dep);
            parents.extend(visit(actions, dep, stack, memo)?);
        }
        stack.remove(id);
        require(
            arr(&a["independentOf"])
                .iter()
                .all(|v| parents.contains(text(v))),
            &format!("Reviewer requires supporting evidence for {id}"),
        )?;
        memo.insert(id, parents.clone());
        Ok(parents)
    }
    let mut memo = HashMap::new();
    for a in actions {
        visit(actions, text(&a["id"]), &mut HashSet::new(), &mut memo)?;
    }
    Ok(())
}

fn active(a: &V, t: i64) -> bool {
    !text(&a["id"]).is_empty()
        && kind(&a["kind"])
        && !text(&a["controller"]).is_empty()
        && a["active"] != false
        && a["revoked"] != true
        && a["suspended"] != true
        && (a["validFrom"].is_null() || instant(text(&a["validFrom"])).is_ok_and(|n| n <= t))
        && (a["validUntil"].is_null() || instant(text(&a["validUntil"])).is_ok_and(|n| n > t))
}
fn facts(item: &V) -> impl Iterator<Item = &V> {
    item["facts"]
        .as_object()
        .into_iter()
        .flat_map(|map| map.values())
}
pub fn invalidate(item: &mut V, seeds: &[V]) {
    let mut removed: HashSet<String> = seeds.iter().map(|id| text(id).to_owned()).collect();
    if let Some(map) = item["facts"].as_object_mut() {
        loop {
            let n = map.len();
            map.retain(|_, f| {
                let affected = removed.contains(text(&f["id"]))
                    || arr(&f["support"])
                        .iter()
                        .any(|id| removed.contains(text(id)));
                if affected {
                    removed.insert(text(&f["id"]).to_owned());
                }
                !affected
            });
            if n == map.len() {
                break;
            }
        }
    }
    if let Some(effects) = item["effects"].as_array_mut() {
        for effect in effects {
            if removed.contains(text(&effect["source"])) && effect["superseded"] != true {
                effect["superseded"] = json!(true);
                effect["status"] = json!(match text(&effect["status"]) {
                    "queued" | "cancelled" => "cancelled",
                    _ => "reconciliation",
                });
            }
        }
    }
}
pub fn update_status(item: &mut V) {
    item["status"] = json!(if item["appeal"]["outcome"] == "pending" {
        "appealed"
    } else if !item["denial"].is_null() {
        "denied"
    } else if !item["returned"].is_null() {
        "returned"
    } else if facts(item).count() == arr(&item["definition"]["actions"]).len() {
        "completed"
    } else {
        "open"
    });
}
pub fn project(item: &V, now: &str) -> Result<V> {
    let t = instant(now)?;
    let expired: Vec<_> = facts(item)
        .filter(|f| !f["validUntil"].is_null() && parse_time(&f["validUntil"]) <= t)
        .map(|f| f["id"].clone())
        .collect();
    let mut projected = item.clone();
    if !expired.is_empty() {
        invalidate(&mut projected, &expired);
    }
    update_status(&mut projected);
    Ok(projected)
}
fn gate(item: &V, step: &V, actor: &V, t: i64) -> V {
    let id = text(&step["id"]);
    let reqs = arr(&step["requires"]);
    let mut support = vec![];
    let mut missing = vec![];
    for dep in reqs.iter().map(text) {
        if let Some(f) = item["facts"].get(dep) {
            support.push(f["id"].clone())
        } else {
            missing.push(dep)
        }
    }
    let mut outcomes = vec!["accept"];
    if !reqs.is_empty() {
        outcomes.push("return");
        if step["kind"] == "person" {
            outcomes.push("deny")
        }
    }
    let independent = arr(&step["independentOf"]);
    let effects = arr(&item["effects"]);
    let reason = if !item["denial"].is_null() {
        "A disposition is on record. Reopen through independent appeal.".into()
    } else if !missing.is_empty() {
        format!("Requires {}.", missing.join(", "))
    } else if item["returned"]["action"] == id
        && arr(&item["returned"]["support"])
            .iter()
            .all(|d| support.contains(d))
    {
        "Revise supporting evidence before resubmission.".into()
    } else if !active(actor, t) {
        "An active assignment and known controller are required.".into()
    } else if actor["kind"] != step["kind"] || !has(&actor["roles"], text(&step["role"])) {
        format!(
            "Requires {} role {}.",
            text(&step["kind"]),
            text(&step["role"])
        )
    } else if independent.iter().any(|dep| {
        let f = &item["facts"][text(dep)];
        text(&f["controller"]).is_empty()
            || f["controller"] == actor["controller"]
            || f["actor"] == actor["id"]
    }) {
        format!(
            "Requires a controller independent of {}.",
            independent.iter().map(text).collect::<Vec<_>>().join(", ")
        )
    } else if step.get("effect").is_some()
        && effects.iter().any(|e| {
            e["action"] == id && matches!(text(&e["status"]), "uncertain" | "reconciliation")
        })
    {
        "Reconcile the prior effect before authorizing another.".into()
    } else if step.get("effect").is_some()
        && effects
            .iter()
            .any(|e| e["source"] == item["facts"][id]["id"] && e["status"] == "confirmed")
    {
        "Revise supporting evidence and reconcile the confirmed effect first.".into()
    } else {
        String::new()
    };
    merge(
        step,
        &json!({"eligible":reason.is_empty(),"reason":reason,"support":support,"outcomes":outcomes,"current":item["facts"].get(id).is_some()}),
    )
}
pub fn available(state: &V, case_id: &str, ctx: &V) -> Result<V> {
    let item = find(&state["items"], "id", case_id).ok_or_else(|| err(422, "Case not found."))?;
    let at = text(&ctx["now"]);
    let item = project(item, at)?;
    let t = instant(at)?;
    Ok(V::Array(
        arr(&item["definition"]["actions"])
            .iter()
            .map(|a| gate(&item, a, &ctx["actor"], t))
            .collect(),
    ))
}
pub fn permissions(original: &V, actor: &V, now: &str) -> Result<V> {
    let item = project(original, now)?;
    let active = active(actor, instant(now)?);
    let denial = &item["denial"];
    let appeal = active
        && !denial.is_null()
        && item["appeal"].is_null()
        && actor["controller"] != denial["controller"]
        && (actor["id"] == item["openedBy"]
            || actor["kind"] == "person"
                && facts(&item).any(|e| {
                    e["actor"] == actor["id"]
                        && e["type"] == "case.act"
                        && e["outcome"] == "accept"
                        && arr(&e["support"]).is_empty()
                }));
    let resolve = active
        && item["appeal"]["outcome"] == "pending"
        && actor["kind"] == "person"
        && has(&actor["roles"], "appeals")
        && !arr(&item["appeal"]["excluded"]).contains(&actor["controller"]);
    let mut effects = json!({});
    for e in arr(&item["effects"]) {
        effects[text(&e["id"])] = if active
            && has(&actor["roles"], "reconciler")
            && actor["controller"] != e["controller"]
        {
            match text(&e["status"]) {
                "queued" => json!(["confirm", "uncertain", "cancel"]),
                "uncertain" | "reconciliation" => json!(["confirm", "cancel"]),
                _ => json!([]),
            }
        } else {
            json!([])
        };
    }
    Ok(json!({"appeal":appeal,"resolve":resolve,"effects":effects}))
}

fn outcome(cmd: &V) -> &str {
    if cmd["outcome"].is_null() {
        "accept"
    } else {
        text(&cmd["outcome"])
    }
}
fn check_revision(item: &V, cmd: &V, d: &V) -> Result<()> {
    if cmd["revision"] == item["revision"] {
        return Ok(());
    }
    let rev = num(&cmd["revision"]);
    require(
        cmd["revision"].is_i64()
            && rev > 0
            && rev < num(&item["revision"])
            && !d.is_null()
            && d["effect"].is_null()
            && d["current"] == false
            && !arr(&d["support"]).is_empty()
            && cmd["support"].is_array()
            && d["kind"] != "person"
            && outcome(cmd) == "accept"
            && arr(&item["history"])
                .iter()
                .filter(|e| num(&e["revision"]) > rev)
                .all(|e| {
                    e["type"] == "case.act"
                        && e["outcome"] == "accept"
                        && e["action"] != cmd["action"]
                        && arr(&e["invalidated"]).is_empty()
                        && e["effectId"].is_null()
                        && !arr(&d["support"]).contains(&e["id"])
                }),
        "Stale case revision. Refresh and review the current evidence.",
    )
}
fn add_effect(item: &mut V, event: &mut V, kind: &str) {
    event["effectId"] = event["id"].clone();
    push(
        &mut item["effects"],
        json!({"id":event["id"],"source":event["id"],"action":event["action"],"kind":kind,
 "status":"queued","actor":event["actor"],"controller":event["controller"],"at":event["at"],"receipts":[]}),
    );
}
fn act(item: &mut V, cmd: &V, event: &mut V, d: &V, t: i64) -> Result<()> {
    require(d["eligible"] == true, text(&d["reason"]))?;
    if let Some(s) = cmd.get("support") {
        require(*s == d["support"], "Stale supporting evidence.")?;
    }
    let outcome = outcome(cmd);
    require(has(&d["outcomes"], outcome), "Unsupported action outcome.")?;
    let action = text(&d["id"]);
    *event = merge(
        event,
        &json!({"outcome":outcome,"action":action,"support":d["support"],"role":d["role"],"profiles":d["evidence"],"readRevision":cmd["revision"]}),
    );
    if let Some(end) = cmd.get("validUntil") {
        let end = instant(text(end))?;
        require(end > t, "Evidence already expired.")?;
        event["validUntil"] = json!(iso(end));
    }
    if d["current"] == true {
        let prior = item["facts"][action]["id"].clone();
        invalidate(item, &[prior]);
    }
    match outcome {
        "accept" => {
            if let Some(effect) = d.get("effect") {
                require(
                    !arr(&item["effects"])
                        .iter()
                        .any(|e| e["action"] == action && e["status"] == "reconciliation"),
                    "Reconcile the prior effect before authorizing another.",
                )?;
                add_effect(item, event, text(effect));
            }
            item["facts"][action] = event.clone();
            if item["returned"]["action"] == action
                || arr(&item["returned"]["support"])
                    .iter()
                    .any(|id| !facts(item).any(|f| f["id"] == *id))
            {
                item["returned"] = V::Null;
            }
        }
        "return" => item["returned"] = event.clone(),
        _ => {
            if d.get("effect").is_some() {
                add_effect(item, event, "decision-notice");
            }
            item["denial"] = event.clone();
            item["appeal"] = V::Null;
        }
    }
    Ok(())
}

fn special(item: &mut V, cmd: &V, event: &mut V, ctx: &V) -> Result<()> {
    let access = permissions(item, &ctx["actor"], text(&ctx["now"]))?;
    match text(&cmd["type"]) {
        "case.appeal" => {
            require(
                access["appeal"] == true,
                "Only a participant can appeal an open denial.",
            )?;
            event["support"] = json!([item["denial"]["id"]]);
            event["outcome"] = json!("pending");
            let mut chain = HashSet::from([text(&item["denial"]["id"])]);
            let history = arr(&item["history"]);
            for e in history.iter().rev() {
                if chain.contains(text(&e["id"])) {
                    chain.extend(arr(&e["support"]).iter().map(text));
                }
            }
            let mut excluded = vec![event["controller"].clone()];
            for e in history {
                if chain.contains(text(&e["id"])) && !excluded.contains(&e["controller"]) {
                    excluded.push(e["controller"].clone());
                }
            }
            item["appeal"] = merge(event, &json!({"excluded":excluded}));
        }
        "case.resolve" => {
            require(
                access["resolve"] == true,
                "An independent appeals officer is required.",
            )?;
            require(
                matches!(text(&cmd["outcome"]), "reopen" | "affirm"),
                "Select an appeal disposition.",
            )?;
            event["support"] = json!([item["appeal"]["id"], item["denial"]["id"]]);
            event["outcome"] = cmd["outcome"].clone();
            item["appeal"]["outcome"] = event["outcome"].clone();
            item["appeal"]["resolution"] = event["id"].clone();
            if event["outcome"] == "reopen" {
                item["returned"] = item["denial"].take();
            }
        }
        "case.effect" => {
            let id = text(&cmd["effectId"]);
            let disposition = text(&cmd["outcome"]);
            require(
                has(&access["effects"][id], disposition),
                "An independent reconciler and an unsettled delivery are required.",
            )?;
            let effect = item["effects"]
                .as_array_mut()
                .and_then(|xs| xs.iter_mut().find(|e| e["id"] == id))
                .ok_or_else(|| err(422, "Unknown effect."))?;
            event["support"] = json!([effect["source"]]);
            event["outcome"] = cmd["outcome"].clone();
            event["effectId"] = effect["id"].clone();
            push(&mut effect["receipts"], event["id"].clone());
            effect["status"] = json!(match disposition {
                "confirm" => "confirmed",
                "cancel" => "cancelled",
                _ => "uncertain",
            });
            effect["updatedAt"] = event["at"].clone();
        }
        _ => return Err(err(422, "Unknown case command.")),
    }
    Ok(())
}

pub fn error_code(e: &Error) -> &'static str {
    let msg = e.message.as_str();
    if msg.starts_with("Stale ") {
        "stale"
    } else if msg.starts_with("A current principal")
        || msg.starts_with("Only a participant")
        || msg.starts_with("An independent")
    {
        "forbidden"
    } else if [
        "A disposition ",
        "Requires ",
        "Revise ",
        "An active assignment ",
        "Reconcile ",
    ]
    .iter()
    .any(|s| msg.starts_with(s))
    {
        "blocked"
    } else if msg == "Case not found." {
        "not-found"
    } else if matches!(msg, "Case ID already exists." | "Duplicate request ID.") {
        "conflict"
    } else {
        "invalid"
    }
}
pub fn apply(state: &mut V, cmd: &V, ctx: &V) -> Result<()> {
    transition(state, cmd, ctx).map(|_| ())
}
pub fn transition(state: &mut V, cmd: &V, ctx: &V) -> Result<V> {
    let actor = &ctx["actor"];
    let now = text(&ctx["now"]);
    let t = instant(now)?;
    require(
        active(actor, t),
        "A current principal with a known controller is required.",
    )?;
    let id = text(&ctx["id"]);
    require(!id.is_empty(), "Missing request ID.")?;
    let typ = text(&cmd["type"]);
    let opening = typ == "case.open";
    let case_id = if opening && cmd["caseId"].is_null() {
        id
    } else {
        text(&cmd["caseId"])
    };
    require(
        (1..=128).contains(&case_id.len())
            && case_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')),
        "Invalid case ID.",
    )?;
    let idx = arr(&state["items"]).iter().position(|c| c["id"] == case_id);
    let mut item = if opening {
        require(idx.is_none(), "Case ID already exists.")?;
        let def = find(&ctx["definitions"], "object", text(&cmd["process"]))
            .ok_or_else(|| err(422, "Invalid process definition."))?;
        validate_definition(def)?;
        let title = field(&cmd["title"], "Case title", 180)?;
        json!({"id":case_id,"title":title,"definition":def,"lock":hash(def),"openedBy":actor["id"],"createdAt":now,"history":[],"revision":0,"facts":{},"status":"open","effects":[]})
    } else {
        let original = &state["items"][idx.ok_or_else(|| err(422, "Case not found."))?];
        require(
            find(&original["history"], "id", id).is_none(),
            "Duplicate request ID.",
        )?;
        require(
            t >= instant(text(&original["updatedAt"]))?,
            "Clock predates case history.",
        )?;
        let projected = project(original, now)?;
        require(
            projected["lock"] == hash(&projected["definition"]),
            "Pinned process does not match its lock.",
        )?;
        projected
    };
    let evidence = if opening {
        text(&item["title"])
    } else {
        field(&cmd["evidence"], "Evidence", 16384)?
    };
    let mut event = json!({"id":id,"caseId":case_id,"type":typ,"action":typ.strip_prefix("case.").unwrap_or_default(),"actor":actor["id"],"controller":actor["controller"],"at":now,"revision":num(&item["revision"])+1,"evidence":evidence,"support":[],"invalidated":[],"outcome":"open"});
    if let Some(i) = idx {
        let decision = if typ == "case.act" {
            let step = find(&item["definition"]["actions"], "id", text(&cmd["action"]))
                .ok_or_else(|| err(422, "Unknown action."))?;
            gate(&item, step, actor, t)
        } else {
            V::Null
        };
        check_revision(&item, cmd, &decision)?;
        if decision.is_null() {
            special(&mut item, cmd, &mut event, ctx)?
        } else {
            act(&mut item, cmd, &mut event, &decision, t)?
        }
        let mut invalidated: Vec<&str> = facts(&state["items"][i])
            .filter(|f| item["facts"][text(&f["action"])]["id"] != f["id"])
            .map(|f| text(&f["action"]))
            .collect();
        invalidated.sort_unstable();
        event["invalidated"] = json!(invalidated);
        // Materialize the same final event in the history and current disposition.
        if typ == "case.act" {
            match text(&event["outcome"]) {
                "accept" => item["facts"][text(&event["action"])] = event.clone(),
                "return" => item["returned"] = event.clone(),
                _ => item["denial"] = event.clone(),
            }
        }
    }
    item["revision"] = event["revision"].clone();
    item["updatedAt"] = json!(now);
    push(&mut item["history"], event.clone());
    update_status(&mut item);
    if let Some(i) = idx {
        state["items"][i] = item
    } else {
        push(&mut state["items"], item)
    }
    Ok(event)
}

#[cfg(test)]
mod tests {
    use super::*;
    const NOW: &str = "2026-01-01T00:00:00.000Z";
    const LATER: &str = "2026-01-02T00:00:00.000Z";
    struct Trial {
        state: V,
        definition: V,
    }
    impl Trial {
        fn new(process: &str) -> Self {
            let input = match process {
                "permit" => include_str!("../../examples/permit.json"),
                "purchase" => include_str!("../../examples/purchase.json"),
                _ => include_str!("../../examples/release.json"),
            };
            Self {
                state: initial(),
                definition: serde_json::from_str(input).unwrap(),
            }
        }
        fn item(&self) -> &V {
            &self.state["items"][0]
        }
        fn step(&mut self, s: &str, opts: V) -> Result<V> {
            let mut words = s.split(':');
            let id = words.next().unwrap();
            let step = words.next().unwrap();
            let (kind, roles) = match id {
                "ian" => ("person", "owner applicant buyer"),
                "maya" => ("person", "examiner appeals"),
                "eli" => ("person", "director reconciler"),
                "sol" => ("person", "officer reconciler"),
                "ada" => ("person", "appeals"),
                "atlas" => ("agent", "developer analyst"),
                "ledger" => ("system", "cashier controller"),
                "forge" => ("system", "runner"),
                "sage" => ("agent", "reviewer"),
                _ => ("person", "member"),
            };
            let actor = json!({"id":id,"kind":kind,"roles":roles.split(' ').collect::<Vec<_>>(),"controller":id});
            let revision = num(&self.item()["revision"]);
            let typ = match step {
                "open" | "appeal" | "resolve" | "effect" => format!("case.{step}"),
                _ => "case.act".to_string(),
            };
            let cmd = merge(
                &json!({"type":typ,"caseId":"case","title":"Example","process":self.definition["object"],"evidence":"test","revision":revision,"action":step,"outcome":words.next(),"effectId":"e5"}),
                &opts,
            );
            let ctx = json!({"actor":actor,"id":format!("e{}",revision+1),"definitions":[self.definition],"now":NOW});
            let prior = self.state.clone();
            let result = transition(&mut self.state, &cmd, &ctx);
            if result.is_err() {
                assert_eq!(prior, self.state);
            }
            result
        }
        fn run(&mut self, steps: &str) {
            for s in steps.split_whitespace() {
                self.step(s, json!({})).unwrap();
            }
        }
    }

    // Expected hashes were calculated independently by the original process/1
    // implementation. Check the entire pin, history, facts and outbox together.
    #[test]
    fn concurrent_siblings_bind_support_and_correction_cancels_effect() {
        let mut trial = Trial::new("release");
        trial.run("ian:open atlas:implement sage:review");
        assert!(trial
            .step("forge:test", json!({"revision":2,"support":["x"]}))
            .is_err());
        trial
            .step("forge:test", json!({"revision":2,"support":["e2"]}))
            .unwrap();
        assert!(trial.step("ian:authorize", json!({"revision":2})).is_err());
        trial.run("ian:authorize atlas:implement");
        assert_eq!(trial.item()["effects"][0]["status"], "cancelled");
        assert_eq!(
            hash(&trial.state),
            "sha256:835d4645995e75b9a5ebbdf5f3cbfe7a197f5c21afb9201708abeb345d854b97"
        );
    }
    #[test]
    fn independent_appeal_and_return_preserve_payment() {
        let mut trial = Trial::new("permit");
        trial.run("ian:open ian:submit ledger:pay maya:inspect sol:decide:deny eli:effect:confirm");
        assert!(trial.step("ledger:appeal", json!({})).is_err());
        trial.run("ian:appeal");
        assert!(trial.step("maya:resolve:reopen", json!({})).is_err());
        trial.run("ada:resolve:reopen");
        assert!(trial.step("sol:decide", json!({})).is_err());
        trial.run("ian:submit maya:inspect sol:decide");
        assert_eq!(trial.item()["facts"]["pay"]["id"], "e3");
        assert_eq!(
            hash(&trial.state),
            "sha256:6c662ddb87b69c6e4bf78da220e4b7dd74b0864468faa75791c1ee70c93817af"
        );
    }
    #[test]
    fn uncertain_delivery_blocks_reissue() {
        let mut trial = Trial::new("purchase");
        trial.run("ian:open ian:quote atlas:forecast ledger:reconcile eli:approve");
        assert!(trial.step("eli:effect:uncertain", json!({})).is_err());
        trial.run("sol:effect:uncertain ian:quote atlas:forecast ledger:reconcile");
        assert!(trial.step("eli:approve", json!({})).is_err());
        trial.run("sol:effect:cancel eli:approve");
        assert_eq!(
            hash(&trial.state),
            "sha256:26e6a9092b8532a0561ecc009e3a6f506b2e2f04abba7c24b80ab98dd4140901"
        );
    }
    #[test]
    fn pinned_and_atomic() {
        let mut t = Trial::new("release");
        t.run("ian:open");
        t.definition["actions"][0]["role"] = json!("owner");
        assert!(t.step("ian:implement", json!({})).is_err());
        assert!(t.step("atlas:implement", json!({"evidence":" "})).is_err());
        t.run("atlas:implement");
        t.state["items"][0]["definition"]["actions"][0]["role"] = json!("owner");
        assert!(t.step("sage:review", json!({})).is_err());
    }
    #[test]
    fn return_requires_revision() {
        let mut t = Trial::new("permit");
        t.run("ian:open ian:submit maya:inspect:return");
        assert_eq!(t.item()["status"], "returned");
        assert!(t.step("maya:inspect", json!({})).is_err());
        t.run("ian:submit maya:inspect");
        assert_eq!(t.item()["status"], "open");
    }
    #[test]
    fn expiry_is_projected_without_mutation() {
        let mut t = Trial::new("release");
        t.run("ian:open atlas:implement");
        t.step("sage:review", json!({"validUntil":LATER})).unwrap();
        t.run("forge:test ian:authorize");
        let later = project(t.item(), LATER).unwrap();
        assert_eq!(later["status"], "open");
        assert_eq!(later["effects"][0]["status"], "cancelled");
        assert_eq!(t.item()["status"], "completed");
    }
    #[test]
    fn confirmed_effect_needs_reconciliation() {
        let mut t = Trial::new("release");
        t.run("ian:open atlas:implement sage:review forge:test ian:authorize eli:effect:confirm");
        assert!(t.step("ian:authorize:deny", json!({})).is_err());
        t.run("sage:review");
        assert_eq!(t.item()["effects"][0]["status"], "reconciliation");
    }
}
