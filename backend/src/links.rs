//! Mandatory, version-pinned cross-case support. Check authorization against
//! the current projection, but record each withdrawal in the durable history.
use crate::{cases, common::*};
use std::collections::{HashMap, HashSet, VecDeque};

pub fn init(_state: &mut V, _user: &V, _options: &V) -> Result<()> {
    Ok(())
}

fn reliant(cmd: &V) -> bool {
    cmd["type"] == "case.act" && cmd["outcome"] != "return"
}

pub fn first_party(state: &V, item: &V) -> bool {
    item["assurance"] == "first-party"
        || ["drafts", "releases"].iter().any(|&field| {
            arr(&state["designer"][field])
                .iter()
                .any(|d| d["process"] == item["definition"]["object"] && d["firstParty"] == true)
        })
}

fn slot(link: &V) -> (&str, &str) {
    (text(&link["caseId"]), text(&link["action"]))
}

const CHANGED: &str = "Linked evidence changed, expired or unavailable. Refresh the case.";

fn inspect(state: &V, cmd: &V, ctx: &V) -> Result<(Vec<V>, Option<i64>)> {
    let items = arr(&state["cases"]["items"]);
    let links = arr(&cmd["links"]);
    let index: HashMap<_, _> = items.iter().map(|item| (text(&item["id"]), item)).collect();
    let (id, action) = slot(cmd);
    let msg = "Expected at most 24 linked facts.";
    let item = *index.get(id).ok_or_else(|| err(422, msg))?;
    require(
        (cmd.get("links").is_none() || cmd["links"].is_array()) && links.len() <= 24,
        msg,
    )?;
    require(
        links.is_empty() || !first_party(state, item),
        "First-party cases cannot rely on external cases.",
    )?;
    let mut slots = HashSet::new();
    let mut pins = Vec::new();
    let mut queue = VecDeque::new();
    for link in links {
        let (parent, step) = slot(link);
        require(
            parent != id
                && link["action"].is_string()
                && !text(&link["eventId"]).is_empty()
                && slots.insert((parent, step)),
            "Invalid or duplicate evidence link.",
        )?;
        let source = *index.get(parent).ok_or_else(|| err(422, CHANGED))?;
        require(
            !first_party(state, source),
            "First-party evidence cannot authorize another case.",
        )?;
        let projected = cases::project(source, text(&ctx["now"]))?;
        let fact = &projected["facts"][step];
        require(fact["id"] == link["eventId"], CHANGED)?;
        pins.push(json!({"caseId":source["id"],"action":fact["action"],"eventId":fact["id"]}));
        queue.push_back((parent, step));
    }
    for prior in arr(&item["requiredLinks"][action]) {
        require(
            slots.contains(&slot(prior)),
            "Provide fresh versions of all linked evidence.",
        )?;
    }
    // Walk local prerequisites too. A local parent can link back across cases.
    let mut seen = HashSet::new();
    let mut until: Option<i64> = None;
    while let Some((parent, step)) = queue.pop_front() {
        if !seen.insert((parent, step)) {
            continue;
        }
        require((parent, step) != (id, action), "Cyclic case dependency.")?;
        let source = *index.get(parent).ok_or_else(|| err(422, CHANGED))?;
        let expiry = &source["facts"][step]["validUntil"];
        if !expiry.is_null() {
            let time = parse_time(expiry);
            until = Some(until.map_or(time, |t| t.min(time)));
        }
        let rule =
            find(&source["definition"]["actions"], "id", step).ok_or_else(|| err(422, CHANGED))?;
        queue.extend(arr(&rule["requires"]).iter().map(|p| (parent, text(p))));
        queue.extend(arr(&source["requiredLinks"][step]).iter().map(slot));
    }
    Ok((pins, until))
}

fn withdraw(item: &mut V, seeds: &[V], ctx: &V, reason: &str, explicit: bool) {
    let prior = item["facts"].clone();
    cases::invalidate(item, seeds);
    let mut invalidated: Vec<_> = prior
        .as_object()
        .into_iter()
        .flat_map(|m| m.keys())
        .filter(|k| item["facts"].get(k.as_str()).is_none())
        .collect();
    invalidated.sort();
    let revision = num(&item["revision"]);
    let (id, kind, action, outcome) = if explicit {
        (ctx["id"].clone(), "case.revoke", "revoke", "revoked")
    } else {
        (
            json!(format!(
                "linked:{}:{}:{}",
                text(&ctx["id"]),
                text(&item["id"]),
                revision
            )),
            "case.invalidate",
            "linked evidence",
            "invalidated",
        )
    };
    item["updatedAt"] = ctx["now"].clone();
    item["revision"] = json!(revision + 1);
    let event = json!({"id":id,"caseId":item["id"],"type":kind,"action":action,
        "actor":ctx["actor"]["id"],"controller":ctx["actor"]["controller"],"at":ctx["now"],
        "revision":revision+1,"outcome":outcome,"evidence":reason,"support":seeds,"invalidated":invalidated});
    push(&mut item["history"], event);
    cases::update_status(item);
}

pub fn apply(state: &mut V, cmd: &V, ctx: &V) -> Result<bool> {
    require(
        cmd.get("links").is_none() || reliant(cmd),
        "Only accepted facts and decisions can link evidence.",
    )?;
    if reliant(cmd) {
        inspect(state, cmd, ctx)?;
    }
    if cmd["type"] != "case.revoke" {
        return Ok(false);
    }
    let item = state["cases"]["items"]
        .as_array_mut()
        .and_then(|items| {
            items
                .iter_mut()
                .find(|c| c["id"] == cmd["caseId"] && c["revision"] == cmd["revision"])
        })
        .ok_or_else(|| err(422, "Stale case revision."))?;
    let projected = cases::project(item, text(&ctx["now"]))?;
    let fact = &projected["facts"][text(&cmd["action"])];
    require(
        !text(&fact["id"]).is_empty() && fact["id"] == cmd["eventId"],
        "Evidence is no longer current.",
    )?;
    let actor = &ctx["actor"];
    require(
        actor["kind"] == "person"
            && actor["revoked"] != true
            && actor["suspended"] != true
            && actor["active"] != false
            && (actor["id"] == fact["actor"] || has(&actor["roles"], "steward")),
        "Only the issuing person or a steward can revoke evidence.",
    )?;
    let reason = text(&cmd["evidence"]);
    require(
        !reason.trim().is_empty() && reason.encode_utf16().count() <= 16384,
        "Provide a reason for revocation.",
    )?;
    withdraw(
        item,
        std::slice::from_ref(&fact["id"]),
        ctx,
        reason.trim(),
        true,
    );
    Ok(true)
}

pub fn after_apply(state: &mut V, cmd: &V, ctx: &V) -> Result<()> {
    if reliant(cmd) && !arr(&cmd["links"]).is_empty() {
        let (pins, until) = inspect(state, cmd, ctx)?;
        let item = state["cases"]["items"]
            .as_array_mut()
            .and_then(|items| items.iter_mut().find(|c| c["id"] == cmd["caseId"]))
            .ok_or_else(|| err(422, CHANGED))?;
        let action = text(&cmd["action"]);
        let fact = if cmd["outcome"] == "deny" {
            &mut item["denial"]
        } else {
            &mut item["facts"][action]
        };
        require(fact["id"] == ctx["id"], "Linked evidence was not accepted.")?;
        fact["links"] = json!(pins);
        if let Some(t) = until {
            if fact["validUntil"].is_null() || parse_time(&fact["validUntil"]) > t {
                fact["validUntil"] = json!(iso(t));
            }
        }
        let fact = fact.clone();
        let last = item["history"]
            .as_array_mut()
            .and_then(|h| h.last_mut())
            .ok_or_else(|| err(422, CHANGED))?;
        *last = merge(last, &fact);
        item["requiredLinks"][action] =
            V::Array(pins.iter().map(|p| omit(p, &["eventId"])).collect());
    }
    let Some(items) = state["cases"]["items"].as_array_mut() else {
        return Ok(());
    };
    if !items.iter().any(|c| !c["requiredLinks"].is_null()) {
        return Ok(());
    }
    // Simultaneous rounds make invalidation history independent of case ordering.
    loop {
        let mut current = HashMap::new();
        for item in items.iter() {
            let mut projected = cases::project(item, text(&ctx["now"]))?;
            current.insert(text(&item["id"]).to_owned(), projected["facts"].take());
        }
        let mut changed = false;
        for item in items.iter_mut() {
            let mut stale: Vec<_> = item["facts"]
                .as_object()
                .into_iter()
                .flat_map(|m| m.values())
                .filter(|f| {
                    arr(&f["links"]).iter().any(|link| {
                        let (case, step) = slot(link);
                        current
                            .get(case)
                            .is_none_or(|facts| facts[step]["id"] != link["eventId"])
                    })
                })
                .collect();
            if stale.is_empty() {
                continue;
            }
            // Keep the original acceptance order even with sorted JSON maps.
            stale.sort_by_key(|f| num(&f["revision"]));
            let seeds: Vec<_> = stale.iter().map(|f| f["id"].clone()).collect();
            withdraw(
                item,
                &seeds,
                ctx,
                "Linked evidence withdrawn, superseded or expired.",
                false,
            );
            changed = true;
        }
        if !changed {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const NOW: &str = "2026-01-01T00:00:00.000Z";
    const EXPIRES: &str = "2026-01-01T00:01:00.000Z";

    fn trial() -> V {
        let mut state = json!({"cases":cases::initial(),"designer":{"drafts":[]}, "seq":0});
        for id in ["a", "b", "c"] {
            run(&mut state, id, "", json!({})).unwrap();
        }
        state
    }
    fn item<'a>(state: &'a V, id: &str) -> &'a V {
        find(&state["cases"]["items"], "id", id).unwrap()
    }
    fn run(state: &mut V, id: &str, action: &str, extra: V) -> Result<V> {
        let mut next = state.clone();
        next["seq"] = json!(num(&state["seq"]) + 1);
        let mut steps = vec![];
        for step in ["source", "paid", "result"] {
            let mut rule = json!({"id":step,"requires":[],"role":"operator","kind":"person","evidence":["record"],"independentOf":[]});
            if step == "result" {
                rule["requires"] = json!(["source"]);
                rule["effect"] = json!("issue");
            }
            steps.push(rule);
        }
        let actor = extra["who"].as_str().unwrap_or("operator");
        let ctx = json!({"now":extra["at"].as_str().unwrap_or(NOW),"id":format!("event{}",next["seq"]),
            "definitions":[{"object":"form","profile":"process/1","actions":steps}],
            "actor":{"id":actor,"kind":"person","roles":["operator"],"controller":actor}});
        let cmd = if action.is_empty() {
            json!({"type":"case.open","caseId":id,"process":"form","title":format!("Case {id}")})
        } else {
            merge(
                &json!({"type":"case.act","caseId":id,"action":action,"revision":item(state,id)["revision"],"evidence":"Record"}),
                &omit(&extra, &["who", "at"]),
            )
        };
        if !apply(&mut next, &cmd, &ctx)? {
            cases::apply(&mut next["cases"], &cmd, &ctx)?;
        }
        after_apply(&mut next, &cmd, &ctx)?;
        *state = next;
        Ok(json!({"caseId":id,"action":action,"eventId":ctx["id"]}))
    }

    #[test]
    fn only_related_facts_and_effects_are_withdrawn() -> Result<()> {
        let mut s = trial();
        let a = run(&mut s, "a", "source", json!({}))?;
        run(&mut s, "b", "source", json!({"links":[a]}))?;
        let b = run(&mut s, "b", "result", json!({}))?;
        run(&mut s, "c", "source", json!({"links":[b]}))?;
        run(&mut s, "c", "result", json!({}))?;
        run(&mut s, "c", "paid", json!({}))?;
        run(&mut s, "a", "paid", json!({}))?;
        assert_eq!(item(&s, "c")["status"], "completed");
        // Golden digests recorded from the original signed-state evaluator.
        assert_eq!(
            hash(&s["cases"]),
            "sha256:a423c9e631d18a7d56627437e6ff8a2cfbcb63125e8e0f1870b84369269f1e85"
        );
        let replacement = run(&mut s, "a", "source", json!({}))?;
        assert_eq!(
            hash(&s["cases"]),
            "sha256:f9598f52ba0b62711dab7fc2d2eadaf5a7697db0150bff0c29dfb6a5fc473390"
        );
        for id in ["b", "c"] {
            let c = item(&s, id);
            assert_eq!(c["effects"][0]["status"], "cancelled");
            let event = arr(&c["history"]).last().unwrap();
            assert_eq!(event["invalidated"], json!(["result", "source"]));
            assert_eq!(event["type"], "case.invalidate");
        }
        assert!(item(&s, "c")["facts"]["paid"].is_object());
        assert!(run(&mut s, "b", "source", json!({})).is_err());
        assert!(run(&mut s, "b", "source", json!({"links":[a]})).is_err());
        run(&mut s, "b", "source", json!({"links":[replacement]}))?;
        assert!(run(&mut s, "c", "source", json!({"links":[b]})).is_err());
        Ok(())
    }

    #[test]
    fn cycles_revocation_and_first_party_isolation() -> Result<()> {
        let mut s = trial();
        let a = run(&mut s, "a", "source", json!({}))?;
        s["designer"]["drafts"] = json!([{"process":"form","firstParty":true}]);
        assert!(run(&mut s, "b", "source", json!({"links":[a]})).is_err());
        s["designer"]["drafts"] = json!([]);
        assert!(run(&mut s, "b", "source", json!({"links":[a,a]})).is_err());
        run(&mut s, "b", "source", json!({"links":[a]}))?;
        let child = run(&mut s, "b", "result", json!({}))?;
        assert!(run(&mut s, "a", "source", json!({"links":[child]}))
            .unwrap_err()
            .message
            .contains("Cyclic"));
        let revoke = json!({"type":"case.revoke","eventId":a["eventId"]});
        assert!(run(
            &mut s,
            "a",
            "source",
            merge(&revoke, &json!({"who":"other"}))
        )
        .is_err());
        run(&mut s, "a", "source", revoke.clone())?;
        assert!(run(&mut s, "a", "source", revoke).is_err());
        assert!(item(&s, "b")["facts"]["source"].is_null());
        Ok(())
    }

    #[test]
    fn expiry_crosses_local_and_remote_edges_without_a_timer() -> Result<()> {
        let mut s = trial();
        run(&mut s, "a", "source", json!({"validUntil":EXPIRES}))?;
        let a = run(&mut s, "a", "result", json!({}))?;
        run(&mut s, "b", "source", json!({"links":[a]}))?;
        let b = run(&mut s, "b", "result", json!({}))?;
        run(&mut s, "c", "source", json!({"links":[b]}))?;
        assert_eq!(item(&s, "c")["facts"]["source"]["validUntil"], EXPIRES);
        assert!(cases::project(item(&s, "c"), EXPIRES)?["facts"]["source"].is_null());
        assert!(run(&mut s, "c", "result", json!({"at":EXPIRES})).is_err());
        assert!(run(&mut s, "c", "source", json!({"at":EXPIRES,"links":[b]})).is_err());
        Ok(())
    }

    // Compare projected state with a walk over accepted events only. This
    // oracle never consults mutable facts or generated withdrawal records.
    fn check_projection(s: &V, at: &str) -> Result<Vec<String>> {
        let mut slots = HashMap::new();
        let mut events = HashMap::new();
        let mut actual = vec![];
        for item in arr(&s["cases"]["items"]) {
            for e in arr(&item["history"]) {
                match text(&e["type"]) {
                    "case.act" if e["outcome"] == "accept" => {
                        slots.insert(slot(e), text(&e["id"]));
                        events.insert(text(&e["id"]), e);
                    }
                    "case.revoke" => {
                        slots.remove(&slot(events[text(&e["support"][0])]));
                    }
                    _ => {}
                }
            }
            let projection = cases::project(item, at)?;
            for action in projection["facts"].as_object().unwrap().keys() {
                actual.push(format!("{}#{action}", text(&item["id"])));
            }
        }
        let time = parse_time(&json!(at));
        let mut expected = vec![];
        for (&(case, action), &id) in &slots {
            let mut stack = vec![id];
            let mut seen = HashSet::new();
            let mut valid = true;
            while let Some(parent) = stack.pop() {
                if !seen.insert(parent) {
                    continue;
                }
                let e = events[parent];
                if slots.get(&slot(e)) != Some(&parent)
                    || (!e["validUntil"].is_null() && parse_time(&e["validUntil"]) <= time)
                {
                    valid = false;
                    break;
                }
                stack.extend(arr(&e["support"]).iter().map(text));
                stack.extend(arr(&e["links"]).iter().map(|link| text(&link["eventId"])));
            }
            if valid {
                expected.push(format!("{case}#{action}"))
            }
        }
        actual.sort();
        expected.sort();
        assert_eq!(actual, expected);
        Ok(actual)
    }

    #[test]
    fn sibling_order_matches_independent_history_walk() -> Result<()> {
        for order in [["b", "c"], ["c", "b"]] {
            let mut s = trial();
            let source = run(&mut s, "a", "source", json!({"validUntil":EXPIRES}))?;
            for id in order {
                run(&mut s, id, "source", json!({"links":[source]}))?;
                run(&mut s, id, "result", json!({}))?;
                run(&mut s, id, "paid", json!({}))?;
            }
            check_projection(&s, NOW)?;
            check_projection(&s, EXPIRES)?;
            run(&mut s, "b", "source", json!({"links":[source]}))?;
            check_projection(&s, NOW)?;
            run(
                &mut s,
                "a",
                "source",
                json!({"type":"case.revoke","eventId":source["eventId"]}),
            )?;
            assert_eq!(check_projection(&s, NOW)?, ["b#paid", "c#paid"]);
        }
        Ok(())
    }
}
