use super::{hash, json, text, HashSet, V};
fn at(x: &V) -> i64 {
    let dt = super::OffsetDateTime::parse(text(x), &super::Rfc3339).unwrap();
    dt.unix_timestamp() * 1000 + i64::from(dt.millisecond())
}
fn list(x: &V) -> &[V] {
    x.as_array().map_or(&[], Vec::as_slice)
}
fn join(xs: &[V]) -> String {
    xs.iter().map(text).collect::<Vec<_>>().join(", ")
}
fn active(a: &V, t: i64) -> bool {
    !a["id"].as_str().unwrap_or("").is_empty()
        && !a["controller"].as_str().unwrap_or("").is_empty()
        && matches!(a["kind"].as_str(), Some("person" | "agent" | "system"))
        && a["active"] != false
        && a["revoked"] != true
        && a["suspended"] != true
        && (a["validFrom"].is_null() || at(&a["validFrom"]) <= t)
        && (a["validUntil"].is_null() || t < at(&a["validUntil"]))
}
fn closure(facts: &V, t: i64, replace: Option<&str>) -> HashSet<String> {
    let mut removed = HashSet::new();
    loop {
        let n = removed.len();
        for (name, f) in facts.as_object().unwrap() {
            if Some(name.as_str()) == replace
                || (!f["validUntil"].is_null() && at(&f["validUntil"]) <= t)
                || list(&f["support"])
                    .iter()
                    .any(|x| removed.contains(text(x)))
            {
                removed.insert(text(&f["id"]).to_owned());
            }
        }
        if removed.len() == n {
            return removed;
        }
    }
}
pub fn evaluate(v: &V) -> V {
    let item = &v["item"];
    let a = &v["actor"];
    let now = at(&v["now"]);
    let original = &item["facts"];
    let mut facts = original.clone();
    let lost = closure(original, now, None);
    facts
        .as_object_mut()
        .unwrap()
        .retain(|_, f| !lost.contains(text(&f["id"])));
    let mut result = vec![];
    for src in list(&item["definition"]["actions"]) {
        let id = text(&src["id"]);
        let kind = text(&src["kind"]);
        let role = text(&src["role"]);
        let deps = list(&src["requires"]);
        let indep = list(&src["independentOf"]);
        let (mut support, mut missing) = (vec![], vec![]);
        for d in deps {
            if let Some(f) = facts.get(text(d)) {
                support.push(f["id"].clone())
            } else {
                missing.push(d.clone())
            }
        }
        let mut outcomes = vec!["accept"];
        if !deps.is_empty() {
            outcomes.push("return");
            if kind == "person" {
                outcomes.push("deny")
            }
        }
        let returned = &item["returned"];
        let blocked = returned["action"] == id
            && list(&returned["support"])
                .iter()
                .all(|s| support.contains(s));
        let independent = indep.iter().all(|d| {
            let f = &facts[text(d)];
            !f["controller"].is_null()
                && f["controller"] != ""
                && f["controller"] != a["controller"]
                && f["actor"] != a["id"]
        });
        let mut uncertain = false;
        let mut confirmed = false;
        if !src["effect"].is_null() {
            for e in list(&item["effects"]) {
                let mut status = text(&e["status"]);
                if lost.contains(text(&e["source"]))
                    && e["superseded"] != true
                    && !matches!(status, "cancelled" | "queued")
                {
                    status = "reconciliation"
                }
                uncertain |= e["action"] == id && matches!(status, "reconciliation" | "uncertain");
                confirmed |= status == "confirmed" && e["source"] == facts[id]["id"];
            }
        }
        let reason = if !item["denial"].is_null() {
            "A disposition is on record. Reopen through independent appeal.".into()
        } else if !missing.is_empty() {
            format!("Requires {}.", join(&missing))
        } else if blocked {
            "Revise supporting evidence before resubmission.".into()
        } else if !active(a, now) {
            "An active assignment and known controller are required.".into()
        } else if kind != a["kind"] || !list(&a["roles"]).contains(&src["role"]) {
            format!("Requires {kind} role {role}.")
        } else if !independent {
            format!("Requires a controller independent of {}.", join(indep))
        } else if uncertain {
            "Reconcile the prior effect before authorizing another.".into()
        } else if confirmed {
            "Revise supporting evidence and reconcile the confirmed effect first.".into()
        } else {
            String::new()
        };
        let mut step = src.clone();
        step["eligible"] = json!(reason.is_empty());
        step["reason"] = json!(reason);
        step["current"] = json!(facts.get(id).is_some());
        step["outcomes"] = json!(outcomes);
        step["support"] = json!(support);
        result.push(step)
    }
    let cmd = &v["cmd"];
    if cmd.is_null() {
        return V::Array(result);
    }
    let fail = |msg: &str| json!({"error":msg});
    if !active(a, now) {
        return fail("A current principal with a known controller is required.");
    }
    if now < at(&item["updatedAt"]) {
        return fail("Clock predates case history.");
    }
    if hash(&item["definition"]) != item["lock"] {
        return fail("Pinned process does not match its lock.");
    }
    let evidence = cmd["evidence"].as_str().unwrap_or("");
    if evidence.trim().is_empty() || evidence.encode_utf16().count() > 16384 {
        return fail("Evidence is required (maximum 16384 characters).");
    }
    let history = list(&item["history"]);
    if history.iter().any(|e| e["id"] == v["id"]) {
        return fail("Duplicate request ID.");
    }
    let Some(step) = result.iter().find(|s| s["id"] == cmd["action"]) else {
        return fail("Unknown action.");
    };
    let outcome = cmd["outcome"].as_str().unwrap_or("accept");
    let rev = item["revision"].as_u64().unwrap();
    let read = cmd["revision"].as_u64().unwrap_or(0);
    let support = list(&step["support"]);
    if read != rev {
        let merge = read > 0
            && read < rev
            && step["effect"].is_null()
            && step["current"] == false
            && !support.is_empty()
            && step["kind"] != "person"
            && outcome == "accept"
            && cmd["support"].is_array()
            && history.iter().all(|e| {
                e["revision"].as_u64().unwrap() <= read
                    || (e["type"] == "case.act"
                        && e["outcome"] == "accept"
                        && e["action"] != cmd["action"]
                        && list(&e["invalidated"]).is_empty()
                        && e["effectId"].is_null()
                        && !support.contains(&e["id"]))
            });
        if !merge {
            return fail("Stale case revision. Refresh and review the current evidence.");
        }
    }
    if step["eligible"] != true {
        return fail(text(&step["reason"]));
    }
    if cmd.get("support").is_some() && cmd["support"] != step["support"] {
        return fail("Stale supporting evidence.");
    }
    if !list(&step["outcomes"]).contains(&json!(outcome)) {
        return fail("Unsupported action outcome.");
    }
    let mut e = json!({"id":v["id"],"caseId":item["id"],"actor":a["id"],"controller":a["controller"],"type":"case.act","at":v["now"],"revision":rev+1,"support":support,"readRevision":read,"evidence":evidence.trim(),"action":step["id"],"role":step["role"],"profiles":step["evidence"],"outcome":outcome});
    if !cmd["validUntil"].is_null() {
        let end = at(&cmd["validUntil"]);
        if end <= now {
            return fail("Evidence already expired.");
        }
        e["validUntil"] = json!(super::canonical_time(
            super::OffsetDateTime::from_unix_timestamp_nanos(i128::from(end) * 1_000_000).unwrap()
        ));
    }
    if !step["effect"].is_null() && outcome != "return" {
        e["effectId"] = v["id"].clone()
    }
    if !step["effect"].is_null()
        && outcome == "accept"
        && list(&item["effects"]).iter().any(|prior| {
            prior["action"] == step["id"]
                && prior["status"] == "confirmed"
                && prior["superseded"] != true
        })
    {
        return fail("Reconcile the prior effect before authorizing another.");
    }
    let lost = closure(original, now, step["id"].as_str());
    let mut invalid: Vec<_> = original
        .as_object()
        .unwrap()
        .iter()
        .filter(|(_, f)| lost.contains(text(&f["id"])))
        .map(|(k, _)| k)
        .collect();
    invalid.sort();
    e["invalidated"] = json!(invalid);
    json!({"event":e})
}
