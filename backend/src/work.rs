//! Deterministic mission transitions. No provider call occurs inside a write.
use crate::common::*;
use std::collections::HashSet;

fn field(v: &V) -> Result<&str> {
    let s = text(v);
    require(
        !s.trim().is_empty() && s.encode_utf16().count() <= 2000,
        "Enter between 1 and 2,000 characters.",
    )?;
    Ok(s.trim())
}
fn cents(v: &V, min: i64) -> Result<i64> {
    v.as_i64()
        .filter(|n| (min..=1_000_000_000_000).contains(n))
        .ok_or_else(|| err(422, "Enter a valid USD amount."))
}
fn at(items: &V, id: &V) -> Option<usize> {
    arr(items).iter().position(|i| i["id"] == *id)
}
fn lookup<'a>(items: &'a V, id: &V) -> &'a V {
    at(items, id).map(|i| &items[i]).unwrap_or(&V::Null)
}
fn last(items: &V) -> &V {
    arr(items).last().unwrap_or(&V::Null)
}
fn add(v: &mut V, n: i64) {
    *v = json!(num(v) + n)
}
fn unique(items: &V) -> Vec<V> {
    let mut seen = HashSet::new();
    arr(items)
        .iter()
        .filter(|i| seen.insert(text(i)))
        .cloned()
        .collect()
}
fn available(m: &V, t: &V) -> bool {
    num(&m["spent"]) + num(&m["reserved"]) + num(&t["cap"]) <= num(&m["budget"])
}
fn capacity(q: &V, t: &V) -> bool {
    num(&q["used"]) < num(&q["calls"]) && available(q, t)
}
fn scope(a: &V, m: &V, op: &str) -> bool {
    has(&a["scope"]["missionIds"], text(&m["id"])) && has(&a["scope"]["actions"], op)
}
fn can_finish(a: &V) -> bool {
    has(&a["scope"]["actions"], "work.submit") && has(&a["scope"]["actions"], "work.renew")
}
fn known(a: &V) -> bool {
    !text(&a["controller"]).is_empty()
}
fn configure(state: &mut V, c: &V, ctx: &V) -> Result<()> {
    let provider = &c["provider"];
    let workers = &c["workers"];
    require(
        regex::Regex::new(r"^[^\p{Cc}\p{Cf}]{1,80}$")
            .unwrap()
            .is_match(text(provider)),
        "Choose a provider account.",
    )?;
    require(
        cents(&c["budget"], 0).is_ok() && cents(&c["calls"], 0).is_ok(),
        "Use whole, nonnegative quota units.",
    )?;
    require(
        workers.is_array()
            && unique(workers).len() == arr(workers).len()
            && arr(workers).iter().all(|id| {
                let a = lookup(&ctx["actors"], id);
                a["kind"] != "person" && a["scope"].is_object() && a["provider"] == *provider
            }),
        "Choose registered workers for this provider.",
    )?;
    let idx = arr(&state["quotas"])
        .iter()
        .position(|q| q["provider"] == *provider);
    let q = idx.map(|i| state["quotas"][i].clone()).unwrap_or_else(
        || json!({"spent":0,"reserved":0,"used":0,"revision":0,"provider":provider}),
    );
    require(
        num(&c["budget"]) >= num(&q["spent"]) + num(&q["reserved"])
            && num(&c["calls"]) >= num(&q["used"]),
        "Quota cannot discard live commitments.",
    )?;
    let updated = merge(
        &q,
        &json!({"budget":c["budget"],"calls":c["calls"],"workers":workers,"revision":num(&q["revision"])+1,"by":ctx["actor"]["id"],"at":ctx["now"]}),
    );
    if let Some(i) = idx {
        state["quotas"][i] = updated
    } else {
        push(&mut state["quotas"], updated)
    }
    fence_workers(state, &ctx["actors"])
}

// Resolve all dependencies iteratively to avoid recursion on deep task graphs.
fn authorized(state: &V, a: &V, m: &V, t: &V, op: &str) -> Result<usize> {
    require(
        scope(a, m, op) && known(a) && num(&a["scope"]["maxCost"]) >= num(&t["cap"]),
        "Task outside the workload grant.",
    )?;
    let idx = arr(&state["quotas"])
        .iter()
        .position(|q| q["provider"] == a["provider"] && has(&q["workers"], text(&a["id"])))
        .ok_or_else(|| {
            err(
                422,
                "The owner must approve a provider quota for this worker.",
            )
        })?;
    require(
        t["automation"] == true,
        "Automation not authorized for this task.",
    )?;
    let mut visited = HashSet::new();
    let mut pending = vec![t];
    while let Some(dep) = pending.pop() {
        if !visited.insert(text(&dep["id"])) {
            continue;
        }
        require(
            dep["automation"] == true
                && arr(&dep["sources"]).iter().all(|id| {
                    let note = lookup(&m["memory"], id);
                    note["supersededBy"].is_null() && note["audience"] == "workers"
                }),
            "A dependency is restricted to members.",
        )?;
        for id in arr(&dep["requires"]) {
            pending.push(lookup(&m["tasks"], id))
        }
    }
    Ok(idx)
}
fn guard(state: &V, a: &V, m: &V, t: &V, op: &str) -> Result<usize> {
    let idx = authorized(state, a, m, t, op)?;
    let l = &t["lease"];
    require(
        l.is_null()
            || l["provider"] == state["quotas"][idx]["provider"]
                && l["controller"] == a["controller"]
                && l["actor"] == a["id"],
        "Grant no longer covers lease.",
    )?;
    Ok(idx)
}
fn settle(state: &mut V, m: &mut V, t: &V, cost: i64) -> Result<()> {
    let cap = num(&t["cap"]);
    if let Some(provider) = t["lease"]["provider"].as_str() {
        let i = arr(&state["quotas"])
            .iter()
            .position(|q| q["provider"] == provider && num(&q["reserved"]) >= cap)
            .ok_or_else(|| err(422, "Missing provider reservation."))?;
        add(&mut state["quotas"][i]["reserved"], -cap);
        add(&mut state["quotas"][i]["spent"], cost);
    }
    add(&mut m["reserved"], -cap);
    add(&mut m["spent"], cost);
    Ok(())
}

pub fn fence_workers(state: &mut V, actors: &V) -> Result<()> {
    let mut stale = vec![];
    for (i, m) in arr(&state["missions"]).iter().enumerate() {
        for (j, t) in arr(&m["tasks"]).iter().enumerate() {
            if t["status"] != "running" || t["lease"]["provider"].is_null() {
                continue;
            }
            let a = lookup(actors, &t["lease"]["actor"]);
            if !has(&a["roles"], text(&t["role"])) || guard(state, a, m, t, "work.submit").is_err()
            {
                stale.push((i, j))
            }
        }
    }
    for (i, j) in stale {
        let t = &mut state["missions"][i]["tasks"][j];
        t["status"] = json!("uncertain");
        add(&mut t["fence"], 1)
    }
    Ok(())
}
fn visible(state: &V, a: &V, m: &V, t: &V, clock: i64) -> Result<V> {
    require(m["status"] == "active", "Inactive mission.")?;
    let reviewing = t["status"] == "review";
    let action = if reviewing {
        "work.review"
    } else if t["status"] == "ready" {
        "work.claim"
    } else {
        "work.submit"
    };
    let q = &state["quotas"][authorized(state, a, m, t, action)?];
    require(
        has(
            &a["roles"],
            if reviewing {
                "reviewer"
            } else {
                text(&t["role"])
            },
        ),
        "Wrong capability.",
    )?;
    let l = &t["lease"];
    if reviewing {
        require(
            last(&t["results"])["lease"]["controller"] != a["controller"],
            "Shared controller.",
        )?
    } else if t["status"] == "running" {
        guard(state, a, m, t, action)?;
        require(parse_time(&l["until"]) > clock, "Lease expired.")?
    } else {
        require(
            t["status"] == "ready" && can_finish(a) && capacity(q, t) && available(m, t),
            "Unavailable.",
        )?
    }
    let mut out = json!({"missionId":m["id"],"taskId":t["id"],"status":t["status"],"fence":t["fence"],"role":t["role"],"cap":t["cap"],"title":t["title"],"provider":q["provider"]});
    if !l.is_null() {
        out["leaseId"] = l["id"].clone();
        out["until"] = l["until"].clone();
        if !l["dispatchedAt"].is_null() {
            out["dispatchedAt"] = l["dispatchedAt"].clone()
        }
    }
    Ok(out)
}
pub fn offers(state: &V, actor: &V) -> V {
    let mut out = json!([]);
    let clock = millis();
    for m in arr(&state["missions"]) {
        for t in arr(&m["tasks"]) {
            if let Ok(item) = visible(state, actor, m, t, clock) {
                push(&mut out, item)
            }
        }
    }
    out
}
fn evidence(t: &V) -> V {
    let result = last(&t["results"]);
    json!({"id":t["id"],"digest":result["digest"],"body":result["body"],"evidence":result["evidence"]})
}
pub fn context(state: &V, actor: &V, mission_id: &str, task_id: &str) -> Result<V> {
    let m = lookup(&state["missions"], &json!(mission_id));
    let t = lookup(&m["tasks"], &json!(task_id));
    let mut out =
        visible(state, actor, m, t, millis()).map_err(|_| err(422, "Work unavailable."))?;
    if t["status"] == "ready" {
        return Ok(out);
    }
    out["objective"] = m["objective"].clone();
    out["criteria"] = t["criteria"].clone();
    out["sources"] = V::Array(
        arr(&t["sources"])
            .iter()
            .map(|id| {
                let n = lookup(&m["memory"], id);
                json!({"id":id,"body":n["body"],"source":n["source"],"category":n["category"]})
            })
            .collect(),
    );
    out["prerequisites"] = V::Array(
        arr(&t["requires"])
            .iter()
            .map(|id| evidence(lookup(&m["tasks"], id)))
            .collect(),
    );
    if t["status"] == "review" {
        out["result"] = evidence(t)
    } else {
        out["context"] = t["lease"]["context"].clone()
    }
    Ok(out)
}
fn refresh(m: &mut V) {
    let accepted: HashSet<String> = arr(&m["tasks"])
        .iter()
        .filter(|t| t["status"] == "accepted")
        .map(|t| text(&t["id"]).to_owned())
        .collect();
    for t in m["tasks"].as_array_mut().into_iter().flatten() {
        if matches!(text(&t["status"]), "ready" | "blocked") {
            t["status"] = json!(if arr(&t["requires"])
                .iter()
                .all(|r| accepted.contains(text(r)))
            {
                "ready"
            } else {
                "blocked"
            })
        }
    }
}
fn invalidate(m: &mut V, seed: impl Fn(&V) -> bool) {
    let mut dirty = HashSet::new();
    for t in m["tasks"].as_array_mut().into_iter().flatten() {
        if !seed(t)
            && !arr(&t["requires"])
                .iter()
                .any(|id| dirty.contains(text(id)))
        {
            continue;
        }
        dirty.insert(text(&t["id"]).to_owned());
        add(&mut t["fence"], 1);
        t["status"] = json!(if t["lease"].is_null() {
            "blocked"
        } else {
            "uncertain"
        });
    }
    for o in m["outcomes"].as_array_mut().into_iter().flatten() {
        if arr(&o["support"])
            .iter()
            .any(|s| dirty.contains(text(&s["id"])))
        {
            o["stale"] = json!(true)
        }
    }
}
pub fn apply(state: &mut V, c: &V, ctx: &V) -> Result<()> {
    let now = &ctx["now"];
    let clock = parse_time(now);
    require(
        chrono::DateTime::parse_from_rfc3339(text(now)).is_ok(),
        "Invalid simulation clock.",
    )?;
    let a = &ctx["actor"];
    let id = &ctx["id"];
    let op = text(&c["type"]);
    let role = |r| has(&a["roles"], r);
    let owner = role("owner") && a["kind"] == "person";
    let scoped = a["scope"].is_object();
    let stamp = json!({"actor":a["id"],"at":now,"id":id});
    if op == "work.quota" {
        require(owner, "Only human owners set provider quotas.")?;
        return configure(state, c, ctx);
    }
    if op == "work.create" {
        require(owner, "A human owner creates missions.")?;
        require(at(&state["missions"], id).is_none(), "Mission exists.")?;
        let m = json!({"id":id,"title":field(&c["title"])?,"objective":field(&c["objective"])?,"budget":cents(&c["budget"],1)?,"metric":field(&c["metric"])?,"owner":a["id"],"status":"active","spent":0,"reserved":0,"tasks":[],"memory":[],"outcomes":[]});
        state["missions"]
            .as_array_mut()
            .ok_or_else(|| err(422, "Missing missions."))?
            .insert(0, m);
        return Ok(());
    }
    let mi =
        at(&state["missions"], &c["missionId"]).ok_or_else(|| err(422, "Mission not found."))?;
    let mut m = state["missions"][mi].clone();
    let task_idx = at(&m["tasks"], &c["taskId"]);
    let mut allocation = None;
    if scoped {
        require(scope(a, &m, op), "Mission outside grant.")?;
        if op != "work.note" {
            let ti = task_idx.ok_or_else(|| err(422, "Unknown task."))?;
            allocation = Some(guard(state, a, &m, &m["tasks"][ti], op)?);
        }
    }
    if !matches!(
        op,
        "work.pause" | "work.resume" | "work.reconcile" | "work.note"
    ) {
        require(m["status"] == "active", "Resume the mission first.")?;
    }
    match op {
        "work.pause" | "work.resume" => {
            require(owner, "A human owner controls this mission.")?;
            let pause = op == "work.pause";
            require(
                m["status"] == if pause { "active" } else { "paused" },
                "Mission status changed.",
            )?;
            m["status"] = json!(if pause { "paused" } else { "active" });
            if pause {
                for t in m["tasks"].as_array_mut().into_iter().flatten() {
                    if t["status"] == "running" {
                        t["status"] = json!("uncertain");
                        add(&mut t["fence"], 1)
                    }
                }
            }
        }
        "work.note" => {
            require(
                owner || role("analyst"),
                "An analyst or owner records context.",
            )?;
            require(
                !scoped || m["status"] == "active",
                "Resume the mission first.",
            )?;
            require(
                matches!(
                    text(&c["category"]),
                    "observation" | "hypothesis" | "decision"
                ),
                "Choose a note type.",
            )?;
            require(
                c["category"] != "decision" || owner,
                "Decisions require the owner.",
            )?;
            let mut entry = merge(
                &stamp,
                &json!({"category":c["category"],"body":field(&c["body"])?,"source":field(&c["source"])?}),
            );
            if let Some(audience) = c.get("audience") {
                require(
                    audience == "members" || audience == "workers" && owner,
                    "Only the owner can authorize worker disclosure.",
                )?;
                entry["audience"] = audience.clone();
            }
            let replaces = &c["replaces"];
            // The console sends an empty select value for a new note.
            let correction = !replaces.is_null() && replaces != "";
            if scoped {
                require(
                    c["category"] != "decision" && !correction,
                    "Workers may only append untrusted reports.",
                )?;
                entry["untrusted"] = json!(true);
                entry["controller"] = a["controller"].clone();
            }
            if correction {
                let i = at(&m["memory"], replaces)
                    .filter(|&i| m["memory"][i]["supersededBy"].is_null())
                    .ok_or_else(|| err(422, "Only a current entry can be corrected."))?;
                require(
                    owner || m["memory"][i]["actor"] == a["id"],
                    "Only the author or owner can correct this entry.",
                )?;
                m["memory"][i]["supersededBy"] = id.clone();
                entry["replaces"] = replaces.clone();
                invalidate(&mut m, |t| has(&t["sources"], text(replaces)));
                for t in m["tasks"].as_array_mut().into_iter().flatten() {
                    for s in t["sources"].as_array_mut().into_iter().flatten() {
                        if s == replaces {
                            *s = id.clone()
                        }
                    }
                }
                refresh(&mut m);
            }
            push(&mut m["memory"], entry)
        }
        "work.propose" => {
            require(
                role("analyst") || owner,
                "An analyst or owner proposes work.",
            )?;
            require(
                matches!(text(&c["role"]), "analyst" | "runner" | "developer"),
                "Unknown capability.",
            )?;
            require(at(&m["tasks"], id).is_none(), "Task exists.")?;
            let req = &c["requires"];
            let sources = &c["sources"];
            require(
                c.get("requires").is_none()
                    || req.is_array() && arr(req).iter().all(|r| at(&m["tasks"], r).is_some()),
                "Unknown prerequisite.",
            )?;
            require(
                c.get("sources").is_none()
                    || sources.is_array()
                        && arr(sources).iter().all(|r| {
                            let n = lookup(&m["memory"], r);
                            !n.is_null() && n["supersededBy"].is_null()
                        }),
                "Unknown or outdated source.",
            )?;
            let mut item = json!({"id":id,"title":field(&c["title"])?,"criteria":field(&c["criteria"])?,"role":c["role"],"cap":cents(&c["cap"],1)?,"requires":unique(req),"sources":unique(sources),"status":"blocked","fence":0,"lease":null,"results":[],"reviews":[],"settlements":[],"proposal":stamp});
            require(
                num(&item["cap"]) <= num(&m["budget"]),
                "Request exceeds the total mission budget.",
            )?;
            if c["automation"] == true {
                require(
                    arr(&item["sources"]).len() <= 24 && arr(&item["requires"]).len() <= 24,
                    "Limit automated tasks to 24 notes and 24 prerequisites.",
                )?;
                require(owner, "A human owner must approve automated processing.")?;
                require(
                    arr(sources)
                        .iter()
                        .all(|r| lookup(&m["memory"], r)["audience"] == "workers")
                        && arr(req)
                            .iter()
                            .all(|r| lookup(&m["tasks"], r)["automation"] == true),
                    "All context and prerequisites need worker disclosure approval.",
                )?;
                item["automation"] = json!(true);
            }
            push(&mut m["tasks"], item);
            refresh(&mut m)
        }
        "work.observe" => {
            require(
                owner || role("analyst"),
                "An analyst or owner records outcomes.",
            )?;
            let tasks = arr(&m["tasks"]);
            require(
                !tasks.is_empty() && tasks.iter().all(|t| t["status"] == "accepted"),
                "Verify all tasks before measuring.",
            )?;
            require(
                matches!(text(&c["guardrail"]), "improved" | "stable" | "worse"),
                "Specify the guardrail result.",
            )?;
            let support: Vec<V> = tasks
                .iter()
                .map(|t| json!({"id":t["id"],"review":last(&t["reviews"])["id"]}))
                .collect();
            push(
                &mut m["outcomes"],
                merge(
                    &stamp,
                    &json!({"measurement":field(&c["measurement"])?,"evidence":field(&c["evidence"])?,"guardrail":c["guardrail"],"support":support}),
                ),
            );
        }
        _ => {
            let ti = task_idx.ok_or_else(|| {
                err(
                    422,
                    if op == "work.reconcile" {
                        "No matching interrupted or expired lease."
                    } else {
                        "Task not found."
                    },
                )
            })?;
            let mut t = m["tasks"][ti].clone();
            let cap = num(&t["cap"]);
            let lease = t["lease"].clone();
            let result = last(&t["results"]).clone();
            let verdict = text(&c["verdict"]);
            let mut update_ready = false;
            match op {
                "work.reconcile" => {
                    require(owner, "Only a human owner can reconcile.")?;
                    require(
                        lease.is_object()
                            && c["leaseId"] == lease["id"]
                            && (t["status"] == "uncertain" || parse_time(&lease["until"]) <= clock),
                        "No matching interrupted or expired lease.",
                    )?;
                    let cost = cents(&c["cost"], 0)?;
                    require(cost <= cap, "Charge exceeds the reserved amount.")?;
                    let evidence = field(&c["evidence"])?;
                    settle(state, &mut m, &t, cost)?;
                    push(
                        &mut t["settlements"],
                        merge(
                            &stamp,
                            &json!({"lease":lease,"cost":cost,"evidence":evidence}),
                        ),
                    );
                    add(&mut t["fence"], 1);
                    t["lease"] = V::Null;
                    t["status"] = json!("blocked");
                    update_ready = true;
                }
                "work.claim" => {
                    require(
                        role(text(&t["role"])) && known(a),
                        "The worker needs the required capability and a known controller.",
                    )?;
                    require(
                        t["status"] == "ready" && c["fence"] == t["fence"],
                        "Task changed or already claimed.",
                    )?;
                    require(available(&m, &t), "Not enough unreserved budget.")?;
                    let support: Vec<V> = arr(&t["requires"])
                        .iter()
                        .map(|r| last(&lookup(&m["tasks"], r)["reviews"])["id"].clone())
                        .collect();
                    let mut l = stamp;
                    if let Some(qi) = allocation {
                        require(
                            can_finish(a)
                                && (c["provider"].is_null() || c["provider"] == a["provider"]),
                            "Provider or submission grant mismatch.",
                        )?;
                        let q = &mut state["quotas"][qi];
                        require(capacity(q, &t), "Provider quota exhausted.")?;
                        add(&mut q["used"], 1);
                        add(&mut q["reserved"], cap);
                        l = merge(
                            &l,
                            &json!({"provider":q["provider"],"quotaRevision":q["revision"],"call":q["used"]}),
                        );
                    }
                    let digest = hash(
                        &json!({"objective":m["objective"],"criteria":t["criteria"],"sources":t["sources"],"support":support}),
                    );
                    add(&mut t["fence"], 1);
                    t["lease"] = merge(
                        &l,
                        &json!({"controller":a["controller"],"until":iso(clock+3600000),"fence":t["fence"],"context":digest}),
                    );
                    t["status"] = json!("running");
                    add(&mut m["reserved"], cap);
                }
                "work.submit" | "work.renew" => {
                    require(
                        t["status"] == "running"
                            && t["fence"] == c["fence"]
                            && lease["id"] == c["leaseId"],
                        "Stale lease.",
                    )?;
                    require(
                        role(text(&t["role"]))
                            && lease["actor"] == a["id"]
                            && a["controller"] == lease["controller"],
                        "Lease not held by this worker.",
                    )?;
                    require(
                        clock < parse_time(&lease["until"]),
                        "Lease expired. Reconcile before retry.",
                    )?;
                    if op == "work.renew" {
                        if c["dispatch"] == true {
                            require(
                                !lease["provider"].is_null() && lease["dispatchedAt"].is_null(),
                                "Provider call already dispatched or unavailable.",
                            )?;
                            t["lease"]["dispatchedAt"] = now.clone();
                        } else {
                            let until =
                                (parse_time(&lease["at"]) + 4 * 3600000).min(clock + 3600000);
                            require(until > parse_time(&lease["until"]), "No renewal available.")?;
                            t["lease"]["until"] = json!(iso(until));
                        }
                    } else {
                        require(
                            lease["provider"].is_null() || !lease["dispatchedAt"].is_null(),
                            "Record a single provider dispatch before submission.",
                        )?;
                        let cost = cents(&c["cost"], 0)?;
                        let mut report = merge(
                            &stamp,
                            &json!({"lease":lease,"body":field(&c["body"])?,"cost":cost,"evidence":field(&c["evidence"])?}),
                        );
                        require(cost <= cap, "Cost exceeds lease.")?;
                        if !c["model"].is_null() {
                            report["model"] = json!({"name":field(&c["model"]["name"])?,"revision":field(&c["model"]["revision"])?})
                        }
                        settle(state, &mut m, &t, cost)?;
                        report["digest"] = json!(hash(&report));
                        push(&mut t["results"], report);
                        t["status"] = json!("review");
                        t["lease"] = V::Null;
                    }
                }
                "work.resolve" => {
                    let i = at(&t["disputes"], &c["disputeId"])
                        .ok_or_else(|| err(422, "No matching dispute."))?;
                    let d = &t["disputes"][i];
                    require(
                        d["resolution"].is_null()
                            && t["status"] == "disputed"
                            && result["digest"] == d["digest"],
                        "No matching dispute.",
                    )?;
                    require(
                        a["kind"] == "person"
                            && (owner || role("reviewer"))
                            && known(a)
                            && d["controller"] != a["controller"]
                            && result["lease"]["controller"] != a["controller"],
                        "An independent human must resolve this dispute.",
                    )?;
                    require(
                        matches!(verdict, "return" | "review"),
                        "Return for correction or require another review.",
                    )?;
                    t["disputes"][i]["resolution"] = merge(
                        &stamp,
                        &json!({"evidence":field(&c["evidence"])?,"verdict":verdict}),
                    );
                    add(&mut t["fence"], 1);
                    t["status"] = json!(if verdict == "review" {
                        "review"
                    } else {
                        "ready"
                    });
                }
                "work.dispute" | "work.review" if op == "work.dispute" || verdict == "dispute" => {
                    require(
                        matches!(text(&t["status"]), "review" | "accepted")
                            && result["digest"] == c["digest"],
                        "Dispute requires the current result.",
                    )?;
                    require(
                        (owner || role("reviewer")) && known(a),
                        "Only owners and reviewers report disputes.",
                    )?;
                    let finding = merge(
                        &stamp,
                        &json!({"digest":result["digest"],"evidence":field(&c["evidence"])?,"reason":field(&c["reason"])?,"controller":a["controller"],"independent":a["controller"]!=result["lease"]["controller"]}),
                    );
                    invalidate(&mut m, |item| item["id"] == t["id"]);
                    add(&mut t["fence"], 1);
                    push(&mut t["disputes"], finding);
                    t["status"] = json!("disputed");
                    update_ready = true;
                }
                "work.review" => {
                    require(
                        t["status"] == "review" && result["digest"] == c["digest"],
                        "Review requires the current result.",
                    )?;
                    require(
                        role("reviewer")
                            && known(a)
                            && a["controller"] != result["lease"]["controller"]
                            && a["id"] != result["actor"],
                        "A reviewer under independent control is required.",
                    )?;
                    require(matches!(verdict, "accept" | "return"), "Choose a verdict.")?;
                    let mut review = merge(
                        &stamp,
                        &json!({"digest":c["digest"],"verdict":verdict,"evidence":field(&c["evidence"])?}),
                    );
                    if scoped {
                        let reviews = arr(&t["reviews"]);
                        require(
                            !reviews.iter().any(|v| {
                                v["digest"] == c["digest"] && v["controller"] == a["controller"]
                            }),
                            "Duplicate controller recommendation.",
                        )?;
                        review["controller"] = a["controller"].clone();
                        review["advisory"] = json!(true);
                        if reviews.iter().any(|v| {
                            v["digest"] == c["digest"]
                                && v["advisory"] == true
                                && v["verdict"] != c["verdict"]
                        }) {
                            push(
                                &mut t["disputes"],
                                merge(
                                    &review,
                                    &json!({"reason":"Contradictory recommendations","independent":true}),
                                ),
                            );
                            t["status"] = json!("disputed");
                            add(&mut t["fence"], 1);
                        }
                    } else {
                        t["status"] = json!(if verdict == "accept" {
                            "accepted"
                        } else {
                            "ready"
                        });
                        add(&mut t["fence"], 1);
                        update_ready = true;
                    }
                    push(&mut t["reviews"], review);
                }
                _ => return Err(err(422, "Unknown work command.")),
            }
            m["tasks"][ti] = t;
            if update_ready {
                refresh(&mut m)
            }
        }
    }
    state["missions"][mi] = m;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    fn actor(id: &str) -> V {
        if id == "owner" {
            json!({"id":id,"controller":id,"kind":"person","roles":["owner","reviewer"]})
        } else {
            json!({"id":id,"controller":id,"roles":["analyst","reviewer"],"provider":"account",
 "scope":{"actions":["work.claim","work.submit","work.renew","work.review","work.dispute"],"maxCost":100,"missionIds":["m"]},"kind":"agent"})
        }
    }
    fn run(state: &mut V, who: &str, id: &str, op: &str, cmd: V) -> Result<()> {
        let ctx = json!({"id":id,"actor":actor(who),"actors":[actor("owner"),actor("a"),actor("b"),actor("c")],"now":"2026-12-14T22:00:00.000Z"});
        let c = merge(
            &json!({"missionId":"m","taskId":"task","type":format!("work.{op}")}),
            &cmd,
        );
        apply(state, &c, &ctx)
    }
    fn setup() -> V {
        let mut s = json!({"missions":[]});
        run(
            &mut s,
            "owner",
            "m",
            "create",
            json!({"objective":"measure","metric":"time","title":"demo","budget":100}),
        )
        .unwrap();
        run(
            &mut s,
            "owner",
            "q",
            "quota",
            json!({"provider":"account","budget":100,"calls":1,"workers":["a","b","c"]}),
        )
        .unwrap();
        run(
            &mut s,
            "owner",
            "note",
            "note",
            json!({"source":"source","body":"fact","category":"observation","audience":"workers"}),
        )
        .unwrap();
        run(&mut s,"owner","task","propose",json!({"automation":true,"title":"evaluate","criteria":"objective","role":"analyst","cap":100,"sources":["note"]})).unwrap();
        s
    }

    #[test]
    fn mission_journal_matches_original_reducer() {
        let mut s = setup();
        // Snapshot hashes generated from the v1.4 workload reducer before migration.
        assert_eq!(
            hash(&s),
            "sha256:d09f35efcaddfd714d6ab7a236ad2be13a7389860eba0ac141146549ee824a2a"
        );
        assert_eq!(arr(&offers(&s, &actor("a"))).len(), 1);
        assert!(context(&s, &actor("a"), "m", "task")
            .unwrap()
            .get("sources")
            .is_none());
        run(&mut s, "a", "claim", "claim", json!({"fence":0})).unwrap();
        let dispatch = json!({"leaseId":"claim","fence":1,"dispatch":true});
        run(&mut s, "a", "dispatch", "renew", dispatch.clone()).unwrap();
        assert!(run(&mut s, "a", "again", "renew", dispatch).is_err());
        assert!(context(&s, &actor("b"), "m", "task").is_err());
        run(
            &mut s,
            "a",
            "submit",
            "submit",
            json!({"leaseId":"claim","fence":1,"cost":65,"evidence":"artifact","body":"finding"}),
        )
        .unwrap();
        assert_eq!(
            hash(&s),
            "sha256:ce953eee331a64e582681975f0f76ebed37184a0ec182472e590f3bd19ff4250"
        );
        let digest = s["missions"][0]["tasks"][0]["results"][0]["digest"].clone();
        let accept = json!({"digest":digest,"verdict":"accept","evidence":"review"});
        assert!(run(&mut s, "a", "self", "review", accept.clone()).is_err());
        assert_eq!(
            context(&s, &actor("b"), "m", "task").unwrap()["sources"][0]["body"],
            "fact"
        );
        run(&mut s, "b", "review1", "review", accept.clone()).unwrap();
        run(
            &mut s,
            "c",
            "review2",
            "review",
            json!({"digest":digest,"verdict":"return","evidence":"review"}),
        )
        .unwrap();
        assert_eq!(
            hash(&s),
            "sha256:f2a09380168339710ae10432021af0a1fd6f09115cf61f857e6264d741e8a1ba"
        );
        run(
            &mut s,
            "owner",
            "resolve",
            "resolve",
            json!({"disputeId":"review2","verdict":"review","evidence":"review"}),
        )
        .unwrap();
        run(&mut s, "owner", "review3", "review", accept).unwrap();
        run(
            &mut s,
            "owner",
            "observe",
            "observe",
            json!({"measurement":"time","evidence":"evidence","guardrail":"stable"}),
        )
        .unwrap();
        run(
            &mut s,
            "owner",
            "correction",
            "note",
            json!({"replaces":"note","body":"new","source":"new","category":"observation"}),
        )
        .unwrap();
        assert_eq!(
            hash(&s),
            "sha256:6f8b413f9f851c8dd1dc1799018c32bb9b6d1799b37d82deba0177a02b9935fa"
        );
        assert!(offers(&s, &actor("b")).as_array().unwrap().is_empty());
    }
    #[test]
    fn revoked_worker_retains_reservation_until_owner_reconciles() {
        let mut s = setup();
        run(&mut s, "a", "claim", "claim", json!({"fence":0})).unwrap();
        let before = s.clone();
        assert!(run(
            &mut s,
            "owner",
            "q2",
            "quota",
            json!({"provider":"account","budget":99,"calls":1,"workers":["a","b","c"]})
        )
        .is_err());
        assert_eq!(s, before);
        fence_workers(&mut s, &json!([actor("b")])).unwrap();
        assert_eq!(s["quotas"][0]["reserved"], 100);
        assert_eq!(s["missions"][0]["tasks"][0]["status"], "uncertain");
        let cmd = json!({"leaseId":"claim","cost":40,"evidence":"ledger"});
        run(&mut s, "owner", "invoice", "reconcile", cmd.clone()).unwrap();
        assert_eq!(s["quotas"][0]["spent"], 40);
        assert_eq!(s["missions"][0]["reserved"], 0);
        assert!(run(&mut s, "owner", "again", "reconcile", cmd).is_err());
    }

    #[test]
    fn empty_replacement_select_appends_a_note() {
        let mut s = setup();
        run(
            &mut s,
            "owner",
            "append",
            "note",
            json!({"category":"observation","source":"manual","body":"report","replaces":""}),
        )
        .unwrap();
        let notes = arr(&s["missions"][0]["memory"]);
        assert_eq!(notes.len(), 2);
        assert!(notes[1].get("replaces").is_none());
    }
    #[test]
    fn pause_and_expiry_cannot_release_unsettled_charges() {
        let mut s = setup();
        let actor = json!({"id":"staff","controller":"staff","kind":"person","roles":["analyst"]});
        let start = json!({"actor":actor,"now":iso(0),"id":"lease"});
        let claim = json!({"type":"work.claim","missionId":"m","taskId":"task","fence":0});
        apply(&mut s, &claim, &start).unwrap();
        let submit = json!({"type":"work.submit","missionId":"m","taskId":"task","fence":1,"leaseId":"lease","cost":10,"body":"work","evidence":"artifact"});
        let deadline = merge(&start, &json!({"id":"report","now":iso(3600000)}));
        assert!(apply(&mut s, &submit, &deadline).is_err());
        run(&mut s, "owner", "halt", "pause", json!({})).unwrap();
        run(&mut s, "owner", "resume", "resume", json!({})).unwrap();
        assert_eq!(s["missions"][0]["reserved"], 100);
        assert!(apply(&mut s, &submit, &start).is_err());
        run(
            &mut s,
            "owner",
            "invoice",
            "reconcile",
            json!({"leaseId":"lease","cost":10,"evidence":"receipt"}),
        )
        .unwrap();
        let reclaim = merge(&claim, &json!({"fence":3}));
        assert!(apply(&mut s, &reclaim, &deadline).is_err());
        assert_eq!(s["missions"][0]["reserved"], 0);
        assert_eq!(s["missions"][0]["spent"], 10);
    }
}
