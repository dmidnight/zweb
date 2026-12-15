// Receiver-controlled publication policy, bounded exploration and guard VM.
use crate::common::*;
use std::collections::{HashSet, VecDeque};

fn code(ctx: &V) -> &str {
    ctx["runtime"].as_str().unwrap_or(RUNTIME)
}
fn rank(level: &V) -> i8 {
    match text(level) {
        "standard" => 0,
        "enhanced" => 1,
        "high" => 2,
        "formal" => 3,
        _ => -1,
    }
}
fn digest(v: &V) -> bool {
    text(v).strip_prefix("sha256:").is_some_and(|s| {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}
pub fn formal_scope(target: &str) -> V {
    json!({"profile":"web5.positive-guards/1","runtime":target,
 "statements":["positive-dependencies","topology","permanent-checker-revocation"]})
}
pub fn init(state: &mut V, _user: &V, _options: &V) -> Result<()> {
    state["assurance"] = json!({"floor":"standard","pins":[],"revoked":[],"version":1});
    Ok(())
}
fn transitions() -> V {
    json!({"fresh":{"pin":"active","revoke":null,"other":"fresh"},
 "active":{"pin":null,"revoke":"revoked","other":"active"},
 "revoked":{"pin":null,"revoke":null,"other":"revoked"}})
}
fn status(p: &V, id: &str) -> &'static str {
    if has(&p["revoked"], id) {
        "revoked"
    } else if has(&p["pins"], id) {
        "active"
    } else {
        "fresh"
    }
}
pub fn apply(state: &mut V, cmd: &V, ctx: &V) -> Result<bool> {
    let Some(op) = text(&cmd["type"]).strip_prefix("assurance.") else {
        return Ok(false);
    };
    let a = &ctx["actor"];
    require(
        a["kind"] == "person" && has(&a["roles"], "owner"),
        "Only an owner can administer the verification policy.",
    )?;
    let p = &mut state["assurance"];
    require(
        p.is_object() && p["version"] == cmd["version"],
        "Review the latest verification policy.",
    )?;
    match op {
        "scope" | "raise" => {
            require(!arr(&p["pins"]).is_empty(), "Enroll the verifier first.")?;
            if op == "scope" {
                require(
                    cmd["scope"] == formal_scope(code(ctx)),
                    "Approval must name the exact receiver scope and runtime.",
                )?;
                p["scope"] = cmd["scope"].clone()
            } else {
                require(
                    rank(&cmd["floor"]) > rank(&p["floor"]) && cmd["floor"] != "formal",
                    "Unsupported or reduced assurance floor.",
                )?;
                p["floor"] = cmd["floor"].clone()
            }
        }
        "pin" | "revoke" => {
            let id = text(&cmd["fingerprint"]);
            require(digest(&cmd["fingerprint"]), "Use a SHA-256 fingerprint.")?;
            let table = transitions();
            match text(&table[status(p, id)][op]) {
                "active" => push(&mut p["pins"], json!(id)),
                "revoked" => {
                    p["pins"] = V::Array(
                        arr(&p["pins"])
                            .iter()
                            .filter(|v| **v != id)
                            .cloned()
                            .collect(),
                    );
                    push(&mut p["revoked"], json!(id))
                }
                _ => {
                    return Err(err(
                        422,
                        if op == "pin" {
                            "Verifier already recorded."
                        } else {
                            "Unknown verifier."
                        },
                    ))
                }
            }
        }
        _ => return Err(err(422, "Unknown verifier.")),
    }
    p["version"] = json!(num(&p["version"]) + 1);
    Ok(true)
}

// Explore both workers in deterministic breadth-first order. The stale bit
// tracks safety independently from the epoch check. Rejections are stuttering.
#[derive(Clone, Copy, Hash, PartialEq, Eq, Default)]
struct Model {
    w: [i8; 2],
    bad: u8,
    epoch: i8,
    partition: bool,
    paused: bool,
    incident: bool,
    received: bool,
    confirmed: bool,
    restoring: bool,
}
pub fn explore(steps: &V, bound: i64) -> Result<V> {
    explore_mutant(steps, bound, "")
}
pub fn explore_mutant(steps: &V, bound: i64, mutant: &str) -> Result<V> {
    require((4..=12).contains(&bound), "Depth must be 4–12")?;
    let ops = arr(steps);
    require(!ops.is_empty() && ops.len() <= 48, "Invalid step count")?;
    let mut masks = Vec::new();
    for (i, op) in ops.iter().enumerate() {
        let mut mask = 1u64 << i;
        for dep in arr(&op["requires"]) {
            let j = ops[..i]
                .iter()
                .position(|x| x["id"] == *dep)
                .ok_or_else(|| err(422, "Invalid dependency order"))?;
            mask |= masks[j];
        }
        masks.push(mask);
    }
    let root = Model {
        epoch: 1,
        ..Default::default()
    };
    let mut visited = HashSet::from([root]);
    let mut q = VecDeque::from([(root, Vec::<String>::new())]);
    let mut examples = json!({});
    let mut transitions = 0;
    while let Some((s, path)) = q.pop_front() {
        if path.len() >= bound as usize {
            continue;
        }
        let mut edge = |label: &str, next: Model| {
            transitions += 1;
            let mut trace = path.clone();
            trace.push(label.into());
            if examples.get(label).is_none() {
                examples[label] = json!(trace)
            }
            if visited.insert(next) {
                q.push_back((next, trace))
            }
        };
        let stale = Model {
            epoch: (s.epoch + 1).min(3),
            w: s.w.map(|v| if v != 0 { -1 } else { 0 }),
            bad: (s.w[0] != 0) as u8 | (((s.w[1] != 0) as u8) << 1),
            ..s
        };
        edge(
            if s.partition { "heal" } else { "partition" },
            Model {
                partition: !s.partition,
                ..s
            },
        );
        edge(
            if s.paused { "resume" } else { "pause" },
            Model {
                paused: !s.paused,
                ..s
            },
        );
        edge(
            "restart",
            Model {
                restoring: true,
                ..stale
            },
        );
        if s.restoring && !s.partition {
            edge(
                "recover",
                Model {
                    restoring: false,
                    ..s
                },
            )
        }
        for label in ["revoke", "expire", "correct"] {
            edge(label, stale)
        }
        if s.incident && !s.partition {
            edge(
                "reconcile",
                Model {
                    incident: false,
                    confirmed: s.received,
                    ..s
                },
            )
        }
        for (i, name) in ["a", "b"].iter().enumerate() {
            let bit = 1 << i;
            let mut next = Model {
                bad: s.bad & !bit,
                ..s
            };
            if s.w[i] != 0 {
                next.w[i] = 0;
                edge(&format!("drop-{name}"), next)
            }
            if s.partition || s.restoring || s.paused {
                continue;
            }
            if !s.received && !s.incident {
                next.w[i] = s.epoch;
                edge(&format!("lease-{name}"), next)
            }
            if s.w[i] == 0 {
                continue;
            }
            if s.w[i] != s.epoch && mutant != "no-epoch" {
                edge("reject-stale", s);
                continue;
            }
            if (s.received || s.incident) && mutant != "no-dedup" {
                edge("reject-duplicate", s);
                continue;
            }
            if s.bad & bit != 0 || s.received {
                let fault = if s.bad & bit != 0 {
                    "Stale grant accepted"
                } else {
                    "Receiver applied twice"
                };
                return Err(err(
                    422,
                    format!("{} via {} → commit-{}", fault, path.join(" → "), name),
                ));
            }
            edge(
                &format!("commit-{name}"),
                Model {
                    received: true,
                    confirmed: true,
                    ..s
                },
            );
            edge(
                "lost-ack",
                Model {
                    received: true,
                    incident: true,
                    ..s
                },
            )
        }
    }
    for label in [
        "commit-a",
        "commit-b",
        "correct",
        "restart",
        "recover",
        "expire",
        "revoke",
        "partition",
        "heal",
        "lost-ack",
        "reconcile",
        "reject-stale",
        "reject-duplicate",
        "pause",
        "resume",
    ] {
        require(
            examples.get(label).is_some(),
            &format!("Missing interleaving {label}"),
        )?;
    }
    let slices: Vec<V> = ops
        .iter()
        .enumerate()
        .map(|(i, x)| {
            let slate: Vec<_> = ops
                .iter()
                .zip(&masks)
                .filter(|(_, m)| **m & (1u64 << i) != 0)
                .map(|(y, _)| &y["id"])
                .collect();
            json!({"correction":x["id"],"invalidated":slate})
        })
        .collect();
    Ok(
        json!({"bound":bound,"workers":2,"receiverKeys":1,"states":visited.len(),"transitions":transitions,
 "examples":examples,"actionSlices":slices,"scope":"One immutable operation per action, repeated generations collapsed into current / stale. Independent slices share the same transition graph. No distributed liveness claim."}),
    )
}

// Monotone, acyclic positive dependency VM. Slot zero is checker trust.
fn execute(program: &[Vec<usize>], mask: u64) -> Vec<bool> {
    let mut passed = Vec::new();
    for line in program {
        let ok = line
            .iter()
            .all(|&slot| mask & (1u64 << slot) != 0 && (slot == 0 || passed[slot - 1]));
        passed.push(ok)
    }
    passed
}
fn valid_id(v: &V) -> bool {
    let s = text(v);
    s.len() <= 63
        && s.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !matches!(s, "constructor" | "prototype")
}
fn envelope(req: &V, target: &str) -> Result<(V, Vec<Vec<usize>>)> {
    let (d, ir, subject, hashes, scope) = (
        &req["definition"],
        &req["ir"],
        &req["subject"],
        &req["hashes"],
        &req["scope"],
    );
    require(
        req["profile"] == "web5.check/1"
            && req["level"] == "formal"
            && *scope == formal_scope(target),
        "Unsupported theorem scope",
    )?;
    require(
        hashes["runtime"] == target
            && subject["compiler"] == target
            && subject["semantics"] == target
            && subject["source"] == hash(d)
            && subject["ir"] == hash(ir),
        "Runtime or source mismatch",
    )?;
    require(
        d["profile"] == "process/1"
            && valid_id(&d["object"])
            && d["object"] != "process-change"
            && ir["profile"] == "process-ir/1-compact"
            && ir["object"] == d["object"],
        "Unsupported target family",
    )?;
    let steps = arr(&ir["steps"]);
    let source = arr(&d["actions"]);
    require(
        (1..=48).contains(&steps.len()) && source.len() == steps.len(),
        "Invalid fragment size",
    )?;
    let mut masks: Vec<u64> = Vec::new();
    let mut program = Vec::new();
    for (i, op) in steps.iter().enumerate() {
        let name = text(&op["id"]);
        require(
            valid_id(&op["id"]) && !steps[..i].iter().any(|a| a["id"] == name),
            "Duplicate or invalid label",
        )?;
        let rule = find(&d["actions"], "id", name)
            .ok_or_else(|| err(422, "Unknown source instruction"))?;
        let parents = |step: &V| -> Result<Vec<usize>> {
            require(
                step["kind"] == "person"
                    && step.get("effect").is_none()
                    && step["requires"].is_array()
                    && arr(&step["requires"]).len() <= 48,
                "Only human, effect-free DAGs supported",
            )?;
            arr(&step["requires"])
                .iter()
                .map(|p| {
                    steps[..i]
                        .iter()
                        .position(|s| s["id"] == *p)
                        .ok_or_else(|| err(422, "Dependency order violation"))
                })
                .collect()
        };
        let mut mask = 1;
        for p in parents(rule)? {
            mask |= (1u64 << (p + 1)) | masks[p]
        }
        masks.push(mask);
        let mut line = vec![0];
        line.extend(parents(op)?.into_iter().map(|p| p + 1));
        program.push(line)
    }
    let minima: Vec<_> = masks.iter().map(u64::to_string).collect();
    let table = transitions();
    let statement = hash(&json!([scope, subject, hashes, minima, table]));
    let top = (1u64 << (steps.len() + 1)) - 1;
    let negative: Vec<_> = (0..=steps.len())
        .map(|i| execute(&program, top ^ (1u64 << i)))
        .collect();
    let mut translation = Vec::new();
    for (i, mask) in masks.iter().copied().enumerate() {
        require(
            execute(&program, mask)[i],
            "Missing constructive gate witness",
        )?;
        let mut absent = Vec::new();
        for (j, trial) in negative.iter().enumerate() {
            if mask & (1u64 << j) != 0 {
                require(!trial[i], "Gate accepts without a required fact")?;
                absent.push(j)
            }
        }
        translation
            .push(json!({"rule":"monotone-sandwich","rank":i,"minimum":minima[i],"absent":absent}))
    }
    let refinement = hash(&json!([statement, target, program]));
    let proof = json!({"profile":scope["profile"],"kernel":"web5.guard-vm/1","statement":statement,"refinement":refinement,
 "target":target,"axioms":[],"program":program,"translation":translation,
 "induction":{"rule":"inductive-invariant","initial":"fresh","post":["revoked"],"operations":["pin","revoke","other"]}});
    Ok((proof, program))
}
pub fn prove_fragment(request: &V) -> Result<V> {
    Ok(envelope(request, RUNTIME)?.0)
}
fn checked_program(request: &V, proof: &V, target: &str) -> Result<Vec<Vec<usize>>> {
    let (expected, program) = envelope(request, target)?;
    require(
        *proof == expected,
        "Statement, axioms, runtime or translation mismatch",
    )?;
    let table = transitions();
    for state in ["fresh", "active", "revoked"] {
        for op in ["pin", "revoke", "other"] {
            let transition = table[state][op].as_str();
            if state == "revoked" || op == "revoke" && transition.is_some() {
                require(
                    transition.unwrap_or(state) == "revoked",
                    "Revocation invariant violated",
                )?;
            }
        }
    }
    require(
        table["fresh"]["pin"] == "active" && table["active"]["revoke"] == "revoked",
        "Vacuous trust theorem",
    )?;
    Ok(program)
}
pub fn check_proof(request: &V, proof: &V, target: &str) -> Result<()> {
    checked_program(request, proof, target).map(|_| ())
}
fn validate_evidence(check: &V, request: &V, policy: &V) -> Result<()> {
    let key = &check["publicKey"];
    let b = &check["body"];
    let sig = text(&check["signature"]);
    require(
        status(policy, &hash(key)) == "active"
            && key["kty"] == "EC"
            && key["crv"] == "P-256"
            && key.get("d").is_none()
            && text(&key["x"]).len() == 43
            && text(&key["y"]).len() == 43
            && sig.len() == 86
            && verify_es256(key, canonical(b).as_bytes(), sig),
        "Unsigned or untrusted verification evidence.",
    )?;
    require(
        b["request"] == hash(request),
        "Evidence belongs to a different request.",
    )?;
    require(
        b["result"] == "pass" && b["premises"] == "sat",
        "Unsatisfied premises or inconclusive verification.",
    )?;
    let s = &b["solver"];
    require(
        s["tool"] == "Z3"
            && s["logic"] == "QF_LIA"
            && s["answers"] == json!(["sat", "sat"])
            && digest(&s["input"]),
        "Invalid solver result.",
    )?;
    let steps = &request["ir"]["steps"];
    let mut translation = Vec::new();
    for op in arr(steps) {
        let mut atoms = vec![json!(["actor", op["kind"]]), json!(["role", op["role"]])];
        for (field, label) in [
            ("requires", "current"),
            ("independentOf", "separate"),
            ("evidence", "evidence"),
        ] {
            atoms.extend(arr(&op[field]).iter().map(|id| json!([label, id])))
        }
        atoms.sort_by(|a, b| (text(&a[0]), text(&a[1])).cmp(&(text(&b[0]), text(&b[1]))));
        translation.push(json!([op["id"], hash(&V::Array(atoms)), op["effect"]]))
    }
    require(
        s["translation"]["kernel"] == "compact-guard-normalization/1"
            && s["translation"]["proof"] == V::Array(translation),
        "Invalid translation certificate.",
    )?;
    let required = arr(&request["definition"]["actions"]);
    require(
        required.len() == arr(&b["witnesses"]).len()
            && required
                .iter()
                .all(|a| has(&b["witnesses"], text(&a["id"]))),
        "Missing positive capability witnesses.",
    )?;
    if rank(&request["level"]) >= 2 {
        let e = &b["exploration"];
        let bound = num(&e["bound"]);
        require(
            (4..=12).contains(&bound)
                && ["concurrent", "correction", "failure", "recovery"]
                    .iter()
                    .all(|id| has(&e["covered"], id))
                && e["counterexamples"] == json!([])
                && e["unexplored"] == json!([])
                && !text(&e["fairness"]).trim().is_empty(),
            "Incomplete interleavings, counterexamples or missing bounds.",
        )?;
        require(
            b["model"] == explore(steps, bound)?,
            "Exploration differs from the local model.",
        )?
    }
    if request["level"] == "formal" {
        let target = text(&request["hashes"]["runtime"]);
        require(
            policy["scope"] == formal_scope(target),
            "Formal activation requires a receiver kernel with an approved scope.",
        )?;
        check_proof(request, &b["proof"], target)?
    }
    Ok(())
}

pub fn assure(report: &V, d: &V, ctx: &V) -> Result<V> {
    let policy = if ctx["assurance"].is_null() {
        &ctx["state"]["assurance"]
    } else {
        &ctx["assurance"]
    };
    if policy.is_null() {
        return Ok(report.clone());
    }
    let manifest = &report["manifest"];
    let bundle = &report["bundle"];
    let ir = &report["ir"];
    let level = &d["level"];
    require(
        rank(&policy["floor"]) >= 0 && rank(level) >= rank(&policy["floor"]),
        "Candidate is below the receiver floor.",
    )?;
    let target = code(ctx);
    let actors:Vec<V>=arr(&ctx["actors"]).iter().map(|a|json!({"id":a["id"],"kind":a["kind"],"controller":a["controller"],"roles":a["roles"]})).collect();
    let decision = json!({"head":d["head"],"objective":d["definition"]["objective"],"changes":bundle["changes"],"trace":bundle["trace"],"level":level});
    let hashes = json!({"runtime":target,"decision":hash(&decision),"trust":hash(policy)});
    let subject = merge(
        &manifest["subject"],
        &json!({"compiler":target,"semantics":target,"policy":hash(&json!([manifest["subject"]["policy"],hashes])),
 "assumptions":hash(&json!([actors,"isolated vectors without live effects"]))}),
    );
    let mut request = json!({"profile":"web5.check/1","subject":subject,"level":level,"definition":d["definition"],"ir":ir,"hashes":hashes,"trace":bundle["trace"],"authors":d["authors"],"actors":actors});
    if level == "formal" && !policy["scope"].is_null() {
        require(
            policy["scope"] == formal_scope(target),
            "Reapprove the scope for the installed runtime.",
        )?;
        let actions = arr(&d["definition"]["actions"]);
        require(
            d["definition"]["object"] != "process-change"
                && d["firstParty"] != true
                && actions.len() <= 48
                && actions
                    .iter()
                    .all(|a| a["kind"] == "person" && a["effect"].is_null()),
            "Outside the approved formal fragment.",
        )?;
        request["scope"] = policy["scope"].clone()
    }
    if ctx["previewAssurance"] == true {
        return Ok(json!({"request":request}));
    }
    let checks = if d["checks"].is_null() {
        json!([])
    } else {
        d["checks"].clone()
    };
    require(
        checks.is_array() && arr(&checks).len() == (level != "standard") as usize,
        "Attach exactly one signed receiver check for a stronger level.",
    )?;
    let bound = merge(bundle, &json!({"subject":hash(&subject)}));
    let mut obligations: Vec<_> = arr(&manifest["obligations"])
        .iter()
        .map(|o| merge(o, &json!({"evidence":hash(&bound)})))
        .collect();
    for check in arr(&checks) {
        validate_evidence(check, &request, policy)?;
        let methods = [
            "simulation",
            "solver",
            "model-check",
            "theorem",
            "refinement",
        ];
        let n = match rank(level) {
            3 => 5,
            2 => 3,
            _ => 2,
        };
        for method in &methods[..n] {
            let statement = match *method {
                "theorem" => check["body"]["proof"]["statement"].clone(),
                "refinement" => check["body"]["proof"]["refinement"].clone(),
                _ => json!(hash(&json!([method, request]))),
            };
            obligations.push(json!({"id":format!("receiver-{method}"),"method":method,"statement":statement,"evidence":hash(check)}));
        }
    }
    let out = merge(
        manifest,
        &json!({"subject":subject,"level":level,"obligations":obligations}),
    );
    Ok(
        json!({"manifest":out,"ir":ir,"bundle":bound,"request":request,"checks":checks,"policy":policy}),
    )
}

pub fn guard(state: &V, cmd: &V, ctx: &V) -> Result<()> {
    let policy = &state["assurance"];
    if policy.is_null() {
        return Ok(());
    }
    let t = text(&cmd["type"]);
    let designer = &state["designer"];
    let drafts = &designer["drafts"];
    let releases = arr(&designer["releases"]);
    if matches!(t, "design.simulate" | "design.activate") {
        let candidate = find(drafts, "id", text(&cmd["draftId"]))
            .ok_or_else(|| err(422, "Cannot downgrade a protected release."))?;
        let previous = releases
            .iter()
            .rev()
            .find(|r| r["process"] == candidate["process"])
            .and_then(|r| find(drafts, "id", text(&r["draftId"])));
        require(
            rank(&candidate["level"]) >= previous.map_or(0, |p| rank(&p["level"])),
            "Cannot downgrade a protected release.",
        )?
    }
    if t == "dispatch.receipt"
        || t == "case.effect" && cmd["outcome"] == "cancel"
        || !(t.starts_with("case.") || t.starts_with("dispatch."))
    {
        return Ok(());
    }
    let item = if t == "case.open" {
        None
    } else {
        find(&state["cases"]["items"], "id", text(&cmd["caseId"]))
    };
    let Some(definition) = item
        .map(|i| &i["definition"])
        .or_else(|| find(&designer["definitions"], "object", text(&cmd["process"])))
    else {
        return Ok(());
    };
    let failure="Execution suspended. Reauthorize this definition under the current runtime and verification policy.";
    let receipt = releases
        .iter()
        .rev()
        .filter_map(|r| find(drafts, "id", text(&r["draftId"])))
        .find(|d| d["stage"] == "active" && d["definition"] == *definition)
        .map(|d| &d["report"])
        .ok_or_else(|| err(422, failure))?;
    let req = &receipt["request"];
    require(
        req["hashes"]["runtime"] == code(ctx)
            && rank(&req["level"]) >= rank(&policy["floor"])
            && receipt["checks"].is_array()
            && arr(&receipt["checks"])
                .iter()
                .all(|c| status(policy, &hash(&c["publicKey"])) == "active"),
        failure,
    )?;
    if req["level"] == "formal" {
        require(
            policy["scope"] == req["scope"],
            "Formal execution scope changed.",
        )?;
        let proof = &receipt["checks"][0]["body"]["proof"];
        let program = checked_program(req, proof, code(ctx))?;
        if t == "case.act" {
            let item = item.ok_or_else(|| err(422, "Unknown case"))?;
            require(
                hash(&item["definition"]) == req["subject"]["source"],
                "Case is not pinned to this proof",
            )?;
            let projected = crate::cases::project(item, text(&ctx["now"]))?;
            let steps = arr(&req["ir"]["steps"]);
            let index = steps
                .iter()
                .position(|s| s["id"] == cmd["action"])
                .ok_or_else(|| err(422, "Unknown action"))?;
            let mask = steps.iter().enumerate().fold(1u64, |acc, (i, s)| {
                if projected["facts"].get(text(&s["id"])).is_some() {
                    acc | (1u64 << (i + 1))
                } else {
                    acc
                }
            });
            require(execute(&program, mask)[index], "Missing live dependency")?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn steps() -> V {
        json!([{"id":"a","requires":[],"kind":"person"},{"id":"b","requires":["a"],"kind":"person"}])
    }
    #[test]
    fn model_parity_and_mutants() {
        let steps = steps();
        let model = explore(&steps, 8).unwrap();
        assert_eq!(
            hash(&model),
            "sha256:932f30e0a6ad748f9949fae705b54b151fb8ca1dbfb02f25716d1c6ca999aebc"
        );
        for mutant in ["no-epoch", "no-dedup"] {
            assert!(explore_mutant(&steps, 8, mutant).is_err())
        }
        assert!(explore(&steps, 13).is_err());
    }
    #[test]
    fn standard_manifest_parity() {
        let mut state = json!({});
        init(&mut state, &V::Null, &V::Null).unwrap();
        let ctx = json!({"runtime":"test","actors":[{"id":"x","kind":"person","controller":"x","roles":["owner"]}],"assurance":state["assurance"]});
        let report = json!({"manifest":{"subject":{"policy":"v1"},"obligations":[{"id":"case-trace"}]},"bundle":{"trace":[],"changes":[]},"ir":{"steps":steps()}});
        let d = json!({"head":"abc","definition":{"actions":steps(),"objective":"Check"},"level":"standard","authors":["x"]});
        assert_eq!(
            hash(&assure(&report, &d, &ctx).unwrap()),
            "sha256:62ccdc3a1ad2ef15680e798e653d7720f86e4b1c2e812ac5068d33cac314bd08"
        )
    }
    #[test]
    fn permanent_revocation() {
        let mut state = json!({});
        init(&mut state, &V::Null, &V::Null).unwrap();
        let pin = hash(&json!("test"));
        let ctx = json!({"actor":{"kind":"person","roles":["owner"]}});
        for (op, version, ok) in [("pin", 1, true), ("revoke", 2, true), ("pin", 3, false)] {
            assert_eq!(
                apply(
                    &mut state,
                    &json!({"type":format!("assurance.{op}"),"version":version,"fingerprint":pin}),
                    &ctx
                )
                .is_ok(),
                ok
            );
        }
        assert_eq!(status(&state["assurance"], &pin), "revoked");
    }
    #[test]
    fn formal_receiver() {
        let d = json!({"profile":"process/1","object":"sample","actions":steps()});
        let ir = json!({"profile":"process-ir/1-compact","object":"sample","steps":steps()});
        let mut req = json!({"profile":"web5.check/1","level":"formal","scope":formal_scope(RUNTIME),"definition":d,
 "ir":ir,"hashes":{"runtime":RUNTIME},"subject":{"source":hash(&d),"ir":hash(&ir),"compiler":RUNTIME,"semantics":RUNTIME}});
        let proof = prove_fragment(&req).unwrap();
        let program = checked_program(&req, &proof, RUNTIME).unwrap();
        assert_eq!(execute(&program, 1), vec![true, false]);
        assert_eq!(execute(&program, 3), vec![true, true]);
        assert_eq!(execute(&program, 6), vec![false, false]);
        for field in [
            "statement",
            "axioms",
            "refinement",
            "translation",
            "program",
            "induction",
            "target",
        ] {
            let mut changed = proof.clone();
            changed[field] = json!("tamper");
            assert!(check_proof(&req, &changed, RUNTIME).is_err())
        }
        req["ir"]["steps"][1]["requires"] = json!([]);
        req["subject"]["ir"] = json!(hash(&req["ir"]));
        assert!(prove_fragment(&req).is_err())
    }

    #[test]
    fn receiver_checks_signed_solver_and_live_pins() {
        let key = gen_jwk();
        let public = public_jwk(&key);
        let pin = hash(&public);
        let mut policy = json!({"pins":[pin],"revoked":[]});
        let request =
            json!({"level":"enhanced","definition":{"actions":steps()},"ir":{"steps":steps()}});
        let proofs = json!([
            [
                "a",
                hash(&json!([["actor", "person"], ["role", null]])),
                null
            ],
            [
                "b",
                hash(&json!([
                    ["actor", "person"],
                    ["current", "a"],
                    ["role", null]
                ])),
                null
            ]
        ]);
        let body = json!({"result":"pass","request":hash(&request),"premises":"sat","witnesses":["a","b"],
 "solver":{"tool":"Z3","logic":"QF_LIA","answers":["sat","sat"],"input":hash(&steps()),"translation":{"kernel":"compact-guard-normalization/1","proof":proofs}}});
        let signed = |b: &V| json!({"publicKey":public,"body":b,"signature":sign_es256(&key,canonical(b).as_bytes()).unwrap()});
        let good = signed(&body);
        validate_evidence(&good, &request, &policy).unwrap();
        let mut changed = body.clone();
        changed["solver"]["answers"][1] = json!("unknown");
        assert!(validate_evidence(&signed(&changed), &request, &policy).is_err());
        let mut changed = body.clone();
        changed["witnesses"] = json!(["a"]);
        assert!(validate_evidence(&signed(&changed), &request, &policy).is_err());
        let mut altered = good.clone();
        altered["body"]["solver"]["input"] = json!(hash(&V::Null));
        assert!(validate_evidence(&altered, &request, &policy).is_err());
        policy["revoked"] = json!([pin]);
        assert!(validate_evidence(&good, &request, &policy).is_err());
    }
}
