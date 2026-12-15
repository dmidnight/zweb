// All checks run against the actor roster and the clock at this event.
use crate::{common::*, governance};
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use std::collections::HashSet;
const ROLES: &[&str] = &[
    "analyst",
    "developer",
    "runner",
    "reviewer",
    "designer",
    "controller",
    "cashier",
    "oracle",
];
const ACTIONS: &[&str] = &[
    "work.claim",
    "work.renew",
    "work.submit",
    "work.review",
    "work.dispute",
    "work.note",
    "case.act",
    "resource.observe",
    "dispatch.claim",
    "dispatch.release",
    "dispatch.receipt",
];
const KEYS: &[&str] = &["missionIds", "caseIds", "accountIds", "actions"];

pub fn machine_id(public_key: &str) -> String {
    format!("machine:{}", &hash(&json!(public_key))[7..])
}
fn lower_hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
fn public_key(key: &str) -> Option<VerifyingKey> {
    if !lower_hex(key, 66) {
        return None;
    }
    VerifyingKey::from_sec1_bytes(&hex::decode(key).ok()?).ok()
}
pub fn verify_proof(proof: &V, origin: &str, path: &str, body: &V, now: &str) -> Result<()> {
    let invalid = || err(403, "Invalid or expired workload assertion.");
    let key = text(&proof["publicKey"]);
    let vk = public_key(key).ok_or_else(invalid)?;
    let expiry = parse_time(&proof["expiresAt"]);
    let ttl = expiry - parse_time(&json!(now));
    let signed = json!(["web5.machine.v1", origin, path, body, proof["expiresAt"]]);
    let encoded = text(&proof["signature"]);
    if proof["type"] != "web5.machine.v1"
        || proof["origin"] != origin
        || proof["userId"] != machine_id(key)
        || proof["digest"] != hash(&signed)
        || !(1..=120000).contains(&ttl)
        || proof["expiresAt"] != iso(expiry)
        || !lower_hex(encoded, 128)
    {
        return Err(invalid());
    }
    let sig = Signature::from_slice(&hex::decode(encoded).map_err(|_| invalid())?)
        .map_err(|_| invalid())?;
    if sig.normalize_s().is_some() {
        return Err(invalid());
    }
    vk.verify(canonical(&signed).as_bytes(), &sig)
        .map_err(|_| invalid())
}
pub fn init(state: &mut V, _user: &V, _options: &V) -> Result<()> {
    if state["delegation"].is_null() {
        state["delegation"] = json!({"grants":[]});
    }
    Ok(())
}
fn live_ids(state: &V, now: &str) -> HashSet<String> {
    let members = governance::actors_at(&state["governance"], now);
    let mut live = HashSet::new();
    let at = parse_time(&json!(now));
    let person = |id: &str| find(&members, "id", id).filter(|m| m["kind"] == "person");
    // Topological walk excludes missing, expired, revoked or cyclic ancestors.
    for g in arr(&state["delegation"]["grants"]) {
        if g["revokedAt"].is_null()
            && parse_time(&g["expiresAt"]) > at
            && person(text(&g["issuer"])).is_some_and(|p| has(&p["roles"], "owner"))
            && person(text(&g["controller"])).is_some()
            && (g["parent"].is_null() || live.contains(text(&g["parent"])))
        {
            live.insert(text(&g["id"]).to_owned());
        }
    }
    live
}
pub fn actors(state: &V, now: &str) -> Result<V> {
    let live = live_ids(state, now);
    let mut result = json!([]);
    for g in arr(&state["delegation"]["grants"]) {
        if live.contains(text(&g["id"])) {
            push(
                &mut result,
                json!({"id":g["id"],"name":g["name"],"kind":g["kind"],"controller":g["controller"],
                "provider":g["provider"],"roles":g["roles"],"scope":g["scope"],"expiresAt":g["expiresAt"]}),
            );
        }
    }
    Ok(result)
}
pub fn assert_scope(state: &V, actor: &V, cmd: &V) -> Result<()> {
    let action = text(&cmd["type"]);
    let scope = &actor["scope"];
    require(
        has(&scope["actions"], action),
        "Action outside workload scope.",
    )?;
    if action.starts_with("work.") {
        let m = text(&cmd["missionId"]);
        require(
            has(&scope["missionIds"], m),
            "Mission outside workload scope.",
        )?;
        if action == "work.claim" {
            let task = find(&state["work"]["missions"], "id", m)
                .and_then(|x| find(&x["tasks"], "id", text(&cmd["taskId"])));
            require(
                task.is_some_and(|t| num(&t["cap"]) <= num(&scope["maxCost"])),
                "Task exceeds per-lease cost ceiling.",
            )?;
        }
    } else if action == "resource.observe" {
        require(
            has(&actor["roles"], "oracle") && has(&scope["accountIds"], text(&cmd["accountId"])),
            "Account outside oracle scope.",
        )?;
    } else {
        require(
            has(&scope["caseIds"], text(&cmd["caseId"])),
            "Case outside workload scope.",
        )?;
        if action.starts_with("dispatch.") {
            require(has(&actor["roles"], "runner"), "Runner required.")?;
        }
    }
    Ok(())
}
fn list(v: &V) -> bool {
    let mut seen = HashSet::new();
    v.is_array()
        && arr(v).len() <= 256
        && arr(v)
            .iter()
            .all(|s| (1..=160).contains(&text(s).encode_utf16().count()) && seen.insert(text(s)))
}
fn grant(state: &mut V, cmd: &V, actor: &V, at: &str) -> Result<()> {
    let name = text(&cmd["name"]);
    let provider = text(&cmd["provider"]);
    let key = text(&cmd["publicKey"]);
    let controller = text(&cmd["controller"]);
    let id = machine_id(key);
    require(
        name == name.trim()
            && (1..=80).contains(&name.encode_utf16().count())
            && !regex::Regex::new(r"[\p{Cc}\p{Cf}]").unwrap().is_match(name)
            && (1..=80).contains(&provider.len())
            && provider
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
            && matches!(text(&cmd["kind"]), "agent" | "system")
            && public_key(key).is_some(),
        "Invalid workload name, provider, type or compressed P-256 public key.",
    )?;
    let grants = &state["delegation"]["grants"];
    require(
        find(grants, "id", &id).is_none(),
        "A workload key can be enrolled only once.",
    )?;
    let members = governance::actors_at(&state["governance"], at);
    require(
        find(&members, "id", controller).is_some_and(|a| a["kind"] == "person"),
        "An enrolled controller is required.",
    )?;
    let expires = parse_time(&cmd["expiresAt"]);
    require(
        (1..=31536000000).contains(&(expires - parse_time(&json!(at))))
            && iso(expires) == cmd["expiresAt"],
        "Expiry must be within one year.",
    )?;
    require(cmd["scope"].is_object(), "Invalid assignment scope.")?;
    let scope = merge(&json!({"accountIds":[]}), &cmd["scope"]);
    require(
        scope.as_object().is_some_and(|m| {
            m.keys()
                .all(|k| k == "maxCost" || KEYS.contains(&k.as_str()))
        }) && KEYS.iter().all(|&k| list(&scope[k]))
            && scope["maxCost"]
                .as_u64()
                .is_some_and(|n| n <= 1_000_000_000_000),
        "Invalid assignment scope.",
    )?;
    let roles = &cmd["roles"];
    require(
        !arr(&scope["actions"]).is_empty()
            && arr(&scope["actions"])
                .iter()
                .all(|a| ACTIONS.contains(&text(a)))
            && list(roles)
            && !arr(roles).is_empty()
            && arr(roles).iter().all(|a| ROLES.contains(&text(a))),
        "Unsupported workload permissions.",
    )?;
    if !cmd["parent"].is_null() {
        let parent = text(&cmd["parent"]);
        let valid = live_ids(state, at).contains(parent)
            && find(grants, "id", parent).is_some_and(|p| {
                let parent_scope = &p["scope"];
                p["kind"] == cmd["kind"]
                    && p["controller"] == controller
                    && p["provider"] == provider
                    && parse_time(&p["expiresAt"]) >= expires
                    && num(&parent_scope["maxCost"]) >= num(&scope["maxCost"])
                    && arr(roles).iter().all(|r| has(&p["roles"], text(r)))
                    && KEYS.iter().all(|&k| {
                        arr(&scope[k])
                            .iter()
                            .all(|x| has(&parent_scope[k], text(x)))
                    })
            });
        require(valid, "Child grant exceeds its parent.")?;
    }
    push(
        &mut state["delegation"]["grants"],
        json!({"id":id,"name":name,"kind":cmd["kind"],"publicKey":key,"roles":roles,
        "controller":controller,"provider":provider,"scope":scope,"parent":cmd["parent"],"expiresAt":cmd["expiresAt"],
        "issuer":actor["id"],"createdAt":at}),
    );
    Ok(())
}
pub fn apply(state: &mut V, cmd: &V, ctx: &V) -> Result<bool> {
    let actor = &ctx["actor"];
    let id = text(&actor["id"]);
    let at = text(&ctx["now"]);
    let proof = &ctx["proof"];
    if id.starts_with("machine:") || proof["type"] == "web5.machine.v1" {
        require(
            proof["userId"] == id && live_ids(state, at).contains(id),
            "Inactive workload.",
        )?;
        verify_proof(
            proof,
            text(&proof["origin"]),
            "/api/machine/command",
            &json!({"realm":ctx["realm"],"id":ctx["id"],"head":ctx["head"],"cmd":cmd}),
            at,
        )?;
        assert_scope(state, actor, cmd)?;
        return Ok(false);
    }
    let action = text(&cmd["type"]);
    if !action.starts_with("delegate.") {
        return Ok(false);
    }
    require(actor["kind"] == "person", "A human sponsor is required.")?;
    init(state, actor, ctx)?;
    let owner = has(&actor["roles"], "owner");
    if action == "delegate.revoke" {
        let g = state["delegation"]["grants"]
            .as_array_mut()
            .and_then(|gs| {
                gs.iter_mut().find(|g| {
                    g["id"] == cmd["grantId"]
                        && g["revokedAt"].is_null()
                        && (owner || g["controller"] == id)
                })
            })
            .ok_or_else(|| {
                err(
                    403,
                    "Only a controller or owner can revoke an existing grant.",
                )
            })?;
        g["revokedAt"] = json!(at);
        g["revokedBy"] = json!(id);
        after_apply(state, cmd, ctx)?;
    } else {
        require(
            owner && action == "delegate.grant",
            "Owner authorization required.",
        )?;
        grant(state, cmd, actor, at)?;
    }
    Ok(true)
}
pub fn after_apply(state: &mut V, _cmd: &V, ctx: &V) -> Result<()> {
    if state["delegation"].is_null() {
        return Ok(());
    }
    let at = text(&ctx["now"]);
    let live = live_ids(state, at);
    if let Some(gs) = state["delegation"]["grants"].as_array_mut() {
        for g in gs {
            if !live.contains(text(&g["id"]))
                && g["revokedAt"].is_null()
                && parse_time(&g["expiresAt"]) > parse_time(&ctx["now"])
            {
                g["revokedAt"] = json!(at);
                g["revokedBy"] = json!("policy");
            }
        }
    }
    if let Some(ms) = state["work"]["missions"].as_array_mut() {
        for m in ms {
            if let Some(ts) = m["tasks"].as_array_mut() {
                for t in ts {
                    let worker = text(&t["lease"]["actor"]);
                    if t["status"] == "running"
                        && worker.starts_with("machine:")
                        && !live.contains(worker)
                    {
                        t["status"] = json!("uncertain");
                        t["fence"] = json!(num(&t["fence"]) + 1);
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_original_noble_signature_vector() -> Result<()> {
        let origin = "https://trusted.example";
        let fields =
            json!({"realm":"a","id":"x","head":"r","cmd":{"type":"case.act","caseId":"c"}});
        let proof = json!({
            "type":"web5.machine.v1",
            "userId":"machine:4b290c73ec206328b58ef789b79454adfb93d78f4b38ed897e469e0acaea9903",
            "publicKey":"02591ab771ebbcfd6d9cb9094d106528add1a69d44c2c1f627f089ec58b9c61adf",
            "origin":origin,
            "digest":"sha256:381bd4a2de8e4cf0f6438a1c26d6cb282e7d57ed93e464cc1d0f55dda7f00c57",
            "signature":"1ce3a5391ef2081672d4d61de2a12d3839d041cbb40b8e3566de02dd9102f3c108a51a6ec931665396573f6761c55f35ea34b4160bc312dcb5afc65edac9ee39",
            "expiresAt":"2026-12-01T12:00:00.000Z"
        });
        verify_proof(
            &proof,
            origin,
            "/api/machine/command",
            &fields,
            "2026-12-01T11:59:00.000Z",
        )
    }
}
