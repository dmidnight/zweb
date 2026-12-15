//! A private quote can precede a paid allocation. Bound that admission and
//! retain a compact rollback barrier without accepting data or accumulating
//! unauthenticated rosters. Payments use the existing lease engine.
use super::*;
use std::{
    collections::{HashMap, HashSet},
    hash::{BuildHasher, RandomState},
    sync::{LazyLock, Mutex},
    time::{Duration, Instant},
};

const MAX_PENDING: usize = 4096;
const MAX_PENDING_NONCES: usize = 128;
const MAX_PEERS: usize = 2048;
const PROBE_RETENTION_MS: i64 = 10 * 60_000;

pub(crate) fn is_action(action: &str) -> bool {
    matches!(
        action,
        "lease/status"
            | "lease/order"
            | "lease/grant"
            | "lease/revoke"
            | "lease/correct"
            | "lease/pay"
    )
}

// Rate buckets contain only short-lived, process-keyed peer hashes. Protect
// new admissions and requests which can allocate receivers separately from
// settlement, corrections and revocation.
#[derive(Default)]
struct Budget {
    expires: Option<Instant>,
    peers: HashMap<u64, usize>,
    count: usize,
}
impl Budget {
    fn charge(&mut self, peer: u64, now: Instant) -> Result<()> {
        if self.expires.is_none_or(|end| now >= end) {
            self.expires = Some(now + Duration::from_secs(60));
            self.count = 0;
            self.peers.clear();
        }
        check(
            self.count < MAX_PEERS && *self.peers.get(&peer).unwrap_or(&0) < 12,
            429,
            "Too many storage plan requests. Wait a minute.",
        )?;
        *self.peers.entry(peer).or_default() += 1;
        self.count += 1;
        Ok(())
    }
}
static NEW: LazyLock<Mutex<Budget>> = LazyLock::new(Mutex::default);
static ORDERS: LazyLock<Mutex<Budget>> = LazyLock::new(Mutex::default);
static SALT: LazyLock<RandomState> = LazyLock::new(RandomState::new);
fn charge(limit: &Mutex<Budget>, r: &Request) -> Result<()> {
    let peer = SALT.hash_one(crate::auth::client_ip(r)?);
    limit
        .lock()
        .map_err(|_| err(503, "Storage plans busy."))?
        .charge(peer, Instant::now())
}

// Full signature verification has already checked that each raw solo event
// commits to its predecessor and each policy to the previous signed event.
// Compare the verified prefix under the store writer, including on the first
// request after payment. Compact checkpoints cannot serve stale catch-up.
fn follows(tenant: &V, authority: &V, action: &str, r: &Request, pin: &str) -> Result<bool> {
    let prior = &tenant["leasePin"];
    let selected = destination(&latest(authority)?["body"], &r.origin, pin);
    let mut previous = false;
    if !prior.is_null() {
        let depth = num(&prior["depth"]) as usize;
        let seq = num(&prior["seq"]) as usize;
        let events = arr(&authority["bundle"]["events"]);
        check(
            depth > 0
                && events.len() >= depth
                && hash(&events[depth - 1]["raw"]) == prior["raw"]
                && (events.len() > depth
                    || arr(&authority["events"])
                        .get(seq)
                        .is_some_and(|event| hash(event) == tenant["policyHash"])),
            409,
            "Stale or conflicting wallet policy.",
        )?;
        previous = prior["origin"] == r.origin
            && prior["pin"] == pin
            && (prior["selected"] == true || tenant["policyHash"] == r.user["policy"]);
    }
    check(
        selected || action == "policy" && previous,
        403,
        "Provider not selected by this wallet.",
    )?;
    Ok(selected)
}

// A successful price inquiry is not permanent registration. When admitting
// a new unpaid DID, reclaim only idle, uncommitted probes. The grace period
// exceeds the entire possible replay interval. Keep every paid checkpoint,
// historical invoice, renewal grant, explicit withdrawal and data holder.
fn clear_probes(db: &mut V, clock: i64) {
    let mut edges = db["edge"].take();
    if let Some(tenants) = edges.as_object_mut() {
        let invoiced: HashSet<_> = arr(&db["leaseOrders"])
            .iter()
            .map(|row| text(&row["owner"]))
            .collect();
        tenants.retain(|did, tenant| {
            tenant["leaseOnly"] != true
                || tenant["leaseFence"] == true
                || tenant["leasePin"]["selected"] != true
                || num(&tenant["lastClock"]).saturating_add(PROBE_RETENTION_MS) >= clock
                || tenant["nonces"]
                    .as_object()
                    .is_none_or(|m| m.values().any(|until| num(until) >= clock))
                || !db["leases"][did].is_null()
                || !db["dwn"][did].is_null()
                || invoiced.contains(did.as_str())
        });
    }
    db["edge"] = edges;
}

pub(super) fn pending(
    db: &mut V,
    authority: &V,
    action: &str,
    r: &Request,
    pin: &str,
) -> Result<()> {
    let did = text(&r.user["id"]);
    if db["edge"][did].is_null() {
        charge(&NEW, r)?;
        clear_probes(db, millis());
        let count = db["edge"]
            .as_object()
            .into_iter()
            .flat_map(|m| m.values())
            .filter(|t| t["leaseOnly"] == true)
            .take(MAX_PENDING)
            .count();
        check(count < MAX_PENDING, 429, "Unpaid storage admission full.")?;
    }
    let tenant = &mut db["edge"][did];
    let selected = follows(tenant, authority, action, r, pin)?;
    consume(tenant, &r.user, millis())?;
    // Reserve a small number of slots for a withdrawal, reconciliation or
    // revocation even if polling or repeated invoice requests filled the rest.
    let reserve = if matches!(action, "lease/status" | "lease/order" | "lease/grant") {
        8
    } else {
        0
    };
    check(
        tenant["nonces"]
            .as_object()
            .is_some_and(|m| m.len() <= MAX_PENDING_NONCES - reserve),
        429,
        "Too many pending storage requests. Wait for earlier requests to expire.",
    )?;
    let events = arr(&authority["bundle"]["events"]);
    let last = events
        .last()
        .ok_or_else(|| err(422, "Missing identity history."))?;
    tenant["leaseOnly"] = json!(true);
    if !selected {
        tenant["leaseFence"] = json!(true);
    }
    tenant["policyHash"] = r.user["policy"].clone();
    tenant["leasePin"] = json!({
        "depth":events.len(),"raw":hash(&last["raw"]),"seq":latest(authority)?["body"]["seq"],
        "selected":selected,"origin":r.origin,"pin":pin
    });
    Ok(())
}

pub(super) fn promote(
    tenant: &mut V,
    authority: V,
    action: &str,
    r: &Request,
    pin: &str,
) -> Result<()> {
    if tenant["leasePin"].is_null() {
        return checkpoint(tenant, authority, action, &r.user, &r.origin, pin);
    }
    follows(tenant, &authority, action, r, pin)?;
    let state = tenant
        .as_object_mut()
        .ok_or_else(|| err(503, "Invalid pending storage admission."))?;
    state.remove("leaseOnly");
    state.remove("leasePin");
    state.remove("leaseFence");
    tenant["authority"] = authority;
    tenant["policyHash"] = r.user["policy"].clone();
    Ok(())
}

// Consume the one-use authorization before any possibly long-running chain
// operation. lease::edge checks this exact signed policy again inside each
// protected mutation, including settlement after an external lookup.
pub(crate) fn admit(r: &mut Request) -> Result<()> {
    no_credentials(r)?;
    let action = r.path.strip_prefix("/api/edge/").unwrap_or("").to_owned();
    check(is_action(&action), 404, "Unknown portable lease operation.")?;
    check(
        canonical(&r.input["body"]).len() <= 16 * 1024,
        413,
        "Lease command too large.",
    )?;
    let pin = hash(&storage::open(&r.store)?.public);
    let authority = authenticate(r, &action, &pin)?;
    crate::lease::edge::validate(r, &action)?;
    if matches!(action.as_str(), "lease/order" | "lease/grant") {
        charge(&ORDERS, r)?;
    }
    r.user["pin"] = json!(pin);
    let did = text(&r.user["id"]);
    r.store.update(|db| {
        let unknown = db["edge"][did].is_null();
        if (unknown || db["edge"][did]["leaseOnly"] == true)
            && crate::lease::quota(db, did, &r.origin) == Some(0)
        {
            if unknown {
                crate::lease::edge::initial(r, &action)?;
            }
            return pending(db, &authority, &action, r, &pin);
        }
        let tenant = &mut db["edge"][did];
        promote(tenant, authority, &action, r, &pin)?;
        consume(tenant, &r.user, millis())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_budget_is_per_peer_and_bounded_under_churn() -> Result<()> {
        let mut limit = Budget::default();
        let now = Instant::now();
        for _ in 0..12 {
            limit.charge(1, now)?;
        }
        assert_eq!(limit.charge(1, now).unwrap_err().status, 429);
        for id in 12..MAX_PEERS {
            limit.charge(id as u64, now)?;
        }
        assert_eq!(limit.charge(2, now).unwrap_err().status, 429);
        assert!(limit.peers.len() <= MAX_PEERS);
        limit.charge(1, now + Duration::from_secs(60))?;
        assert_eq!(limit.peers.len(), 1);
        Ok(())
    }

    #[test]
    fn reclaim_only_expired_status_probes_even_at_saturation() {
        let now = millis();
        let old = json!({
            "leaseOnly":true,"leasePin":{"selected":true},
            "lastClock":now-PROBE_RETENTION_MS-1,"nonces":{"sample":now-1}
        });
        let mut db = json!({
            "leaseOrders":[{"owner":"invoice","order":{"status":"expired"}}],
            "leases":{"revoked":{"grant":null},"grant":{"grant":{"remaining":1}}},
            "dwn":{"records":{"records":[]}}
        });
        for i in 0..MAX_PENDING {
            db["edge"][i.to_string()] = old.clone();
        }
        for key in [
            "invoice",
            "revoked",
            "grant",
            "records",
            "fence",
            "withdrawn",
            "paid",
            "live",
            "fresh",
        ] {
            db["edge"][key] = old.clone();
        }
        db["edge"]["fence"]["leaseFence"] = json!(true);
        db["edge"]["withdrawn"]["leasePin"]["selected"] = json!(false);
        db["edge"]["paid"]["leaseOnly"] = V::Null;
        db["edge"]["live"]["nonces"]["sample"] = json!(now);
        db["edge"]["fresh"]["lastClock"] = json!(now - PROBE_RETENTION_MS);
        clear_probes(&mut db, now);
        assert_eq!(db["edge"].as_object().unwrap().len(), 9);
        assert_eq!(db["edge"]["invoice"], old);
        assert!(db["edge"]["0"].is_null());
        clear_probes(&mut db, now + 1);
        assert_eq!(db["edge"].as_object().unwrap().len(), 7);
        assert!(db["edge"]["live"].is_null());
        assert!(db["edge"]["fresh"].is_null());
    }
}
