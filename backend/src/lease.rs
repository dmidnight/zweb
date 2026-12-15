// A lease is renewed only by a confirmed shielded payment. The node never
// initiates a transfer and a renewal capability conveys no spending key.
use crate::{common::*, zebra};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::env;
use subtle::ConstantTimeEq;

pub(crate) mod edge;

// Only the signed lease entry point can construct a wallet administrator.
// The caller never selects the authentication mode inside a request body.
#[derive(Clone, Copy)]
enum Caller {
    Hosted,
    Administrator(edge::Administrator),
}

impl Caller {
    fn authorize(self, db: &mut V, r: &Request) -> Result<V> {
        match self {
            Self::Hosted => r.authorize(db),
            Self::Administrator(admin) => admin.authorize(db, r),
        }
    }
}

const DAY: i64 = 86_400_000;
const INVOICE_MS: i64 = 900_000;
const MAX: i64 = 9_007_199_254_740_991;
const WORKSPACE_FREE_BYTES: i64 = 10_485_760;

fn setting(key: &str, default: i64) -> i64 {
    env::var(key).map_or(default, |s| {
        s.parse()
            .ok()
            .filter(|v| (0..=MAX).contains(v))
            .unwrap_or(0)
    })
}
fn configured(key: &str) -> bool {
    env::var_os(key).is_some_and(|s| !s.is_empty())
}
fn explicit_free() -> Option<i64> {
    configured("ZWEB_FREE_BYTES").then(|| setting("ZWEB_FREE_BYTES", 0))
}
fn free(user: &str, allowance: Option<i64>) -> i64 {
    allowance.unwrap_or_else(|| {
        if web5_identity::valid_did(user) {
            0
        } else {
            WORKSPACE_FREE_BYTES
        }
    })
}

// origin is the server's configured RP, never an Origin or Host supplied by
// the caller. A shared service can exempt only the configured wallet ID.
// Neither creating an account first nor presenting a bearer token selects it.
fn local_account(
    origin: &str,
    user: &str,
    mode: &str,
    owner: &str,
    shared: bool,
    private_listener: bool,
) -> bool {
    if user.is_empty() || !matches!(mode, "auto" | "self-hosted" | "hosted") {
        return false;
    }
    if !owner.is_empty() {
        return owner == user;
    }
    if shared || !(mode == "self-hosted" || mode == "auto" && private_listener) {
        return false;
    }
    url::Url::parse(origin).is_ok_and(|url| {
        url.origin().ascii_serialization() == origin
            && matches!(url.scheme(), "http" | "https")
            && match url.host() {
                Some(url::Host::Domain("localhost")) => true,
                Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
                Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
                _ => false,
            }
    })
}
fn self_hosted(origin: &str, user: &str) -> bool {
    let mode = env::var_os("ZWEB_STORAGE_MODE").unwrap_or_else(|| "auto".into());
    let owner = env::var_os("ZWEB_STORAGE_OWNER").unwrap_or_default();
    let (Some(mode), Some(owner)) = (mode.to_str(), owner.to_str()) else {
        return false;
    };
    let private_listener = env::var("HOST").map_or(true, |s| {
        s == "localhost"
            || s.parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    });
    local_account(
        origin,
        user,
        mode,
        owner,
        configured("ZWEB_LEASE_ZATS")
            || configured("ZWEB_FREE_BYTES")
            || configured("WEB5_TRUSTED_PROXY_IP"),
        private_listener,
    )
}
fn require_hosted(origin: &str, user: &str) -> Result<()> {
    check(
        !self_hosted(origin, user),
        409,
        "Self-hosted storage does not require a lease.",
    )
}
fn supported(pool: &str) -> bool {
    pool == "ironwood"
}
fn plan(user: &str) -> Result<V> {
    let days = setting("ZWEB_LEASE_DAYS", 30);
    let bytes = setting("ZWEB_LEASE_BYTES", 104_857_600);
    let price = setting("ZWEB_LEASE_ZATS", 0);
    let pool = env::var("ZWEB_LEASE_POOL").unwrap_or_else(|_| "ironwood".into());
    let config = zebra::lease_config()?;
    check(
        supported(&pool)
            && !config.is_null()
            && bytes > free(user, explicit_free())
            && (1..=365).contains(&days)
            && (1..=2_100_000_000_000_000).contains(&price),
        503,
        "Storage leases are unavailable.",
    )?;
    Ok(
        json!({"bytes":bytes,"days":days,"amount":price.to_string(),"confirmations":config["confirmations"],"pool":pool}),
    )
}
fn active(state: &V, time: i64) -> bool {
    parse_time(&state["expiresAt"]) > time
}
// A DID proves authority over its own records. Shared providers grant
// storage independently and must opt in to a free DID tier.
fn shared_capacity(lease: &V, user: &str, allowance: Option<i64>, clock: i64) -> i64 {
    let baseline = free(user, allowance);
    if active(lease, clock) {
        num(&lease["bytes"]).max(baseline)
    } else {
        baseline
    }
}
pub fn quota(db: &V, user: &str, origin: &str) -> Option<i64> {
    if self_hosted(origin, user) {
        return None;
    }
    Some(shared_capacity(
        &db["leases"][user],
        user,
        explicit_free(),
        millis(),
    ))
}
fn open<'a>(db: &'a V, user: &str) -> Option<&'a V> {
    arr(&db["leaseOrders"]).iter().rev().find(|row| {
        let o = &row["order"];
        row["owner"] == user
            && (o["status"] == "pending"
                || o["status"] == "open" && parse_time(&o["expiresAt"]) > millis())
    })
}
// A wallet may have sent funds just before expiry and lost its connection.
// Only the holder can reconcile the most recent expired invoice, and only
// while no new invoice has superseded it. Do not ask them to send again.
fn expired<'a>(db: &'a V, user: &str) -> Option<&'a V> {
    let row = arr(&db["leaseOrders"])
        .iter()
        .rev()
        .find(|row| row["owner"] == user)?;
    let o = &row["order"];
    (o["status"] == "open" && parse_time(&o["expiresAt"]) <= millis()).then_some(o)
}
fn view(db: &V, user: &str, origin: &str) -> V {
    let s = &db["leases"][user];
    let used = crate::dwn::used(db, user);
    let Some(quota) = quota(db, user, origin) else {
        return json!({"storageMode":"self-hosted","usedBytes":used,"freeBytes":null,
            "quotaBytes":null,"active":false,"expiresAt":null,"plan":null,"renewal":null,
            "order":null,"expiredOrder":null,"lastReceipt":s["lastReceipt"]});
    };
    let g = &s["grant"];
    let enabled = parse_time(&g["expiresAt"]) > millis()
        && num(&g["remaining"]) > 0
        && edge::valid_grant(db, user, g, origin);
    json!({"storageMode":"hosted","usedBytes":used,"freeBytes":free(user, explicit_free()),"quotaBytes":quota,"active":active(s,millis()),"expiresAt":s["expiresAt"],"plan":plan(user).ok(),
    "expiredOrder":expired(db,user),"order":open(db,user).map(|r|&r["order"]),"lastReceipt":s["lastReceipt"],
    "renewal":enabled.then(||json!({"remaining":g["remaining"],"expiresAt":g["expiresAt"],"amount":g["plan"]["amount"]}))})
}
fn grant_cycles(input: &V, plan: &V) -> Result<i64> {
    let cycles = num(&input["cycles"]);
    require(
        (1..=12).contains(&cycles) && input == &json!({"cycles":cycles,"plan":plan}),
        "Approve the current plan and 1 to 12 periods.",
    )?;
    Ok(cycles)
}
fn grant(r: &Request, caller: Caller) -> Result<V> {
    require_hosted(&r.origin, text(&r.user["id"]))?;
    let plan = plan(text(&r.user["id"]))?;
    let cycles = grant_cycles(&r.input, &plan)?;
    let raw = token(32);
    let expires = iso(millis() + (cycles + 1) * num(&plan["days"]) * DAY);
    r.store.update(|db| {
        let proof = caller.authorize(db, r)?;
        db["leases"][text(&r.user["id"])]["grant"] = json!({
            "digest":hash(&json!(raw)),"plan":plan,"remaining":cycles,"cycles":cycles,
            "expiresAt":expires,"origin":r.origin,"proof":proof
        });
        Ok(
            json!({"token":raw,"renewUrl":format!("{}/api/lease/renew",r.origin),
            "expiresAt":expires,"plan":plan,"cycles":cycles}),
        )
    })
}
fn identity(db: &V, r: &Request, caller: Caller) -> Result<(String, V)> {
    if let Caller::Administrator(admin) = caller {
        admin.check(db, r)?;
        return Ok((text(&r.user["id"]).into(), V::Null));
    }
    if r.header("authorization").is_empty() {
        let u = r.check_user(db)?;
        return Ok((text(&u["id"]).into(), V::Null));
    }
    let raw = r
        .header("authorization")
        .strip_prefix("Bearer ")
        .unwrap_or("");
    let digest = hash(&json!(raw));
    if raw.len() == 43 {
        for (owner, s) in db["leases"].as_object().into_iter().flatten() {
            let g = &s["grant"];
            if bool::from(text(&g["digest"]).as_bytes().ct_eq(digest.as_bytes()))
                && g["origin"] == r.origin
                && parse_time(&g["expiresAt"]) > millis()
                && edge::valid_grant(db, owner, g, &r.origin)
            {
                require_hosted(&r.origin, owner)?;
                return Ok((owner.clone(), json!(digest)));
            }
        }
    }
    Err(err(403, "Invalid or expired renewal capability."))
}
fn due(s: &V, plan: &V, time: i64) -> bool {
    let g = &s["grant"];
    parse_time(&s["expiresAt"]) <= time + num(&plan["days"]) * DAY / 5
        && num(&g["remaining"]) > 0
        && g["plan"] == *plan
}
fn order(r: &Request, caller: Caller) -> Result<V> {
    let mut snapshot = r.store.read()?;
    let (owner, _) = identity(&snapshot, r, caller)?;
    require_hosted(&r.origin, &owner)?;
    let terms = plan(&owner)?;
    let validate = |db: &mut V| -> Result<(String, V, V)> {
        let (owner, agent) = identity(db, r, caller)?;
        let proof = if agent.is_null() {
            require(
                (matches!(caller, Caller::Administrator(_)) || r.path == "/api/lease/order")
                    && r.input == json!({"plan":terms}),
                "Approve the current lease terms.",
            )?;
            caller.authorize(db, r)?
        } else {
            check(
                r.path == "/api/lease/renew" && due(&db["leases"][&owner], &terms, millis()),
                409,
                "Renewal not due, terms changed or grant exhausted.",
            )?;
            V::Null
        };
        let s = &db["leases"][&owner];
        check(
            !active(s, millis()) || s["bytes"] == terms["bytes"],
            409,
            "Capacity changed. Wait for the current lease to expire.",
        )?;
        Ok((owner, agent, proof))
    };
    let existing = |db: &V, owner: &str, agent: &V| -> Result<Option<V>> {
        if let Some(row) = open(db, owner) {
            check(
                row["plan"] == terms
                    && (agent.is_null() || row["grant"] == *agent)
                    && row["origin"] == r.origin,
                409,
                "Resolve the previous invoice first.",
            )?;
            return Ok(Some(json!({"order":row["order"]})));
        }
        Ok(None)
    };
    let (owner, agent, _) = validate(&mut snapshot)?;
    if existing(&snapshot, &owner, &agent)?.is_some() {
        return r.store.update(|db| {
            let (owner, agent, _) = validate(db)?;
            existing(db, &owner, &agent)?.ok_or_else(|| err(409, "Lease changed."))
        });
    }
    edge::quote_capacity(&snapshot, &owner, millis())?;
    let nonce = hex::encode(rand::random::<[u8; 32]>());
    let height = zebra::chain_tip()? + 1;
    let receiver = zebra::address(&nonce[..22])?;
    let id = uuid();
    let config = zebra::lease_config()?;
    let url = format!("{}/api/lease/pay/{id}", r.origin);
    let mut required = zebra::quote(&url, &config, &receiver, height, &nonce)?;
    required["resource"]["description"] = json!("DWN storage lease");
    required["accepts"][0]["extra"]["lease"] = terms.clone();
    r.store.update(|db|{
        let (owner,agent,proof)=validate(db)?;
        if let Some(old)=existing(db,&owner,&agent)?{return Ok(old)}
        edge::quote_capacity(db, &owner, millis())?;
        zebra::unused_receiver(db,&receiver)?;
        let invoice=json!({"id":id,"required":required,"expiresAt":iso(millis()+INVOICE_MS),"status":"open"});
        push(&mut db["leaseOrders"],json!({"owner":owner,"order":invoice,"origin":r.origin,"plan":terms,"proof":proof,"grant":agent}));
        Ok(json!({"order":invoice}))
    })
}
fn lookup(db: &V, r: &Request, id: &str, caller: Caller) -> Result<usize> {
    let (owner, agent) = identity(db, r, caller)?;
    arr(&db["leaseOrders"])
        .iter()
        .position(|row| {
            row["owner"] == owner
                && row["order"]["id"] == id
                && row["origin"] == r.origin
                && (agent.is_null() || row["grant"] == agent)
        })
        .ok_or_else(|| err(404, "Unknown lease invoice."))
}
fn valid_tx(tx: &str) -> bool {
    tx.len() == 64
        && tx
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
fn unique(db: &V, i: usize, tx: &str) -> Result<()> {
    require(valid_tx(tx), "Invalid Zcash transaction ID.")?;
    check(
        !arr(&db["leaseOrders"]).iter().enumerate().any(|(j, row)| {
            j != i && row["order"]["status"] == "paid" && row["order"]["transaction"] == tx
        }),
        409,
        "Transaction already submitted.",
    )
}
fn correct(r: &Request, caller: Caller) -> Result<V> {
    r.store.update(|db| {
        let proof = caller.authorize(db, r)?;
        let i = lookup(db, r, text(&r.input["id"]), caller)?;
        let owner = text(&r.user["id"]);
        check(
            db["leaseOrders"][i]["order"]["status"] == "pending"
                || expired(db, owner).is_some_and(|o| o["id"] == r.input["id"]),
            409,
            "No pending transaction.",
        )?;
        let tx = text(&r.input["transaction"]);
        unique(db, i, tx)?;
        db["leaseOrders"][i]["order"]["transaction"] = json!(tx);
        db["leaseOrders"][i]["order"]["status"] = json!("pending");
        db["leaseOrders"][i]["correction"] = proof;
        Ok(json!({"order":db["leaseOrders"][i]["order"]}))
    })
}
fn settle(db: &mut V, i: usize, tx: &str, mut receipt: V, time: i64) -> Result<V> {
    let row = db["leaseOrders"][i].clone();
    let order = &row["order"];
    if let Some(existing) = settled_receipt(order, tx)? {
        return Ok(existing);
    }
    let terms = &row["plan"];
    check(
        order["status"] == "pending"
            && order["transaction"] == tx
            && receipt["success"] == true
            && receipt["transaction"] == tx
            && receipt["network"] == "zcash:mainnet"
            && receipt["amount"] == terms["amount"]
            && num(&receipt["height"])
                >= num(&order["required"]["accepts"][0]["extra"]["minHeight"])
            && num(&receipt["confirmations"]) >= num(&terms["confirmations"])
            && valid_tx(text(&receipt["blockHash"])),
        409,
        "Unverified settlement.",
    )?;
    unique(db, i, tx)?;
    zebra::unredeemed(db, tx)?;
    let start = parse_time(&db["leases"][text(&row["owner"])]["expiresAt"]).max(time);
    let end = iso(start + DAY * num(&terms["days"]));
    receipt["startsAt"] = json!(iso(start));
    receipt["expiresAt"] = json!(end);
    receipt["invoice"] = order["id"].clone();
    receipt["bytes"] = terms["bytes"].clone();
    let s = &mut db["leases"][text(&row["owner"])];
    if !row["grant"].is_null() && s["grant"]["digest"] == row["grant"] {
        let remaining = num(&s["grant"]["remaining"]);
        check(remaining > 0, 409, "Renewal grant exhausted.")?;
        s["grant"]["remaining"] = json!(remaining - 1);
    }
    s["expiresAt"] = json!(end);
    s["bytes"] = terms["bytes"].clone();
    s["lastReceipt"] = receipt.clone();
    if let Some(tenant) = db
        .get_mut("edge")
        .and_then(|edge| edge.get_mut(text(&row["owner"])))
        .and_then(V::as_object_mut)
    {
        tenant.remove("leaseOnly");
    }
    db["leaseOrders"][i]["order"]["status"] = json!("paid");
    db["leaseOrders"][i]["order"]["receipt"] = receipt.clone();
    Ok(receipt)
}
fn paid(r: &mut Request, receipt: &V) -> Result<V> {
    r.set_header("payment-response", &STANDARD.encode(receipt.to_string()))?;
    Ok(json!({"status":"paid","receipt":receipt}))
}
// A poll requests the stored result. A submitted proof must match the
// original terms even when the wallet is retrying a settled invoice.
fn payment_tx(order: &V, raw: &str, input: &V) -> Result<String> {
    let required = &order["required"];
    let tx = if raw.is_empty() && input["payment"].is_null() {
        text(&order["transaction"]).to_owned()
    } else {
        let p: V = if raw.is_empty() {
            input["payment"].clone()
        } else {
            require(
                raw.len() <= 16384 && input["payment"].is_null(),
                "Invalid payment header.",
            )?;
            STANDARD
                .decode(raw)
                .ok()
                .and_then(|x| serde_json::from_slice(&x).ok())
                .ok_or_else(|| err(422, "Malformed x402 payment."))?
        };
        let tx = text(&p["payload"]["transaction"]);
        require(
            valid_tx(tx)
                && p == json!({"x402Version":2,"resource":required["resource"],"accepted":required["accepts"][0],"payload":{"transaction":tx}}),
            "Payment terms mismatch.",
        )?;
        tx.to_owned()
    };
    Ok(tx)
}

// A holder may have corrected an earlier transaction while a chain
// read was in flight. Never acknowledge a different transaction as paid.
fn settled_receipt(order: &V, tx: &str) -> Result<Option<V>> {
    if order["status"] != "paid" {
        return Ok(None);
    }
    check(
        valid_tx(tx)
            && order["transaction"] == tx
            && order["receipt"]["transaction"] == tx
            && order["receipt"]["invoice"] == order["id"],
        409,
        "Invoice already settled with different payment details.",
    )?;
    Ok(Some(order["receipt"].clone()))
}

fn pay(r: &mut Request, id: &str, caller: Caller) -> Result<V> {
    let db = r.store.read()?;
    let idx = lookup(&db, r, id, caller)?;
    let row = &db["leaseOrders"][idx];
    let order = &row["order"];
    let required = &order["required"];
    check(
        supported(text(&row["plan"]["pool"]))
            && required["resource"]["url"] == format!("{}/api/lease/pay/{id}", r.origin),
        409,
        "Unsupported settlement profile.",
    )?;
    let raw = r.header("payment-signature");
    if raw.is_empty() && r.input["payment"].is_null() && order["status"] == "open" {
        require_hosted(&r.origin, text(&row["owner"]))?;
        check(
            parse_time(&order["expiresAt"]) > millis(),
            410,
            "Quote expired.",
        )?;
        r.status = 402;
        r.set_header("payment-required", &STANDARD.encode(required.to_string()))?;
        return Ok(required.clone());
    }
    let tx = payment_tx(order, raw, &r.input)?;
    if let Some(existing) = settled_receipt(order, &tx)? {
        return paid(r, &existing);
    }
    let existing = r.store.update(|db| {
        let i = lookup(db, r, id, caller)?;
        if let Some(existing) = settled_receipt(&db["leaseOrders"][i]["order"], &tx)? {
            return Ok(Some(existing));
        }
        unique(db, i, &tx)?;
        let o = &mut db["leaseOrders"][i]["order"];
        if o["status"] == "open" {
            check(
                parse_time(&o["expiresAt"]) > millis(),
                410,
                "Quote expired.",
            )?;
            o["transaction"] = json!(tx);
            o["status"] = json!("pending");
        }
        check(
            o["status"] == "pending" && o["transaction"] == tx,
            409,
            "A different transaction is pending.",
        )?;
        Ok(None)
    })?;
    if let Some(existing) = existing {
        return paid(r, &existing);
    }
    let Ok(receipt) = zebra::verify_settlement(required, &tx) else {
        // Recheck authorization and any concurrent resolution after RPC.
        let db = r.store.read()?;
        let i = lookup(&db, r, id, caller)?;
        let latest = &db["leaseOrders"][i]["order"];
        if let Some(existing) = settled_receipt(latest, &tx)? {
            return paid(r, &existing);
        }
        check(
            latest["status"] == "pending" && latest["transaction"] == tx,
            409,
            "A different transaction is pending.",
        )?;
        r.status = 202;
        return Ok(json!({"status":"pending"}));
    };
    let result = r.store.update(|db| {
        let i = lookup(db, r, id, caller)?;
        settle(db, i, &tx, receipt, millis())
    })?;
    paid(r, &result)
}
fn revoke(r: &Request, caller: Caller) -> Result<V> {
    r.store.update(|db| {
        caller.authorize(db, r)?;
        db["leases"][text(&r.user["id"])]["grant"] = V::Null;
        Ok(json!({"revoked":true}))
    })
}

pub fn handle(r: &mut Request) -> Result<V> {
    let path = r.path.clone();
    // A passkey on an unrelated account must never elevate an agent grant
    // to holder-only reconciliation or amendment rights.
    check(
        r.header("authorization").is_empty()
            || path == "/api/lease/renew"
            || path.starts_with("/api/lease/pay/"),
        403,
        "This operation requires the holder session alone.",
    )?;
    if !r.header("authorization").is_empty() {
        // Obtain the current DWN key outside the transaction. The grant and
        // its exact issuer policy are checked again inside every mutation.
        let db = r.store.read()?;
        let (owner, _) = identity(&db, r, Caller::Hosted)?;
        edge::check_grant_provider(&db, &owner, r)?;
    }
    match path.as_str() {
        "/api/lease/status" => {
            let db = r.store.read()?;
            let u = r.check_user(&db)?;
            Ok(view(&db, text(&u["id"]), &r.origin))
        }
        "/api/lease/order" | "/api/lease/renew" => order(r, Caller::Hosted),
        "/api/lease/grant" => grant(r, Caller::Hosted),
        "/api/lease/revoke" => revoke(r, Caller::Hosted),
        "/api/lease/correct" => correct(r, Caller::Hosted),
        _ => pay(
            r,
            path.strip_prefix("/api/lease/pay/")
                .ok_or_else(|| err(404, "Unknown lease route."))?,
            Caller::Hosted,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_did_storage_requires_explicit_capacity() {
        let did = "did:zweb:solo:IE238Ix_9DS5zdG3fZdn88jgZGkNACMbD7Ae3n6_WUvy";
        let clock = millis();
        let lease = json!({"bytes":8192,"expiresAt":iso(clock+1)});
        assert_eq!(shared_capacity(&V::Null, did, None, clock), 0);
        assert_eq!(shared_capacity(&V::Null, did, Some(512), clock), 512);
        assert_eq!(shared_capacity(&lease, did, Some(0), clock), 8192);
        assert_eq!(shared_capacity(&lease, did, None, clock + 1), 0);
        assert_eq!(shared_capacity(&lease, did, Some(512), clock + 1), 512);
        assert_eq!(
            shared_capacity(&V::Null, &token(32), None, clock),
            WORKSPACE_FREE_BYTES
        );
        assert!(local_account(
            "https://storage.example",
            did,
            "hosted",
            did,
            true,
            false
        ));
    }

    #[test]
    fn only_private_local_nodes_default_to_self_hosted() {
        let here = "http://localhost:4180";
        let user = token(32);
        assert!(local_account(here, &user, "auto", "", false, true));
        // Compose publishes only to host loopback despite the container bind address.
        assert!(local_account(here, &user, "self-hosted", "", false, false));
        assert!(!local_account(here, &user, "auto", "", false, false));
        assert!(!local_account(here, &user, "hosted", "", false, true));
        assert!(!local_account(here, &user, "misspelled", "", false, true));
        for mode in ["auto", "self-hosted"] {
            assert!(!local_account(here, &user, mode, "", true, true));
            for origin in [
                "https://tenant.example",
                "https://localhost.example",
                "https://localhost@tenant.example",
                "https://tenant.example@localhost",
                "https://localhost/path",
                "http://192.168.1.5",
                "invalid",
            ] {
                assert!(!local_account(origin, &user, mode, "", false, true));
            }
        }
    }

    #[test]
    fn explicit_owner_exempts_one_wallet_even_on_a_shared_provider() {
        let public = "https://tenant.example";
        let private = "http://localhost:4180";
        let owner = token(32);
        let tenant = token(32);
        for mode in ["auto", "self-hosted", "hosted"] {
            assert!(local_account(public, &owner, mode, &owner, true, false));
            assert!(!local_account(public, &tenant, mode, &owner, true, false));
            assert!(!local_account(private, &tenant, mode, &owner, false, true));
        }
        assert!(!local_account(
            public, &owner, "unknown", &owner, true, false
        ));
    }

    fn plan_fixture() -> V {
        json!({"days":30,"amount":"200","bytes":100_000_000,"pool":"ironwood","confirmations":10})
    }
    fn pending(id: &str, tx: &str) -> V {
        json!({"owner":"u","grant":"g","plan":plan_fixture(),"order":{"id":id,"transaction":tx,"status":"pending","required":{"accepts":[{"extra":{"minHeight":3_700_000}}]}}})
    }
    fn receipt(tx: &str) -> V {
        json!({"success":true,"transaction":tx,"network":"zcash:mainnet","amount":"200","height":3_700_001,"blockHash":"ac".repeat(32),"confirmations":10})
    }
    #[test]
    fn expired_quotes_only_reconcilable_by_latest_owner() {
        let mut db = json!({"leaseOrders":[{"owner":"alice","order":{"id":"a","status":"open","expiresAt":iso(millis()-1)}}]});
        assert!(open(&db, "alice").is_none());
        assert!(expired(&db, "bob").is_none());
        assert_eq!(expired(&db, "alice").unwrap()["id"], "a");
        push(
            &mut db["leaseOrders"],
            json!({"owner":"alice","order":{"id":"b","status":"open","expiresAt":iso(millis()+900000)}}),
        );
        assert!(expired(&db, "alice").is_none());
        assert_eq!(open(&db, "alice").unwrap()["order"]["id"], "b");
    }
    #[test]
    fn did_settlement_preserves_checkpoint_and_replay_protection() -> Result<()> {
        let t = millis();
        let tx = "cc".repeat(32);
        let did = "did:zweb:solo:IE238Ix_9DS5zdG3fZdn88jgZGkNACMbD7Ae3n6_WUvy";
        let tenant = json!({"leaseOnly":true,"policyHash":hash(&json!("event")),
            "leasePin":{"selected":true,"depth":1},"nonces":{"authorized":t}});
        let mut row = pending("a", &tx);
        row["owner"] = json!(did);
        row["grant"] = V::Null;
        let mut db = json!({"edge":{did:tenant},"leaseOrders":[row]});
        let before = db.clone();
        assert!(settle(&mut db, 0, &tx, V::Null, t).is_err());
        assert_eq!(db, before);
        let done = settle(&mut db, 0, &tx, receipt(&tx), t)?;
        assert_eq!(db["edge"][did], omit(&tenant, &["leaseOnly"]));
        assert_eq!(db["leases"][did]["bytes"], plan_fixture()["bytes"]);
        assert_eq!(db["leases"][did]["lastReceipt"], done);
        assert_eq!(settle(&mut db, 0, &tx, receipt(&tx), t + DAY)?, done);
        Ok(())
    }

    #[test]
    fn repeating_periods_and_replays() -> Result<()> {
        let t = millis();
        let a = "aa".repeat(32);
        let b = "bb".repeat(32);
        let c = "cc".repeat(32);
        let mut db = json!({"leases":{"u":{"grant":{"digest":"g","remaining":3,"plan":plan_fixture()}}},"leaseOrders":[pending("a",&a),pending("b",&b),pending("c",&c)]});
        let first = settle(&mut db, 0, &a, receipt(&a), t)?;
        assert_eq!(settle(&mut db, 0, &a, receipt(&a), t + DAY)?, first);
        assert_eq!(db["leases"]["u"]["grant"]["remaining"], 2);
        assert_eq!(unique(&db, 1, &a).unwrap_err().status, 409);
        assert!(!due(&db["leases"]["u"], &plan_fixture(), t + 23 * DAY));
        assert!(due(&db["leases"]["u"], &plan_fixture(), t + 24 * DAY));
        assert!(!due(
            &db["leases"]["u"],
            &merge(&plan_fixture(), &json!({"days":1})),
            t + 31 * DAY
        ));
        let early = settle(&mut db, 1, &b, receipt(&b), t + 25 * DAY)?;
        assert_eq!(early["startsAt"], first["expiresAt"]);
        assert_eq!(early["expiresAt"], iso(t + 60 * DAY));
        assert!(!active(&db["leases"]["u"], t + 60 * DAY));
        let late = settle(&mut db, 2, &c, receipt(&c), t + 75 * DAY)?;
        assert_eq!(late["startsAt"], iso(t + 75 * DAY));
        assert_eq!(late["expiresAt"], iso(t + 105 * DAY));
        assert!(!due(&db["leases"]["u"], &plan_fixture(), t + 110 * DAY));
        assert_eq!(db["leases"]["u"]["grant"]["remaining"], 0);
        Ok(())
    }
    #[test]
    fn paid_retries_bind_exact_transaction_and_terms() -> Result<()> {
        let tx = "ab".repeat(32);
        let other = "cd".repeat(32);
        let mut db = json!({"leaseOrders":[pending("a",&tx)]});
        let first = settle(&mut db, 0, &tx, receipt(&tx), millis())?;
        let before = db.clone();
        let order = &db["leaseOrders"][0]["order"];
        let mut proof = json!({"x402Version":2,"resource":order["required"]["resource"],
            "accepted":order["required"]["accepts"][0],"payload":{"transaction":tx}});
        let header = STANDARD.encode(proof.to_string());
        for replay in [
            payment_tx(order, "", &json!({}))?,
            payment_tx(order, &header, &json!({}))?,
            payment_tx(order, "", &json!({"payment":proof}))?,
        ] {
            assert_eq!(settled_receipt(order, &replay)?.unwrap(), first);
        }
        assert!(payment_tx(order, "invalid", &json!({})).is_err());
        assert!(payment_tx(order, &header, &json!({"payment":proof})).is_err());
        proof["accepted"]["amount"] = json!("9000");
        assert!(payment_tx(order, "", &json!({"payment":proof})).is_err());
        assert_eq!(settled_receipt(order, &other).unwrap_err().status, 409);
        assert_eq!(
            settle(&mut db, 0, &other, receipt(&other), millis())
                .unwrap_err()
                .status,
            409
        );
        assert_eq!(db, before);
        Ok(())
    }

    #[test]
    fn grant_replacement_preserves_holder_recovery_and_exhaustion_is_atomic() -> Result<()> {
        let tx = "ab".repeat(32);
        let mut db = json!({"leases":{"u":{"grant":{"digest":"g","remaining":0}}},
            "leaseOrders":[pending("a",&tx)]});
        let before = db.clone();
        assert!(settle(&mut db, 0, &tx, receipt(&tx), millis()).is_err());
        assert_eq!(db, before);
        let replacement = json!({"digest":"new","remaining":2});
        db["leases"]["u"]["grant"] = replacement.clone();
        let first = settle(&mut db, 0, &tx, receipt(&tx), millis())?;
        assert_eq!(db["leases"]["u"]["grant"], replacement);
        assert_eq!(db["leases"]["u"]["lastReceipt"], first);
        Ok(())
    }

    #[test]
    fn incorrect_receipts_never_credit() {
        let tx = "34".repeat(32);
        let mut db = json!({"leaseOrders":[pending("a",&tx)]});
        let before = db.clone();
        for patch in [
            json!({"height":1}),
            json!({"amount":"20"}),
            json!({"confirmations":9}),
            json!({"transaction":"33".repeat(32)}),
            json!({"success":false}),
            json!({"network":"zcash:testnet"}),
        ] {
            assert!(settle(&mut db, 0, &tx, merge(&receipt(&tx), &patch), millis()).is_err());
            assert_eq!(db, before);
        }
        assert!(supported("ironwood") && !supported("tachyon") && !supported("transparent"));
    }
}
