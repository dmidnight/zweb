//! Provider-local DID leases. The caller proves current administrator authority
//! against the selected DWN. Payments and renewals use the same invoices,
//! shielded receiver and settlement checks as the node's other tenants.
use super::*;

const MAX_UNPAID_PER_DAY: usize = 512;
const MAX_PER_DAY: usize = 16;

// A provider with no allocated capacity persists new lease-only checkpoints
// solely for a priced offer and a well-formed initial request.
pub(crate) fn initial(r: &Request, action: &str) -> Result<()> {
    let terms = plan(text(&r.user["id"]))
        .map_err(|_| err(403, "Provider has no storage plan for this DID."))?;
    match action {
        "lease/status" => require(r.input == json!({}), "Unexpected lease status parameter."),
        "lease/order" => require(
            r.input == json!({"plan":terms}),
            "Approve the current lease terms.",
        ),
        "lease/grant" => grant_cycles(&r.input, &terms).map(|_| ()),
        _ => Err(err(
            403,
            "This operation requires an existing lease or order.",
        )),
    }
}

fn sha256_id(value: &V) -> bool {
    text(value).strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    })
}

// The durable checkpoint binds the precise signed roster, selected origins
// and pins. Before payment a provider may retain only its compact commitment.
// Re-check it on every protected access, especially after a slow chain read.
fn current(db: &V, did: &str, origin: &str, user: &V) -> bool {
    let tenant = &db["edge"][did];
    if user["id"] != did
        || !web5_identity::valid_did(did)
        || !sha256_id(&user["policy"])
        || !sha256_id(&user["pin"])
        || user["policy"] != tenant["policyHash"]
        || text(&user["device"]).is_empty()
    {
        return false;
    }
    if tenant["authority"].is_null() {
        // The admission check verified the signature, administrator and
        // destination before committing this exact digest.
        let bound = &tenant["leasePin"];
        return bound["origin"] == origin
            && bound["pin"] == user["pin"]
            && bound["selected"] == true;
    }
    arr(&tenant["authority"]["events"])
        .last()
        .is_some_and(|event| {
            let policy = &event["body"];
            tenant["policyHash"] == hash(event)
                && policy["did"] == did
                && arr(&policy["services"])
                    .iter()
                    .any(|s| s["origin"] == origin && s["pin"] == user["pin"])
                && find(&policy["devices"], "key", text(&user["device"]))
                    .is_some_and(|device| has(&device["rights"], "admin"))
        })
}

#[derive(Clone, Copy)]
pub(super) struct Administrator(());

impl Administrator {
    pub(super) fn check(self, db: &V, r: &Request) -> Result<()> {
        check(
            current(db, text(&r.user["id"]), &r.origin, &r.user),
            403,
            "Wallet administrator or service policy changed.",
        )
    }
    pub(super) fn authorize(self, db: &V, r: &Request) -> Result<V> {
        self.check(db, r)?;
        let action = r
            .path
            .strip_prefix("/api/edge/")
            .ok_or_else(|| err(403, "Unknown signed lease action."))?;
        Ok(
            json!({"profile":"zweb.dwn.request/1", "action":action, "user":r.user,"bodyHash":r.digest}),
        )
    }
}

// A grant belongs to the signed policy in force when issued. It cannot
// authorize another period after device revocation or provider withdrawal.
pub(super) fn valid_grant(db: &V, owner: &str, g: &V, origin: &str) -> bool {
    !web5_identity::valid_did(owner)
        || (g["origin"] == origin
            && g["proof"]["profile"] == "zweb.dwn.request/1"
            && g["proof"]["action"] == "lease/grant"
            && (1..=12).contains(&num(&g["cycles"]))
            && (0..=num(&g["cycles"])).contains(&num(&g["remaining"]))
            && g["proof"]["bodyHash"] == hash(&json!({"cycles":g["cycles"],"plan":g["plan"]}))
            && current(db, owner, origin, &g["proof"]["user"]))
}

pub(super) fn check_grant_provider(db: &V, owner: &str, r: &Request) -> Result<()> {
    if web5_identity::valid_did(owner) {
        let pin = hash(&crate::dwn::edge::open(&r.store)?.public);
        check(
            db["leases"][owner]["grant"]["proof"]["user"]["pin"] == pin,
            403,
            "Renewal grant is for a different DWN key.",
        )?;
    }
    Ok(())
}

// Preserve unpaid invoices for late reconciliation and receiver uniqueness.
// Count only requests issued in the last day. An unresolved payment cannot
// permanently take an admission slot away from other tenants.
pub(super) fn quote_capacity(db: &V, owner: &str, clock: i64) -> Result<()> {
    if !web5_identity::valid_did(owner) {
        return Ok(());
    }
    let mut recent = 0;
    let mut total = 0;
    for row in arr(&db["leaseOrders"]) {
        let order = &row["order"];
        if order["status"] == "paid" || !web5_identity::valid_did(text(&row["owner"])) {
            continue;
        }
        let expiry = parse_time(&order["expiresAt"]);
        if expiry > clock - DAY + INVOICE_MS {
            total += 1;
            if row["owner"] == owner {
                recent += 1;
            }
        }
    }
    check(
        total < MAX_UNPAID_PER_DAY && recent < MAX_PER_DAY,
        429,
        "Lease quote limit reached. Retry later.",
    )
}

fn invoice(id: &V) -> bool {
    uuid::Uuid::parse_str(text(id)).is_ok_and(|v| v.to_string() == text(id))
}

// Reject malformed authenticated commands before the admission transaction.
// The lease engine subsequently verifies exact plan and invoice equality.
pub(crate) fn validate(r: &Request, action: &str) -> Result<()> {
    match action {
        "lease/status" | "lease/revoke" => {
            require(r.input == json!({}), "Unexpected lease parameter.")
        }
        "lease/order" | "lease/grant" => {
            let plan = &r.input["plan"];
            require(
                plan.as_object().is_some_and(|terms| terms.len() == 5)
                    && plan["amount"].is_string()
                    && plan["pool"].is_string()
                    && ["days", "confirmations", "bytes"]
                        .iter()
                        .all(|k| num(&plan[*k]) > 0),
                "Invalid lease plan.",
            )?;
            if action == "lease/grant" {
                grant_cycles(&r.input, plan).map(|_| ())
            } else {
                require(
                    r.input == json!({"plan":plan}),
                    "Unexpected order parameter.",
                )
            }
        }
        "lease/correct" => {
            let id = &r.input["id"];
            let tx = text(&r.input["transaction"]);
            require(
                invoice(id) && valid_tx(tx) && r.input == json!({"id":id,"transaction":tx}),
                "Expected the invoice and corrected transaction.",
            )
        }
        "lease/pay" => {
            let id = &r.input["id"];
            let payment = &r.input["payment"];
            require(
                invoice(id)
                    && (r.input == json!({"id":id})
                        || (payment["x402Version"] == 2
                            && payment["resource"].is_object()
                            && payment["accepted"].is_object()
                            && valid_tx(text(&payment["payload"]["transaction"]))
                            && r.input == json!({"id":id,"payment":payment}))),
                "Expected the invoice and optional payment proof.",
            )
        }
        _ => Err(err(404, "Unknown wallet lease action.")),
    }
}

pub(crate) fn handle(r: &mut Request) -> Result<V> {
    // Consume the nonce once before any quote or settlement RPC. The signed
    // envelope is unpacked only by the DWN admission verifier.
    crate::edge::lease_admit(r)?;
    let admin = Administrator(());
    let caller = Caller::Administrator(admin);
    match r.path.as_str() {
        "/api/edge/lease/status" => {
            let db = r.store.read()?;
            admin.check(&db, r)?;
            Ok(view(&db, text(&r.user["id"]), &r.origin))
        }
        "/api/edge/lease/order" => order(r, caller),
        "/api/edge/lease/grant" => grant(r, caller),
        "/api/edge/lease/revoke" => revoke(r, caller),
        "/api/edge/lease/correct" => correct(r, caller),
        "/api/edge/lease/pay" => {
            let id = text(&r.input["id"]).to_owned();
            pay(r, &id, caller)
        }
        _ => Err(err(404, "Unknown wallet lease action.")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::edge::policy::tests::{create, extend};

    const ORIGIN: &str = "https://provider.example";
    const DID: &str = "did:zweb:solo:IE238Ix_9DS5zdG3fZdn88jgZGkNACMbD7Ae3n6_WUvy";

    #[test]
    fn renewal_issuer_cannot_outlive_policy_or_switch_plan() {
        let key = gen_jwk();
        let second = gen_jwk();
        let admin = |key: &V| json!({"key":key["pub"],"rights":["read","write","delete","admin"]});
        let pin = hash(&public_jwk(&gen_jwk()));
        let services = json!([{"origin":ORIGIN,"pin":pin}]);
        let authority = create(json!([admin(&key)]), services.clone());
        let digest = hash(&authority["events"][0]);
        let user = json!({"id":DID,"device":key["pub"],"pin":pin,"policy":digest});
        let plan = json!({"amount":"1000","days":30});
        let proof = json!({"profile":"zweb.dwn.request/1","action":"lease/grant","user":user,
            "bodyHash":hash(&json!({"plan":plan,"cycles":3}))});
        let grant = json!({"origin":ORIGIN,"plan":plan,"remaining":2,"cycles":3,"proof":proof});
        let mut db = json!({"edge":{DID:{"policyHash":digest,"leaseOnly":true,
            "leasePin":{"origin":ORIGIN,"pin":pin,"selected":true}}}});
        assert!(valid_grant(&db, DID, &grant, ORIGIN));
        assert!(!valid_grant(&db, DID, &grant, "https://other.example"));
        for changes in [
            json!({"cycles":4}),
            json!({"remaining":4}),
            json!({"plan":{"amount":"2000"}}),
        ] {
            assert!(!valid_grant(&db, DID, &merge(&grant, &changes), ORIGIN));
        }
        db["edge"][DID]["leasePin"]["selected"] = json!(false);
        assert!(!valid_grant(&db, DID, &grant, ORIGIN));
        db["edge"][DID] = json!({"policyHash":digest,"authority":authority});
        assert!(valid_grant(&db, DID, &grant, ORIGIN));
        let mut swapped = grant.clone();
        swapped["proof"]["user"]["device"] = second["pub"].clone();
        assert!(!valid_grant(&db, DID, &swapped, ORIGIN));
        for update in [
            extend(
                &authority,
                &key,
                json!([admin(&key), admin(&second)]),
                services.clone(),
            ),
            extend(&authority, &key, json!([admin(&second)]), services),
            extend(&authority, &key, json!([admin(&key)]), json!([])),
        ] {
            db["edge"][DID] = json!({"policyHash":hash(&update["events"][1]),"authority":update});
            assert!(!current(&db, DID, ORIGIN, &user));
            assert!(!valid_grant(&db, DID, &grant, ORIGIN));
        }
    }

    #[test]
    fn unresolved_quotes_are_bounded_without_losing_late_receipts() -> Result<()> {
        let clock = millis();
        let unanswered = json!({"owner":DID,"order":{"status":"open","expiresAt":iso(clock-1)}});
        let pending = json!({"owner":DID,"order":{"status":"pending","expiresAt":iso(clock)}});
        let db = json!({"leaseOrders":vec![unanswered;MAX_PER_DAY]});
        assert_eq!(quote_capacity(&db, DID, clock).unwrap_err().status, 429);
        quote_capacity(&db, DID, clock + DAY)?;
        let mut active = json!({"leaseOrders":vec![pending;MAX_UNPAID_PER_DAY]});
        let other = format!("did:zweb:solo:I{}", "A".repeat(43));
        assert_eq!(
            quote_capacity(&active, &other, clock).unwrap_err().status,
            429
        );
        quote_capacity(&active, &other, clock + DAY)?;
        quote_capacity(&active, "workspace", clock)?;
        active["leaseOrders"][1]["order"]["status"] = json!("paid");
        quote_capacity(&active, &other, clock)?;
        Ok(())
    }
}
