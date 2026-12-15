//! Cookie-free DWN requests. The DID controller and its verified successors
//! authorize devices. The provider owns only its receipts, replay window,
//! policy checkpoint and copies of the tenant's opaque records.
use crate::{common::*, dwn::edge as storage};
mod lease;
pub(crate) use lease::{admit as lease_admit, is_action as lease_action};
pub(crate) mod policy;

const WINDOW_MS: i64 = 120_000;
const MAX_LIVE_NONCES: usize = 8192;

fn destination(body: &V, origin: &str, pin: &str) -> bool {
    arr(&body["services"])
        .iter()
        .any(|s| s["origin"] == origin && s["pin"] == pin)
}

fn latest(authority: &V) -> Result<&V> {
    arr(&authority["events"])
        .last()
        .ok_or_else(|| err(422, "Missing wallet policy."))
}

fn member<'a>(policy: &'a V, device: &str) -> Result<&'a V> {
    find(&policy["devices"], "key", device)
        .ok_or_else(|| err(403, "Unrecognized or revoked wallet device."))
}

fn authorize(action: &str, policy: &V, device: &str, body: &V) -> Result<()> {
    let rights = &member(policy, device)?["rights"];
    let right = match action {
        a if lease_action(a) => "admin",
        "list" | "read" => "read",
        "start" => match text(&body["mode"]) {
            "write" => "write",
            "delete" => "delete",
            _ => return Err(err(422, "Invalid DWN transfer mode.")),
        },
        "part" => match (body.get("write"), body.get("delete")) {
            (Some(_), None) => "write",
            (None, Some(_)) => "delete",
            _ => return Err(err(422, "Expected a single DWN transfer operation.")),
        },
        // The storage transaction also binds cancellation to the initiating
        // device and the precise policy in force when it signed the start.
        "cancel" if has(rights, "write") => "write",
        "cancel" => "delete",
        "policy" => return require(body == &json!({}), "Unexpected policy parameter."),
        _ => return Err(err(404, "Unknown DWN operation.")),
    };
    check(has(rights, right), 403, "Insufficient device permissions.")
}

fn timely(at: i64, clock: i64) -> Result<()> {
    check(
        at.abs_diff(clock) <= WINDOW_MS as u64,
        403,
        "Request timestamp outside the two-minute window.",
    )
}

// A request dated two minutes ahead is still acceptable four minutes after
// first receipt. Prune by the signed timestamp, retaining the inclusive edge.
// Never evict a live nonce to make room for a later request.
fn consume(tenant: &mut V, user: &V, clock: i64) -> Result<()> {
    let proof = &user["proof"];
    let at = num(&proof["at"]);
    // Once an expiry has been observed, a backward clock adjustment must
    // never reopen an already pruned signature's acceptance window.
    let clock = clock.max(num(&tenant["lastClock"]));
    timely(at, clock)?;
    tenant["lastClock"] = json!(clock);
    let key = hash(&json!([user["device"], proof["nonce"]]));
    let seen = &mut tenant["nonces"];
    if seen.is_null() {
        *seen = json!({});
    }
    let seen = seen
        .as_object_mut()
        .ok_or_else(|| err(503, "Invalid DWN replay state."))?;
    seen.retain(|_, until| num(until) >= clock);
    check(!seen.contains_key(&key), 409, "DWN request already used.")?;
    check(
        seen.len() < MAX_LIVE_NONCES,
        429,
        "DWN request window full. Retry later.",
    )?;
    seen.insert(key, json!(at + WINDOW_MS));
    Ok(())
}

// Policy verification can be expensive and must happen outside the write
// lock. Compare its authenticated ancestry to the latest committed policy
// *inside* the writer, so a concurrent revocation cannot race a stale write.
fn checkpoint(
    tenant: &mut V,
    authority: V,
    action: &str,
    user: &V,
    origin: &str,
    pin: &str,
) -> Result<()> {
    let current = &tenant["authority"];
    let device = text(&user["device"]);
    let body = &latest(&authority)?["body"];
    let selected = destination(body, origin, pin);
    if current == &authority {
        // Resending a signed withdrawal is harmless. The provider remains
        // fenced from all record operations under that policy.
        return check(
            selected || action == "policy",
            403,
            "Provider removed from the wallet.",
        );
    }
    let mut previously_selected = false;
    if !current.is_null() {
        let known = &latest(current)?["body"];
        if action == "policy" && policy::extends(current, &authority) {
            // Only genuine ancestors can catch up. Membership in both
            // rosters is required. A formerly local-only device can learn
            // its first destination here. A withdrawn provider can still
            // serve its signed withdrawal to previously connected members.
            // This path never changes the checkpoint.
            check(
                selected || destination(known, origin, pin),
                403,
                "Provider not selected by this wallet.",
            )?;
            member(known, device)?;
            return Ok(());
        }
        check(
            policy::extends(&authority, current),
            409,
            "Stale or conflicting wallet policy.",
        )?;
        previously_selected = destination(known, origin, pin);
    }
    if !selected {
        // This provider may have been offline when it was first selected.
        // Fence a delayed enrollment with a verified withdrawal, even then.
        // Across a controller rotation only local history can establish the
        // previous selection, since the new log starts at sequence zero.
        let prior = arr(&authority["events"]).iter().rev().nth(1);
        check(
            action == "policy"
                && (previously_selected
                    || prior.is_some_and(|event| destination(&event["body"], origin, pin))),
            403,
            "Provider not selected by this wallet.",
        )?;
    }
    tenant["authority"] = authority;
    tenant["policyHash"] = user["policy"].clone();
    Ok(())
}

fn authenticate(r: &mut Request, action: &str, pin: &str) -> Result<V> {
    let mut envelope = r.input.take();
    let fields = ["authority", "device", "at", "nonce", "signature", "body"];
    require(
        envelope.as_object().is_some_and(|map| {
            map.len() == fields.len() && fields.iter().all(|field| map.contains_key(*field))
        }) && envelope["body"].is_object(),
        "Invalid signed DWN envelope.",
    )?;
    let at = envelope["at"]
        .as_i64()
        .ok_or_else(|| err(422, "Expected a timestamp in milliseconds."))?;
    timely(at, millis())?;
    let nonce = text(&envelope["nonce"]);
    let device = text(&envelope["device"]);
    let signature = text(&envelope["signature"]);
    require(
        nonce.len() == 43
            && b64(&unb64(nonce)?) == nonce
            && device.len() == 2603
            && signature.len() == 4412,
        "Invalid DWN nonce or device proof.",
    )?;
    let authority = &envelope["authority"];
    let event = latest(authority)?;
    let did = text(&authority["bundle"]["did"]);
    let head = text(&event["body"]["head"]);
    require(
        web5_identity::valid_did(did) && web5_identity::valid_digest(head),
        "Malformed wallet identity.",
    )?;
    let policy_hash = hash(event);
    r.digest = storage::request_digest(action, &envelope["body"])?;
    let statement = json!([
        "zweb.dwn.request/1",
        did,
        head,
        policy_hash,
        device,
        r.origin,
        pin,
        action,
        at,
        nonce,
        r.digest
    ]);
    policy::check_signature(device, &statement, signature)
        .map_err(|_| err(403, "Incorrect DWN request signature or audience."))?;
    let policy = policy::verify(authority, None)?;
    authorize(action, &policy, device, &envelope["body"])?;
    r.user = json!({
        "id": did, "device": device, "policy": policy_hash,
        "proof": {"at":at, "nonce":nonce, "signature":signature, "head":head}
    });
    r.input = envelope["body"].take();
    Ok(envelope["authority"].take())
}

fn no_credentials(r: &Request) -> Result<()> {
    check(
        ![
            "cookie",
            "authorization",
            "x-web5-user",
            "payment-signature",
        ]
        .iter()
        .any(|name| r.headers.contains_key(*name)),
        403,
        "Send DWN requests without application credentials.",
    )
}

pub(crate) fn handle(r: &mut Request) -> Result<V> {
    no_credentials(r)?;
    let action = r.path.strip_prefix("/api/edge/").unwrap_or("").to_owned();
    if lease_action(&action) {
        return crate::lease::edge::handle(r);
    }
    check(
        matches!(
            action.as_str(),
            "info" | "policy" | "list" | "read" | "start" | "part" | "cancel"
        ),
        404,
        "Unknown DWN operation.",
    )?;
    let signer = storage::open(&r.store)?;
    if action == "info" {
        require(r.input == json!({}), "Unexpected provider parameter.")?;
        return Ok(json!({"origin":r.origin,"publicKeyJwk":signer.public}));
    }
    let pin = hash(&signer.public);
    let authority = authenticate(r, &action, &pin)?;
    r.store.dwn_tx(true, |db, objects| {
        let did = text(&r.user["id"]);
        // Do not create a durable checkpoint or replay log for arbitrary
        // self-issued identities on a shared provider. After expiry keep
        // policy, read and delete available. Transfers recheck capacity.
        if (db["edge"][did].is_null() || db["edge"][did]["leaseOnly"] == true)
            && crate::lease::quota(db, did, &r.origin) == Some(0)
        {
            // Keep revocations available while a quote is pending. An
            // unpaid quote alone must never unlock the storage interface.
            check(
                action == "policy" && db["edge"][did]["leaseOnly"] == true,
                403,
                "No DWN capacity for this DID. Check the provider's storage plan.",
            )?;
            lease::pending(db, &authority, &action, r, &pin)?;
            return Ok(json!({"authority":authority}));
        }
        let tenant = &mut db["edge"][did];
        lease::promote(tenant, authority, &action, r, &pin)?;
        consume(tenant, &r.user, millis())?;
        if action == "policy" {
            return Ok(json!({"authority":tenant["authority"]}));
        }
        storage::apply(db, objects, &signer, r)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use policy::tests::{create, extend};

    const ORIGIN: &str = "https://storage.example";

    fn request(path: &Path) -> Result<Request> {
        let store = Store::open(path, "", "")?;
        Ok(Request {
            path: "/api/edge/info".into(),
            input: json!({}),
            user: V::Null,
            origin: ORIGIN.into(),
            data_dir: path.to_owned(),
            store,
            headers: Default::default(),
            ip: String::new(),
            approval_id: String::new(),
            digest: String::new(),
            status: 200,
            response_headers: Default::default(),
        })
    }

    fn admin(key: &V) -> V {
        json!({"key":key["pub"],"rights":["read","write","delete","admin"]})
    }

    fn reserve(r: &Request, a: &V) -> Result<()> {
        r.store.update(|db| {
            db["leases"][text(&a["bundle"]["did"])] =
                json!({"bytes":8192,"expiresAt":iso(millis()+3_600_000)});
            Ok(())
        })
    }

    fn envelope(a: &V, key: &V, pin: &str, action: &str, body: V) -> V {
        let last = arr(&a["events"]).last().unwrap();
        let at = millis();
        let nonce = token(32);
        let bytes = canonical(&json!([
            "zweb.dwn.request/1",
            a["bundle"]["did"],
            last["body"]["head"],
            hash(last),
            key["pub"],
            ORIGIN,
            pin,
            action,
            at,
            nonce,
            hash(&body)
        ]));
        let signature = sign_ml_dsa(key, bytes.as_bytes()).unwrap();
        json!({
            "authority":a,"device":key["pub"],"at":at,"nonce":nonce,
            "signature":signature,"body":body
        })
    }

    fn send(r: &mut Request, action: &str, input: V) -> Result<V> {
        r.path = format!("/api/edge/{action}");
        r.input = input;
        r.user = V::Null;
        handle(r)
    }

    #[test]
    fn lease_admission_is_admin_only_replay_safe_and_bound_to_the_provider() -> Result<()> {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("data");
        let mut r = request(&db)?;
        let pin = hash(&handle(&mut r)?["publicKeyJwk"]);
        let owner = gen_jwk();
        let writer = gen_jwk();
        let devices = json!([admin(&owner),{"key":writer["pub"],"rights":["read","write"]}]);
        let a = create(devices.clone(), json!([{"origin":ORIGIN,"pin":pin}]));
        reserve(&r, &a)?;
        let did = text(&a["bundle"]["did"]);
        let status = "lease/status";
        let signed = |key: &V| envelope(&a, key, &pin, status, json!({}));
        for field in [
            "cookie",
            "authorization",
            "payment-signature",
            "x-web5-user",
        ] {
            r.headers.insert(field, "discard".parse().unwrap());
            assert_eq!(
                send(&mut r, status, signed(&owner)).unwrap_err().status,
                403
            );
            r.headers.clear();
        }
        for op in [
            "lease/status",
            "lease/order",
            "lease/grant",
            "lease/revoke",
            "lease/correct",
            "lease/pay",
        ] {
            let body = envelope(&a, &writer, &pin, op, json!({}));
            assert_eq!(send(&mut r, op, body).unwrap_err().status, 403);
        }
        assert_eq!(
            send(&mut r, "lease/revoke", signed(&owner))
                .unwrap_err()
                .status,
            403
        );
        assert_eq!(
            send(&mut r, "lease/renew", signed(&owner))
                .unwrap_err()
                .status,
            404
        );
        let foreign = extend(&a, &owner, devices, json!([]));
        let wrong = envelope(&foreign, &owner, &pin, status, json!({}));
        assert_eq!(send(&mut r, status, wrong).unwrap_err().status, 403);
        let mut oversized = signed(&owner);
        oversized["body"]["unexpected"] = json!("x".repeat(16_384));
        assert_eq!(send(&mut r, status, oversized).unwrap_err().status, 413);
        let malformed = envelope(&a, &owner, &pin, status, json!({"extra":true}));
        assert_eq!(send(&mut r, status, malformed).unwrap_err().status, 422);
        assert!(r.store.read()?["edge"][did].is_null());
        let once = signed(&owner);
        let response = send(&mut r, status, once.clone())?;
        assert_eq!(response["quotaBytes"], 8192);
        assert_eq!(r.user["pin"], pin);
        assert_eq!(r.user["policy"], hash(latest(&a)?));
        assert_eq!(r.user["device"], owner["pub"]);
        drop(r);
        let mut r = request(&db)?;
        assert_eq!(send(&mut r, status, once).unwrap_err().status, 409);
        assert!(r.store.read()?["auth"].is_null());
        Ok(())
    }

    #[test]
    fn compact_lease_checkpoint_enforces_withdrawal_before_and_after_payment() -> Result<()> {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("data");
        let mut r = request(&db)?;
        let pin = hash(&handle(&mut r)?["publicKeyJwk"]);
        let owner = gen_jwk();
        let services = json!([{"origin":ORIGIN,"pin":pin}]);
        let devices = json!([admin(&owner)]);
        let a = create(devices.clone(), services.clone());
        let did = text(&a["bundle"]["did"]);
        let signed = |a: &V, action: &str| envelope(a, &owner, &pin, action, json!({}));
        // Test the same prepayment writer without configuring any receiver
        // or making a chain lookup from a unit test.
        r.input = signed(&a, "lease/status");
        let authority = authenticate(&mut r, "lease/status", &pin)?;
        r.store
            .update(|db| lease::pending(db, &authority, "lease/status", &r, &pin))?;
        let state = r.store.read()?;
        let tenant = &state["edge"][did];
        assert!(tenant["authority"].is_null());
        assert_eq!(tenant["leaseOnly"], true);
        assert_eq!(tenant["leasePin"]["selected"], true);
        assert!(!canonical(tenant).contains(text(&owner["pub"])));
        let used = r
            .store
            .update(|db| lease::pending(db, &authority, "lease/status", &r, &pin));
        assert_eq!(used.unwrap_err().status, 409);
        assert_eq!(
            send(&mut r, "list", signed(&a, "list")).unwrap_err().status,
            403
        );
        let removed = extend(&a, &owner, devices.clone(), json!([]));
        send(&mut r, "policy", signed(&removed, "policy"))?;
        assert_eq!(r.store.read()?["edge"][did]["leasePin"]["selected"], false);
        let stale = send(&mut r, "lease/status", signed(&a, "lease/status"));
        assert_eq!(stale.unwrap_err().status, 409);
        let denied = send(&mut r, "lease/status", signed(&removed, "lease/status"));
        assert_eq!(denied.unwrap_err().status, 403);
        drop(r);
        let mut r = request(&db)?;
        reserve(&r, &a)?;
        let fork = extend(&a, &owner, devices.clone(), services.clone());
        for old in [&a, &fork] {
            assert_eq!(
                send(&mut r, "list", signed(old, "list"))
                    .unwrap_err()
                    .status,
                409
            );
        }
        let restored = extend(&removed, &owner, devices, services);
        send(&mut r, "list", signed(&restored, "list"))?;
        let state = r.store.read()?;
        let latest = &state["edge"][did];
        assert!(latest["leaseOnly"].is_null() && latest["leasePin"].is_null());
        assert_eq!(latest["authority"], restored);
        assert_eq!(latest["nonces"].as_object().unwrap().len(), 3);
        Ok(())
    }

    #[test]
    fn write_signature_commits_to_ordered_ciphertext_ids_and_sizes() -> Result<()> {
        let dir = tempfile::tempdir().unwrap();
        let mut r = request(&dir.path().join("data"))?;
        let pin = hash(&handle(&mut r)?["publicKeyJwk"]);
        let key = gen_jwk();
        let a = create(json!([admin(&key)]), json!([{"origin":ORIGIN,"pin":pin}]));
        let first = [42; 48];
        let second = [43; 64];
        let pair = |bytes: &[u8]| {
            (
                format!("sha256:{}", hex::encode(sha256(bytes))),
                bytes.len(),
            )
        };
        let projection = json!({
            "transfer":token(32),"cursor":0,"next":null,
            "write":[pair(&first),pair(&second)]
        });
        let mut signed = envelope(&a, &key, &pin, "part", projection.clone());
        signed["body"]["write"] = json!([b64(&first), b64(&second)]);
        r.input = signed.clone();
        assert_eq!(authenticate(&mut r, "part", &pin)?, a);
        assert_eq!(r.digest, hash(&projection));
        assert_eq!(r.input, signed["body"]);
        for changes in [
            json!([b64(&second), b64(&first)]),
            json!([b64(&first), b64(&[44; 64])]),
        ] {
            r.input = signed.clone();
            r.input["body"]["write"] = changes;
            assert_eq!(authenticate(&mut r, "part", &pin).unwrap_err().status, 403);
        }
        r.input = envelope(&a, &key, &pin, "part", signed["body"].clone());
        assert_eq!(authenticate(&mut r, "part", &pin).unwrap_err().status, 403);
        r.input = signed;
        r.input["body"]["other"] = json!(true);
        assert!(authenticate(&mut r, "part", &pin).is_err());
        Ok(())
    }

    #[test]
    fn storage_and_replay_are_atomic_and_survive_restart_without_a_session() -> Result<()> {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("data");
        let mut r = request(&db)?;
        let info = handle(&mut r)?;
        assert_eq!(info["origin"], ORIGIN);
        assert!(info["publicKeyJwk"].get("priv").is_none());
        let pin = hash(&info["publicKeyJwk"]);
        let key = gen_jwk();
        let a = create(json!([admin(&key)]), json!([{"origin":ORIGIN,"pin":pin}]));
        reserve(&r, &a)?;
        let did = text(&a["bundle"]["did"]);
        let signed = |body| envelope(&a, &key, &pin, "list", body);
        let list = signed(json!({}));
        let mut changed = list.clone();
        changed["body"] = json!({"limit":1});
        assert_eq!(send(&mut r, "list", changed).unwrap_err().status, 403);
        assert_eq!(send(&mut r, "read", list.clone()).unwrap_err().status, 403);
        r.origin = "https://other.example".into();
        assert_eq!(send(&mut r, "list", list.clone()).unwrap_err().status, 403);
        r.origin = ORIGIN.into();
        let wrong = envelope(&a, &key, &hash(&json!("other")), "list", json!({}));
        assert_eq!(send(&mut r, "list", wrong).unwrap_err().status, 403);
        r.headers
            .insert("cookie", "session=invalid".parse().unwrap());
        assert_eq!(send(&mut r, "list", list.clone()).unwrap_err().status, 403);
        r.headers.clear();
        let mut extra = list.clone();
        extra["account"] = json!("hosted");
        assert_eq!(send(&mut r, "list", extra).unwrap_err().status, 422);
        let invalid = signed(json!({"limit":0}));
        assert_eq!(send(&mut r, "list", invalid).unwrap_err().status, 422);
        assert!(r.store.read()?["edge"][did].is_null());
        let page = send(&mut r, "list", list.clone())?;
        assert_eq!(page["items"], json!([]));
        assert_eq!(page["publicKeyJwk"], info["publicKeyJwk"]);
        assert_eq!(r.user["id"], did);
        drop(r);

        let mut r = request(&db)?;
        let snapshot = r.store.read()?;
        assert!(snapshot["auth"].is_null());
        let state = &snapshot["edge"][did];
        assert_eq!(state["policyHash"], hash(&a["events"][0]));
        assert_eq!(state["nonces"].as_object().unwrap().len(), 1);
        assert_eq!(send(&mut r, "list", list).unwrap_err().status, 409);
        send(&mut r, "list", signed(json!({})))?;
        Ok(())
    }

    #[test]
    fn concurrent_providers_on_one_store_cannot_install_both_branches() -> Result<()> {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("data");
        let mut first = request(&db)?;
        let mut other = request(&db)?;
        let pin = hash(&handle(&mut first)?["publicKeyJwk"]);
        let services = json!([{"origin":ORIGIN,"pin":pin}]);
        let key = gen_jwk();
        let genesis = create(json!([admin(&key)]), services.clone());
        reserve(&first, &genesis)?;
        let install = |a: &V| envelope(a, &key, &pin, "policy", json!({}));
        send(&mut first, "policy", install(&genesis))?;
        let branch = || {
            extend(
                &genesis,
                &key,
                json!([admin(&key), admin(&gen_jwk())]),
                services.clone(),
            )
        };
        let left = branch();
        let right = branch();
        let (left_request, right_request) = (install(&left), install(&right));
        let result = std::thread::scope(|scope| {
            let a = scope.spawn(|| send(&mut first, "policy", left_request));
            let b = send(&mut other, "policy", right_request);
            (a.join().unwrap(), b)
        });
        let (winner, rejected) = match result {
            (Ok(_), Err(e)) => (left, e),
            (Err(e), Ok(_)) => (right, e),
            _ => panic!("A single policy branch must commit."),
        };
        assert_eq!(rejected.status, 409);
        assert_eq!(
            send(&mut first, "policy", install(&genesis))?["authority"],
            winner
        );
        Ok(())
    }

    #[test]
    fn catch_up_requires_current_membership_and_never_rolls_back_a_withdrawal() -> Result<()> {
        let dir = tempfile::tempdir().unwrap();
        let mut r = request(&dir.path().join("data"))?;
        let pin = hash(&handle(&mut r)?["publicKeyJwk"]);
        let services = json!([{"origin":ORIGIN,"pin":pin}]);
        let owner = gen_jwk();
        let reader = gen_jwk();
        let admins = json!([admin(&owner)]);
        let devices = json!([admin(&owner),{"key":reader["pub"],"rights":["read"]}]);
        let local = create(devices.clone(), json!([]));
        let first = extend(&local, &owner, devices.clone(), services.clone());
        reserve(&r, &first)?;
        let revoke = extend(&first, &owner, admins.clone(), services.clone());
        let fork = extend(&first, &owner, devices, services);
        let withdrawal = extend(&revoke, &owner, admins, json!([]));
        let call = |r: &mut Request, a: &V, key: &V, action: &str| {
            send(r, action, envelope(a, key, &pin, action, json!({})))
        };
        assert_eq!(
            call(&mut r, &local, &reader, "policy").unwrap_err().status,
            403
        );
        call(&mut r, &first, &reader, "list")?;
        assert_eq!(call(&mut r, &local, &reader, "policy")?["authority"], first);
        assert_eq!(
            call(&mut r, &local, &reader, "list").unwrap_err().status,
            409
        );
        let write = envelope(&first, &reader, &pin, "start", json!({"mode":"write"}));
        assert_eq!(send(&mut r, "start", write).unwrap_err().status, 403);
        call(&mut r, &revoke, &owner, "policy")?;
        assert_eq!(
            call(&mut r, &local, &reader, "policy").unwrap_err().status,
            403
        );
        assert_eq!(
            call(&mut r, &fork, &owner, "policy").unwrap_err().status,
            409
        );
        assert_eq!(
            call(&mut r, &first, &reader, "policy").unwrap_err().status,
            403
        );
        assert_eq!(call(&mut r, &first, &owner, "policy")?["authority"], revoke);
        assert_eq!(
            call(&mut r, &first, &owner, "list").unwrap_err().status,
            409
        );
        assert_eq!(
            call(&mut r, &withdrawal, &owner, "list")
                .unwrap_err()
                .status,
            403
        );
        call(&mut r, &withdrawal, &owner, "policy")?;
        call(&mut r, &withdrawal, &owner, "policy")?;
        assert_eq!(
            call(&mut r, &local, &owner, "policy").unwrap_err().status,
            403
        );
        assert_eq!(
            call(&mut r, &withdrawal, &owner, "list")
                .unwrap_err()
                .status,
            403
        );
        assert_eq!(
            call(&mut r, &revoke, &owner, "list").unwrap_err().status,
            409
        );
        assert_eq!(
            call(&mut r, &revoke, &owner, "policy")?["authority"],
            withdrawal
        );
        // A provider that missed its selection must still reject a delayed
        // copy of it after receiving the signed withdrawal.
        let mut offline = V::Null;
        checkpoint(
            &mut offline,
            withdrawal.clone(),
            "policy",
            &json!({
                "device":owner["pub"],"policy":hash(latest(&withdrawal)?)
            }),
            ORIGIN,
            &pin,
        )?;
        assert_eq!(
            checkpoint(&mut offline, revoke, "list", &r.user, ORIGIN, &pin)
                .unwrap_err()
                .status,
            409
        );
        Ok(())
    }

    #[test]
    fn replay_window_is_inclusive_scoped_and_never_evicts_live_entries() -> Result<()> {
        let mut tenant = V::Null;
        let now = millis();
        let mut user = json!({"device":"A","proof":{"at":now+WINDOW_MS,"nonce":token(32)}});
        consume(&mut tenant, &user, now)?;
        let end = now + WINDOW_MS * 2;
        assert_eq!(consume(&mut tenant, &user, end).unwrap_err().status, 409);
        user["device"] = json!("B");
        consume(&mut tenant, &user, end)?;
        assert_eq!(
            consume(&mut tenant, &user, end + 1).unwrap_err().status,
            403
        );
        assert!(timely(i64::MIN, now).is_err());
        assert!(timely(i64::MAX, now).is_err());
        user["proof"]["at"] = json!(end + 1);
        consume(&mut tenant, &user, end + 1)?;
        let expired =
            json!({"device":"A","proof":{"at":now+WINDOW_MS,"nonce":user["proof"]["nonce"]}});
        assert_eq!(consume(&mut tenant, &expired, now).unwrap_err().status, 403);
        let live = &mut tenant["nonces"];
        assert_eq!(live.as_object().unwrap().len(), 1);
        for i in 1..MAX_LIVE_NONCES {
            live[i.to_string()] = json!(end + WINDOW_MS);
        }
        user["device"] = json!("C");
        assert_eq!(
            consume(&mut tenant, &user, end + 1).unwrap_err().status,
            429
        );
        user["device"] = json!("B");
        assert_eq!(
            consume(&mut tenant, &user, end + 1).unwrap_err().status,
            409
        );
        Ok(())
    }
}
