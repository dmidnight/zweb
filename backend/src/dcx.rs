// Holder-scoped enrollment, derived credentials and shielded Orchard settlement.
use crate::{common::*, custody, zebra};
use base64::{engine::general_purpose::STANDARD, Engine};
use subtle::ConstantTimeEq;
const DAY: i64 = 86_400_000;
const BASE: &str = "PasskeyEnrollmentCredential";
const DERIVED: &str = "ActiveEnrollmentCredential";

pub(crate) struct Issuer {
    pub(crate) origin: String,
    pub(crate) keys: V,
    pub(crate) signing: V,
}
fn digest(s: &str) -> String {
    b64(&sha256(s.as_bytes()))
}
pub(crate) fn jwk_for(key: &V, origin: &str) -> Result<V> {
    let mut public = public_jwk(key);
    check(
        valid_ml_dsa(&public),
        503,
        "Invalid credential signing key.",
    )?;
    // The RFC 9964 section 6 AKP thumbprint covers exactly alg, kty and pub.
    let thumbprint = digest(&canonical(&public));
    public["kid"] = json!(format!("{origin}/api/dcx/jwks#{thumbprint}"));
    public["use"] = json!("sig");
    Ok(public)
}
pub(crate) fn issuer_key(s: &Store, origin: &str) -> Result<Issuer> {
    let mut binding = s.read()?["dcxAuthority"].clone();
    if !custody::enabled() {
        check(binding.is_null(), 503, "External issuer custody required.")?;
        let key = s.read_key("dcx-issuer")?;
        return Ok(Issuer {
            origin: origin.into(),
            keys: json!([jwk_for(&signing_public_jwk(&key)?, origin)?]),
            signing: key,
        });
    }
    let hist = custody::history("dcx")?;
    let current = arr(&hist)
        .last()
        .ok_or_else(|| err(503, "Missing DCX key history."))?;
    let keys = arr(&hist)
        .iter()
        .map(|entry| jwk_for(&entry["publicKey"], origin))
        .collect::<Result<Vec<_>>>()?;
    if binding.is_null() {
        binding = s.update(|db| {
            if db["dcxAuthority"].is_null() {
                db["dcxAuthority"] = json!({"root":hist[0]["kid"]})
            }
            Ok(db["dcxAuthority"].clone())
        })?
    }
    check(
        binding == json!({"root":hist[0]["kid"]}),
        503,
        "Unexpected issuer custody root.",
    )?;
    Ok(Issuer {
        origin: origin.into(),
        keys: V::Array(keys),
        signing: current["kid"].clone(),
    })
}
pub(crate) fn sign(issuer: &Issuer, data: &str) -> Result<String> {
    let sig = if let Some(k) = issuer.signing.as_str() {
        custody::sign_bytes("dcx", data.as_bytes(), k)?
    } else {
        sign_ml_dsa(&issuer.signing, data.as_bytes())?
    };
    check(
        arr(&issuer.keys)
            .last()
            .is_some_and(|k| verify_ml_dsa(k, data.as_bytes(), &sig)),
        503,
        "Invalid issuer signature.",
    )?;
    Ok(sig)
}
fn b64_32(value: &str) -> bool {
    value.len() == 43 && unb64(value).is_ok_and(|v| v.len() == 32 && b64(&v) == value)
}

// Custody signs only a bounded credential-status record. A fresh challenge
// binds each response to the caller's current request, without a status cache.
pub(crate) fn status_signable(body: &V) -> bool {
    let origin = text(&body["issuer"]);
    let id = text(&body["id"]);
    let kid = text(&body["kid"]);
    let Some(map) = body.as_object() else {
        return false;
    };
    body["profile"] == "zweb.credential-status/1"
        && b64_32(text(&body["nonce"]))
        && uuid::Uuid::parse_str(id).is_ok_and(|v| v.to_string() == id)
        && origin.len() <= 512
        && url::Url::parse(origin).is_ok_and(|u| {
            u.origin().ascii_serialization() == origin
                && (u.scheme() == "https"
                    || u.scheme() == "http"
                        && matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")))
        })
        && kid
            .strip_prefix(&format!("{origin}/api/dcx/jwks#"))
            .is_some_and(b64_32)
        && match text(&body["kind"]) {
            "MarketStatus" => map.len() == 7 && body["revoked"].is_boolean(),
            "EnrollmentStatus" => {
                map.len() == 9
                    && body["active"].is_boolean()
                    && parse_time(&body["expiresAt"]) > 0
                    && map.get("revokedAt").is_some_and(|v| {
                        v.is_null() || parse_time(v) > 0 && body["active"] == false
                    })
            }
            _ => false,
        }
}

pub(crate) fn signed_status(r: &Request, id: &str, kind: &str, fields: V) -> Result<V> {
    let nonce = r.header("x-zweb-nonce");
    require(
        r.headers.get_all("x-zweb-nonce").iter().count() == 1 && b64_32(nonce),
        "Expected a single 32-byte status challenge.",
    )?;
    let issuer = issuer_key(&r.store, &r.origin)?;
    let key = arr(&issuer.keys)
        .last()
        .ok_or_else(|| err(503, "Missing issuer key."))?;
    let mut body = merge(
        &fields,
        &json!({
            "profile":"zweb.credential-status/1","kind":kind,"nonce":nonce,
            "issuer":r.origin,"id":id,"kid":key["kid"]
        }),
    );
    check(status_signable(&body), 503, "Invalid status.")?;
    body["signature"] = json!(sign(&issuer, &canonical(&body))?);
    Ok(body)
}

fn verify_issuer_signature(jwt: &str, origin: &str, keys: &V) -> bool {
    let parts = jwt.split('.').collect::<Vec<_>>();
    let [head, body, sig] = parts.as_slice() else {
        return false;
    };
    let parse = |s: &str| {
        let bytes = unb64(s).ok()?;
        let doc = serde_json::from_slice::<V>(&bytes).ok()?;
        (b64(canonical(&doc).as_bytes()) == s).then_some(doc)
    };
    let (Some(h), Some(c)) = (parse(head), parse(body)) else {
        return false;
    };
    if h != json!({"typ":"vc+jwt","alg":"ML-DSA-65","kid":h["kid"]}) || c["issuer"] != origin {
        return false;
    }
    arr(keys).iter().any(|key| {
        key["kid"] == h["kid"]
            && jwk_for(key, origin).is_ok_and(|k| k == *key)
            && verify_ml_dsa(key, format!("{head}.{body}").as_bytes(), sig)
    })
}
fn issue(issuer: &Issuer, owner: &str, kind: &str) -> Result<V> {
    let id = uuid();
    let time = millis();
    let issued = iso(time);
    let expires = iso(time + DAY * if kind == BASE { 365 } else { 1 });
    let origin = &issuer.origin;
    let kid = &arr(&issuer.keys)
        .last()
        .ok_or_else(|| err(503, "Missing issuer key."))?["kid"];
    let vocab = format!("{origin}/api/dcx/vocabulary#");
    let claim = json!({
    "@context":["https://www.w3.org/ns/credentials/v2",{(kind):format!("{vocab}{kind}"),"EnrollmentStatus":format!("{vocab}EnrollmentStatus")}],
    "id":format!("urn:uuid:{id}"),"issuer":origin,"type":["VerifiableCredential",kind],
    "validFrom":issued,"validUntil":expires,
    "credentialSubject":{"id":format!("urn:sha256:{}",digest(&format!("{origin}|{owner}")))},
    "credentialStatus":{"id":format!("{origin}/api/dcx/status/{id}"),"type":"EnrollmentStatus"}
    });
    let head = json!({"typ":"vc+jwt","alg":"ML-DSA-65","kid":kid});
    let unsigned = format!(
        "{}.{}",
        b64(canonical(&head).as_bytes()),
        b64(canonical(&claim).as_bytes())
    );
    let sig = sign(issuer, &unsigned)?;
    let jwt = format!("{unsigned}.{sig}");
    check(
        verify_issuer_signature(&jwt, origin, &issuer.keys),
        503,
        "Issuer returned an invalid signature.",
    )?;
    Ok(
        json!({"id":id,"type":kind,"issuedAt":issued,"expiresAt":expires,"revokedAt":null,"jwt":jwt}),
    )
}
fn active(c: &V) -> bool {
    let time = millis();
    c["revokedAt"].is_null()
        && parse_time(&c["issuedAt"]) <= time
        && parse_time(&c["expiresAt"]) > time
}
fn credential<'a>(state: &'a V, id: &str) -> Option<&'a V> {
    arr(&state["credentials"])
        .iter()
        .find(|r| r["credential"]["id"] == id)
        .map(|r| &r["credential"])
}
fn eligible<'a>(state: &'a V, issuer: &Issuer, owner: &str, jwt: &str) -> Result<&'a V> {
    let c = arr(&state["credentials"])
        .iter()
        .find(|r| r["owner"] == owner && r["credential"]["jwt"] == jwt)
        .map(|r| &r["credential"])
        .filter(|c| c["type"] == BASE && active(c))
        .ok_or_else(|| {
            err(
                422,
                "An active enrollment from your own wallet is required.",
            )
        })?;
    require(
        verify_issuer_signature(jwt, &issuer.origin, &issuer.keys),
        "Unrecognized issuer.",
    )?;
    Ok(c)
}
fn header(v: &V) -> String {
    STANDARD.encode(v.to_string().as_bytes())
}
fn payment(r: &Request) -> Result<V> {
    if !r.headers.contains_key("payment-signature") {
        return Ok(r.input["payment"].clone());
    }
    let raw = r.header("payment-signature");
    require(
        r.input["payment"].is_null() && raw.len() < 16384,
        "Invalid payment header.",
    )?;
    STANDARD
        .decode(raw)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or_else(|| err(422, "Malformed x402 payment."))
}
fn pos(state: &V, id: &str) -> Result<usize> {
    arr(&state["orders"])
        .iter()
        .position(|i| i["order"]["id"] == id)
        .ok_or_else(|| err(404, "Order not found."))
}
fn lookup(state: &V, id: &str, r: &Request) -> Result<(usize, bool)> {
    let i = pos(state, id)?;
    let row = &state["orders"][i];
    let agent = r
        .header("authorization")
        .strip_prefix("Bearer ")
        .is_some_and(|v| {
            v.len() == 43
                && bool::from(
                    v.as_bytes()
                        .ct_eq(text(&row["order"]["agentToken"]).as_bytes()),
                )
        });
    check(
        agent || (r.user["id"].is_string() && row["owner"] == r.user["id"]),
        404,
        "Order not found.",
    )?;
    check(
        !agent || parse_time(&row["order"]["expiresAt"]) > millis(),
        410,
        "Payment grant expired.",
    )?;
    Ok((i, agent))
}
fn assert_open(row: &V, state: &V, issuer: &Issuer, config: &V, url: &str) -> Result<()> {
    let order = &row["order"];
    check(
        order["status"] == "open",
        409,
        "This order is being processed or needs reconciliation.",
    )?;
    check(
        parse_time(&order["expiresAt"]) > millis(),
        410,
        "Payment intent expired.",
    )?;
    check(
        !config.is_null()
            && &row["config"] == config
            && order["required"]["resource"]["url"] == url,
        409,
        "Payment terms have changed. Request a new order.",
    )?;
    let source = credential(state, text(&order["sourceId"]))
        .ok_or_else(|| err(422, "Missing enrollment."))?;
    eligible(state, issuer, text(&row["owner"]), text(&source["jwt"]))?;
    Ok(())
}
fn complete(r: &mut Request, row: &V, state: &V, agent: bool) -> Result<V> {
    let order = &row["order"];
    r.set_header("payment-response", &header(&order["receipt"]))?;
    if agent {
        return Ok(
            json!({"status":"issued","order":{"id":order["id"],"status":"issued","receipt":order["receipt"]}}),
        );
    }
    Ok(json!({"order":order,"credential":credential(state,text(&order["credentialId"]))}))
}
fn valid_tx(tx: &str) -> bool {
    tx.len() == 64
        && tx
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
fn reserve(state: &mut V, i: usize, tx: &str) -> Result<()> {
    require(valid_tx(tx), "Invalid Zcash transaction ID.")?;
    check(
        !arr(&state["orders"])
            .iter()
            .enumerate()
            .any(|(n, row)| n != i && row["order"]["receipt"]["transaction"] == tx),
        409,
        "Transaction already redeemed.",
    )?;
    let row = &mut state["orders"][i];
    row["dispatchAt"] = json!(now());
    row["checks"] = json!(0);
    row["retryAt"] = json!(0);
    row["order"]["status"] = json!("pending");
    row["order"]["transaction"] = json!(tx);
    Ok(())
}
fn session(r: &Request, db: &V) -> Result<()> {
    if !r.user.is_null() {
        check(
            r.check_user(db)?["id"] == r.user["id"],
            401,
            "Sign in again.",
        )?
    }
    Ok(())
}
fn pending(r: &mut Request, id: &str) -> Result<V> {
    r.status = 202;
    Ok(json!({"status":"pending","order":{"id":id,"status":"pending"}}))
}
fn pay(r: &mut Request, issuer: &Issuer, config: &V, id: &str) -> Result<V> {
    let url = format!("{}{}", issuer.origin, r.path);
    let db = r.store.read()?;
    session(r, &db)?;
    let state = &db["dcx"];
    let (i, agent) = lookup(state, id, r)?;
    let row = &state["orders"][i];
    let order = &row["order"];
    if order["status"] == "issued" {
        return complete(r, row, state, agent);
    }
    let payload = payment(r)?;
    if order["status"] == "pending" {
        check(
            payload.is_null() || payload["payload"]["transaction"] == order["transaction"],
            409,
            "Only the holder can correct a pending payment.",
        )?;
        return pending(r, id);
    }
    assert_open(row, state, issuer, config, &url)?;
    if payload.is_null() {
        r.status = 402;
        r.set_header("payment-required", &header(&order["required"]))?;
        return Ok(order["required"].clone());
    }
    let tx = text(&payload["payload"]["transaction"]);
    require(
        valid_tx(tx)
            && payload
                == json!({"x402Version":2,"resource":order["required"]["resource"],"accepted":order["required"]["accepts"][0],"payload":{"transaction":tx}}),
        "Invalid shielded payment reference.",
    )?;
    r.store.update(|db| {
        session(r, db)?;
        let state = &mut db["dcx"];
        let (i, _) = lookup(state, id, r)?;
        assert_open(&state["orders"][i], state, issuer, config, &url)?;
        reserve(state, i, tx)
    })?;
    match finalize(&r.store, issuer, id, tx, zebra::verify_settlement) {
        Err(e) if e.status == 409 => pending(r, id),
        Err(e) => Err(e),
        Ok(next) => complete(r, &next["orders"][pos(&next, id)?], &next, agent),
    }
}

// Polling reads the chain and decrypts a note. It never broadcasts a transfer.
// Neither the verifier nor the external signer runs under the database lock.
fn finalize(
    s: &Store,
    issuer: &Issuer,
    id: &str,
    tx: &str,
    verify: impl FnOnce(&V, &str) -> Result<V>,
) -> Result<V> {
    let db = s.read()?;
    let state = &db["dcx"];
    let row = &state["orders"][pos(state, id)?];
    let order = &row["order"];
    if order["status"] == "issued" {
        return Ok(state.clone());
    }
    check(
        order["status"] == "pending"
            && order["transaction"] == tx
            && order["required"]["resource"]["url"]
                == format!("{}/api/dcx/pay/{id}", issuer.origin),
        409,
        "No matching payment.",
    )?;
    let receipt = verify(&order["required"], tx)
        .map_err(|_| err(409, "Shielded payment not confirmed yet. Do not pay twice."))?;
    let safe = |n: &V| {
        n.as_i64()
            .is_some_and(|v| (0..=9007199254740991).contains(&v))
    };
    check(
        receipt["success"] == true
            && receipt["transaction"] == tx
            && receipt["network"] == row["config"]["network"]
            && receipt["amount"] == row["config"]["amount"]
            && safe(&receipt["height"])
            && num(&receipt["height"])
                >= num(&order["required"]["accepts"][0]["extra"]["minHeight"])
            && valid_tx(text(&receipt["blockHash"]))
            && safe(&receipt["confirmations"])
            && num(&receipt["confirmations"]) >= num(&row["config"]["confirmations"]),
        409,
        "Unmatched settlement receipt.",
    )?;
    let owner = text(&row["owner"]);
    let check_source = |st: &V| -> Result<()> {
        let c = credential(st, text(&order["sourceId"]))
            .filter(|c| parse_time(&c["expiresAt"]) > millis() + DAY)
            .ok_or_else(|| err(409, "Source credential expired. Contact the issuer."))?;
        eligible(st, issuer, owner, text(&c["jwt"]))?;
        check(
            !arr(&st["orders"]).iter().any(|v| {
                let other = &v["order"]["receipt"];
                text(&other["transaction"]).eq_ignore_ascii_case(tx)
                    && other["network"] == receipt["network"]
            }),
            409,
            "Conflicting payment receipt.",
        )
    };
    check_source(state)?;
    let output = issue(issuer, owner, DERIVED)?;
    s.update(|db| {
        let st = &mut db["dcx"];
        let i = pos(st, id)?;
        let current = &st["orders"][i];
        if current["order"]["status"] == "issued" {
            return Ok(st.clone());
        }
        check(
            current["order"]["status"] == "pending" && current["order"]["transaction"] == tx,
            409,
            "Settlement changed.",
        )?;
        check_source(st)?;
        zebra::unredeemed(db, tx)?;
        let st = &mut db["dcx"];
        let current = &st["orders"][i];
        let record = json!({
          "owner":owner,"credential":output,
          "sourceId":order["sourceId"],"proof":current["proof"]
        });
        push(&mut st["credentials"], record);
        let o = &mut st["orders"][i]["order"];
        o["status"] = json!("issued");
        o["receipt"] = receipt.clone();
        o["credentialId"] = output["id"].clone();
        Ok(st.clone())
    })
}
fn reconcile(r: &mut Request, issuer: &Issuer) -> Result<V> {
    let id = text(&r.input["id"]).to_owned();
    let mut tx = text(&r.input["transaction"]).to_owned();
    check(r.user["id"].is_string(), 401, "Sign in first.")?;
    require(
        r.input["transaction"].is_null() || r.input["transaction"] == "" || valid_tx(&tx),
        "Invalid transaction hash.",
    )?;
    r.store.update(|db| {
        let proof = r.authorize(db)?;
        let state = &mut db["dcx"];
        let i = pos(state, &id)?;
        let row = &state["orders"][i];
        check(row["owner"] == r.user["id"], 404, "Unknown order.")?;
        let order = &row["order"];
        check(
            matches!(text(&order["status"]), "open" | "pending" | "issued"),
            409,
            "Order cancelled.",
        )?;
        if tx.is_empty() {
            tx = text(&order["transaction"]).into()
        }
        if order["status"] == "issued" {
            check(
                order["transaction"] == tx,
                409,
                "Already settled with another transaction.",
            )?
        } else {
            reserve(state, i, &tx)?
        }
        push(
            &mut state["orders"][i]["reconciliations"],
            json!({"proof":proof,"requestedAt":now(),"transaction":tx}),
        );
        Ok(())
    })?;
    let state = finalize(&r.store, issuer, &id, &tx, zebra::verify_settlement)?;
    complete(r, &state["orders"][pos(&state, &id)?], &state, false)
}
fn existing(state: &V, owner: &str) -> Option<V> {
    arr(&state["credentials"])
        .iter()
        .find(|i| {
            i["owner"] == owner && i["credential"]["type"] == BASE && active(&i["credential"])
        })
        .map(|i| i["credential"].clone())
}
fn enroll(r: &Request, issuer: &Issuer) -> Result<V> {
    let owner = text(&r.user["id"]);
    let (proof, prior) = r.store.update(|db| {
        let proof = r.authorize(db)?;
        Ok((proof, existing(&db["dcx"], owner)))
    })?;
    if let Some(c) = prior {
        return Ok(c);
    }
    let c = issue(issuer, owner, BASE)?;
    r.store.update(|db| {
        session(r, db)?;
        if let Some(prior) = existing(&db["dcx"], owner) {
            return Ok(prior);
        }
        push(
            &mut db["dcx"]["credentials"],
            json!({"owner":owner,"credential":c,"sourceId":null,"proof":proof}),
        );
        Ok(c)
    })
}
fn order(r: &Request, issuer: &Issuer, config: &V) -> Result<V> {
    check(!config.is_null(), 503, "Paid credentials are unavailable.")?;
    let owner = text(&r.user["id"]);
    let jwt = text(&r.input["credential"]);
    eligible(&r.store.read()?["dcx"], issuer, owner, jwt)?;
    let nonce = hex::encode(rand::random::<[u8; 32]>());
    let unavailable = |_| err(503, "Zcash node or the Orchard receiver is unavailable.");
    let min_height = 1 + zebra::chain_tip().map_err(unavailable)?;
    let pay_to = zebra::address(&nonce[..22]).map_err(unavailable)?;
    r.store.update(|db| {
        let proof = r.authorize(db)?;
        zebra::unused_receiver(db, &pay_to)?;
        let st = &mut db["dcx"];
        let source = eligible(st, issuer, owner, jwt)?;
        let pending = |v: &V| matches!(text(&v["order"]["status"]), "pending" | "uncertain");
        let orders = arr(&st["orders"]);
        check(
            !orders.iter().any(|v| {
                v["owner"] == owner && v["order"]["sourceId"] != source["id"] && pending(v)
            }),
            409,
            "Reconcile the previous settlement before ordering again.",
        )?;
        if let Some(previous) = orders.iter().find(|v| {
            v["owner"] == owner
                && v["order"]["sourceId"] == source["id"]
                && (pending(v)
                    || (v["order"]["status"] == "open"
                        && parse_time(&v["order"]["expiresAt"]) > millis()
                        && &v["config"] == config))
        }) {
            return Ok(previous["order"].clone());
        }
        require(
            parse_time(&source["expiresAt"]) > millis() + 2 * DAY,
            "Renew your enrollment before requesting a credential.",
        )?;
        let id = uuid();
        let required = zebra::quote(
            &format!("{}/api/dcx/pay/{id}", issuer.origin),
            config,
            &pay_to,
            min_height,
            &nonce,
        )?;
        let output = json!({
          "id":id,"sourceId":source["id"],"required":required,"status":"open",
          "createdAt":now(),"expiresAt":iso(millis()+900000),"agentToken":token(32)
        });
        push(
            &mut st["orders"],
            json!({"owner":owner,"proof":proof,"config":config,"order":output}),
        );
        Ok(output)
    })
}
fn revoke(st: &mut V, owner: &str, id: &str, proof: V) -> Result<V> {
    check(
        arr(&st["credentials"])
            .iter()
            .any(|v| v["owner"] == owner && v["credential"]["id"] == id),
        404,
        "Credential not found.",
    )?;
    check(
        !arr(&st["orders"])
            .iter()
            .any(|v| v["order"]["sourceId"] == id && v["order"]["status"] == "pending"),
        409,
        "Settlement in progress. Reconcile it before revoking.",
    )?;
    for row in st["credentials"].as_array_mut().into_iter().flatten() {
        if (row["credential"]["id"] == id || row["sourceId"] == id)
            && row["credential"]["revokedAt"].is_null()
        {
            row["credential"]["revokedAt"] = json!(now());
            row["revocationProof"] = proof.clone();
        }
    }
    for row in st["orders"].as_array_mut().into_iter().flatten() {
        if row["order"]["sourceId"] == id && row["order"]["status"] == "open" {
            row["order"]["status"] = json!("cancelled")
        }
    }
    credential(st, id)
        .cloned()
        .ok_or_else(|| err(404, "Credential not found."))
}

pub fn handle(r: &mut Request) -> Result<V> {
    let path = r.path.clone();
    if let Some(id) = path.strip_prefix("/api/dcx/status/") {
        let db = r.store.read()?;
        let c = credential(&db["dcx"], id).ok_or_else(|| err(404, "Credential not found."))?;
        return signed_status(
            r,
            id,
            "EnrollmentStatus",
            json!({"active":active(c),"revokedAt":c["revokedAt"],"expiresAt":c["expiresAt"]}),
        );
    }
    // The holder can still inspect and revoke credentials if custody is offline.
    if path == "/api/dcx/list" || path == "/api/dcx/revoke" {
        check(r.user["id"].is_string(), 401, "Sign in first.")?;
        let owner = text(&r.user["id"]);
        if path == "/api/dcx/revoke" {
            return r.store.update(|db| {
                let proof = r.authorize(db)?;
                revoke(&mut db["dcx"], owner, text(&r.input["id"]), proof)
            });
        }
        let db = r.store.read()?;
        session(r, &db)?;
        let owned = |key: &str, item: &str| {
            arr(&db["dcx"][key])
                .iter()
                .rev()
                .filter(|v| v["owner"] == owner)
                .map(|v| v[item].clone())
                .collect::<Vec<V>>()
        };
        return Ok(
            json!({"config":zebra::payment_config().unwrap_or(V::Null),"credentials":owned("credentials","credential"),"orders":owned("orders","order")}),
        );
    }
    let issuer = issuer_key(&r.store, &r.origin)?;
    if path == "/api/dcx/jwks" {
        return Ok(json!({"keys":issuer.keys}));
    }
    if path == "/api/dcx/reconcile" {
        return reconcile(r, &issuer);
    }
    if path == "/api/dcx/enroll" {
        check(r.user["id"].is_string(), 401, "Sign in first.")?;
        return enroll(r, &issuer);
    }
    let config = zebra::payment_config()
        .map_err(|_| err(503, "Incomplete payment or settlement configuration."))?;
    if let Some(id) = path.strip_prefix("/api/dcx/pay/") {
        check(
            id.len() == 36 && id.bytes().all(|b| b == b'-' || b.is_ascii_hexdigit()),
            404,
            "Unknown order.",
        )?;
        return pay(r, &issuer, &config, id);
    }
    check(r.user["id"].is_string(), 401, "Sign in first.")?;
    if path == "/api/dcx/order" {
        return order(r, &issuer, &config);
    }
    Err(err(404, "Unknown credential route."))
}

fn due(row: &V, origin: &str, time: i64) -> bool {
    let o = &row["order"];
    o["status"] == "pending"
        && valid_tx(text(&o["transaction"]))
        && o["required"]["resource"]["url"] == format!("{origin}/api/dcx/pay/{}", text(&o["id"]))
        && parse_time(&row["dispatchAt"]) + 120000 <= time
        && num(&row["retryAt"]) <= time
        && num(&row["checks"]) < 24
}
pub fn reconcile_dispatched(s: &Store, origin: &str) -> Result<()> {
    let time = millis();
    let db = s.read()?;
    let ready = arr(&db["dcx"]["orders"])
        .iter()
        .filter(|v| due(v, origin, time))
        .take(4)
        .collect::<Vec<_>>();
    if ready.is_empty() {
        return Ok(());
    }
    let issuer = issuer_key(s, origin)?;
    for candidate in ready {
        let id = text(&candidate["order"]["id"]);
        let tx = text(&candidate["order"]["transaction"]);
        let locked = s.update(|db| {
            let st = &mut db["dcx"];
            let i = pos(st, id)?;
            let row = &mut st["orders"][i];
            if !due(row, origin, time) || row["order"]["transaction"] != tx {
                return Ok(false);
            }
            let n = num(&row["checks"]) + 1;
            row["checks"] = json!(n);
            row["retryAt"] = json!(time + (60000_i64 << n).min(3600000));
            Ok(true)
        })?;
        if locked {
            if let Err(e) = finalize(s, &issuer, id, tx, zebra::verify_settlement) {
                if e.status != 409 {
                    return Err(e);
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const ORIGIN: &str = "https://issuer.example";
    fn signer() -> Issuer {
        let key = gen_jwk();
        Issuer {
            keys: json!([jwk_for(&key, ORIGIN).unwrap()]),
            origin: ORIGIN.into(),
            signing: key,
        }
    }
    #[test]
    fn signed_status_is_scoped_to_the_issuer_challenge_and_record() {
        let issuer = signer();
        let key = &issuer.keys[0];
        let base = json!({"profile":"zweb.credential-status/1","issuer":ORIGIN,
            "id":uuid(),"kid":key["kid"],"nonce":token(32)});
        let enrollment = merge(
            &base,
            &json!({"kind":"EnrollmentStatus","active":true,
            "revokedAt":null,"expiresAt":iso(millis()+DAY)}),
        );
        let market = merge(&base, &json!({"kind":"MarketStatus","revoked":false}));
        for record in [&enrollment, &market] {
            assert!(status_signable(record));
            let sig = sign(&issuer, &canonical(record)).unwrap();
            assert!(verify_ml_dsa(key, canonical(record).as_bytes(), &sig));
            for change in [json!({"nonce":token(32)}), json!({"id":uuid()})] {
                let altered = merge(record, &change);
                assert!(status_signable(&altered));
                assert!(!verify_ml_dsa(key, canonical(&altered).as_bytes(), &sig));
            }
            for change in [
                json!({"issuer":"https://other.example"}),
                json!({"nonce":"="}),
                json!({"id":"not-a-uuid"}),
                json!({"kind":"Unknown"}),
                json!({"claim":true}),
            ] {
                assert!(!status_signable(&merge(record, &change)));
            }
        }
        assert!(!status_signable(&merge(
            &enrollment,
            &json!({"revokedAt":now()})
        )));
    }
    #[test]
    fn issuer_verifies_only_fixed_algorithm_canonical_jwt_and_public_keys() {
        let issuer = signer();
        let key = &issuer.keys[0];
        assert_eq!(key.as_object().unwrap().len(), 5);
        assert_eq!(key["alg"], "ML-DSA-65");
        assert_eq!(key["kty"], "AKP");
        assert_eq!(unb64(text(&key["pub"])).unwrap().len(), 1952);
        let claim = b64(canonical(&json!({"issuer":ORIGIN})).as_bytes());
        let header = json!({"kid":key["kid"],"typ":"vc+jwt","alg":"ML-DSA-65"});
        let jwt = |head: &str| {
            let data = format!("{}.{claim}", b64(head.as_bytes()));
            format!("{data}.{}", sign(&issuer, &data).unwrap())
        };
        let valid = jwt(&canonical(&header));
        assert!(verify_issuer_signature(&valid, ORIGIN, &issuer.keys));
        for changed in [
            json!({"alg":"ML-DSA-44"}),
            json!({"jwk":key}),
            json!({"kid":"invalid"}),
        ] {
            let head = canonical(&merge(&header, &changed));
            assert!(!verify_issuer_signature(&jwt(&head), ORIGIN, &issuer.keys));
        }
        let duplicated = canonical(&header).replacen('{', r#"{"alg":"none","#, 1);
        assert!(!verify_issuer_signature(
            &jwt(&duplicated),
            ORIGIN,
            &issuer.keys
        ));
        for changed in [
            json!({"priv":token(32)}),
            json!({"alg":"ML-DSA-44"}),
            json!({"use":"enc"}),
        ] {
            assert!(!verify_issuer_signature(
                &valid,
                ORIGIN,
                &json!([merge(key, &changed)])
            ));
        }
    }
    #[test]
    fn enrollment_is_private_and_rotated_key_history_verifies() {
        let issuer = signer();
        let c = issue(&issuer, "holder", BASE).unwrap();
        let mut updated = signer();
        let jwt = text(&c["jwt"]);
        assert!(!verify_issuer_signature(jwt, ORIGIN, &updated.keys));
        push(&mut updated.keys, issuer.keys[0].clone());
        assert!(verify_issuer_signature(jwt, ORIGIN, &updated.keys));
        assert!(!verify_issuer_signature(
            jwt,
            "https://other.example",
            &updated.keys
        ));
        assert!(!verify_issuer_signature(
            &format!("{jwt}."),
            ORIGIN,
            &updated.keys
        ));
        let mut state = json!({"credentials":[{"owner":"holder","credential":c}]});
        assert!(eligible(&state, &updated, "holder", jwt).is_ok());
        assert!(eligible(&state, &updated, "other", jwt).is_err());
        assert!(revoke(&mut state, "other", text(&c["id"]), V::Null).is_err());
        revoke(&mut state, "holder", text(&c["id"]), V::Null).unwrap();
        assert!(eligible(&state, &updated, "holder", jwt).is_err());
    }
    fn receipt(tx: &str) -> V {
        json!({"success":true,"transaction":tx,"network":"zcash:mainnet","amount":"5000","height":3599001,"blockHash":"0".repeat(64),"confirmations":10})
    }
    #[test]
    fn delayed_finality_cannot_override_holder_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(&dir.path().join("private"), "", &"aa".repeat(32)).unwrap();
        let issuer = signer();
        let source = issue(&issuer, "holder", BASE).unwrap();
        let first = "a".repeat(64);
        let second = "b".repeat(64);
        let mut state = json!({"credentials":[{"owner":"holder","credential":source}],
   "orders":[{"owner":"holder","config":{"network":"zcash:mainnet","amount":"5000","confirmations":10},
   "order":{"id":"test","sourceId":source["id"],"status":"open","required":{
    "resource":{"url":format!("{ORIGIN}/api/dcx/pay/test")},"accepts":[{"extra":{"minHeight":3599000}}]}}}]});
        reserve(&mut state, 0, &first).unwrap();
        assert!(due(&state["orders"][0], ORIGIN, millis() + 121000));
        assert!(!due(&state["orders"][0], ORIGIN, millis()));
        assert!(revoke(&mut state, "holder", text(&source["id"]), V::Null).is_err());
        s.update(|db| {
            *db = json!({"dcx":state});
            Ok(())
        })
        .unwrap();
        for (key, value) in [
            ("amount", json!("5001")),
            ("height", json!(3598999)),
            ("transaction", json!(second)),
            ("confirmations", json!(9)),
            ("network", json!("other")),
        ] {
            assert_eq!(
                finalize(&s, &issuer, "test", &first, |_, tx| {
                    let mut v = receipt(tx);
                    v[key] = value;
                    Ok(v)
                })
                .unwrap_err()
                .status,
                409
            )
        }
        let stale = finalize(&s, &issuer, "test", &first, |_, tx| {
            s.update(|db| reserve(&mut db["dcx"], 0, &second))?;
            Ok(receipt(tx))
        });
        assert_eq!(stale.unwrap_err().status, 409);
        assert_eq!(arr(&s.read().unwrap()["dcx"]["credentials"]).len(), 1);
        let mut next = finalize(&s, &issuer, "test", &second, |_, tx| Ok(receipt(tx))).unwrap();
        let duplicate = finalize(&s, &issuer, "test", &second, |_, _| {
            panic!("already issued")
        })
        .unwrap();
        assert_eq!(duplicate, next);
        assert_eq!(arr(&next["credentials"]).len(), 2);
        assert_eq!(next["orders"][0]["order"]["receipt"]["transaction"], second);
        assert!(active(&next["credentials"][1]["credential"]));
        revoke(&mut next, "holder", text(&source["id"]), V::Null).unwrap();
        assert!(!active(&next["credentials"][1]["credential"]));
    }
}
