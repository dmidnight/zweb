// A passkey supplies local user verification. Each credential also requires
// proof of control of its pinned ML-DSA-65 key for the exact ceremony.
mod link;
mod witnessed;
use crate::common::*;
use ciborium::Value as Cbor;
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use std::net::IpAddr;
use unicode_normalization::UnicodeNormalization;
const TTL: i64 = 28800;
const DEVICE_PROFILE: &str = "zweb.device/1";
fn denied() -> Error {
    err(403, "Workspace verification failed. Start again.")
}
fn ensure(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(denied()) }
}
fn encoded(v: &V) -> Result<Vec<u8>> {
    let s = v.as_str().ok_or_else(denied)?;
    let bytes = unb64(s).map_err(|_| denied())?;
    ensure(!bytes.is_empty() && b64(&bytes) == s)?;
    Ok(bytes)
}
fn verify_wallet_proof(key: &V, message: &V, signature: &V) -> Result<()> {
    let message = canonical(message);
    ensure(message.len() <= 1_048_576 && text(key).len() == 2603)?;
    let public = json!({"kty":"AKP","alg":"ML-DSA-65","pub":key});
    ensure(verify_ml_dsa(&public, message.as_bytes(), text(signature)))
}
fn verify_device(origin: &V, kind: &str, challenge: &V, response: &V, input: &V) -> Result<()> {
    let message = json!([
        DEVICE_PROFILE,
        origin,
        kind,
        input["requestId"],
        challenge,
        response,
        input["devicePublicKey"]
    ]);
    verify_wallet_proof(
        &input["devicePublicKey"],
        &message,
        &input["deviceSignature"],
    )
}
fn approval_challenge(user: &V, digest: &V, nonce: &V) -> String {
    b64(&sha256(
        json!(["web5.approve.v1", user, digest, nonce])
            .to_string()
            .as_bytes(),
    ))
}
fn verify_approval_signature(proof: &V) -> Result<()> {
    let assertion = &proof["assertion"];
    // The exact assertion becomes durable evidence. Never export extension
    // results (especially PRF output) or caller-injected auxiliary data.
    ensure(
        (assertion["clientExtensionResults"].is_null()
            || assertion["clientExtensionResults"] == json!({}))
            && assertion.as_object().is_some_and(|object| {
                object.keys().all(|field| {
                    matches!(
                        field.as_str(),
                        "id" | "rawId"
                            | "type"
                            | "response"
                            | "authenticatorAttachment"
                            | "clientExtensionResults"
                    )
                })
            })
            && (assertion["authenticatorAttachment"].is_null()
                || matches!(
                    text(&assertion["authenticatorAttachment"]),
                    "platform" | "cross-platform"
                ))
            && assertion["response"].as_object().is_some_and(|object| {
                object.keys().all(|field| {
                    matches!(
                        field.as_str(),
                        "authenticatorData" | "clientDataJSON" | "signature" | "userHandle"
                    )
                })
            }),
    )?;
    ensure(
        proof["type"] == "web5.approve.v1"
            && proof["origin"].is_string()
            && proof["digest"].is_string()
            && encoded(&proof["userId"])?.len() == 32
            && encoded(&proof["nonce"])?.len() == 32
            && encoded(&proof["requestId"])?.len() == 32
            && assertion["type"] == "public-key"
            && proof["credentialId"] == assertion["id"]
            && assertion["rawId"] == assertion["id"]
            && proof["challenge"]
                == approval_challenge(&proof["userId"], &proof["digest"], &proof["nonce"]),
    )?;
    verify_device(
        &proof["origin"],
        "approve",
        &proof["challenge"],
        assertion,
        proof,
    )
}
// Detached receipts have no previous counter. Verify the signed assertion
// against the embedded COSE key. Trust in the origin, actor binding and
// command digest comes from the caller, independently of these signatures.
pub(crate) fn verify_device_receipt(proof: &V) -> Result<()> {
    verify_approval_signature(proof)?;
    let origin = url::Url::parse(text(&proof["origin"])).map_err(|_| denied())?;
    let rp = origin.host_str().ok_or_else(denied)?;
    ensure(
        proof["rpID"] == rp
            && proof["origin"] == origin.origin().ascii_serialization()
            && (origin.scheme() == "https" || (origin.scheme() == "http" && rp == "localhost")),
    )?;
    let assertion = &proof["assertion"];
    let handle = &assertion["response"]["userHandle"];
    ensure(
        handle.is_null()
            || handle == ""
            || *handle == proof["userId"]
            || *handle == link::user_handle(&proof["userId"], &proof["devicePublicKey"]),
    )?;
    let auth = encoded(&assertion["response"]["authenticatorData"])?;
    let flags = auth.get(32).ok_or_else(denied)?;
    let credential_key = json!({
        "publicKey":proof["publicKey"], "counter":0,
        "deviceType": if flags & 8 != 0 { "multiDevice" } else { "singleDevice" }
    });
    credential(assertion, proof, rp, Some(&credential_key))?;
    Ok(())
}
fn digest(s: &str) -> String {
    hex::encode(sha256(s.as_bytes()))
}
fn fp(c: &V) -> String {
    format!(
        "sha256:{}",
        hex::encode(sha256(&unb64(text(&c["publicKey"])).unwrap_or_default()))
    )
}
fn user_view(user: &V) -> V {
    let devices: Vec<V> = arr(&user["credentials"])
        .iter()
        .map(|c| {
            let mut device = json!({
                "fingerprint":fp(c), "createdAt":c["createdAt"], "transports":c["transports"],
                "backedUp":c["backedUp"], "deviceType":c["deviceType"]
            });
            if let Ok(public) = encoded(&c["devicePublicKey"]) {
                device["deviceFingerprint"] =
                    json!(format!("sha256:{}", hex::encode(sha256(&public))));
                device["bindingFingerprint"] = json!(hash(&json!([
                    "zweb.device-binding/1",
                    c["publicKey"],
                    c["devicePublicKey"]
                ])));
            }
            device
        })
        .collect();
    let mut result = json!({"id":user["id"],"name":user["name"],"createdAt":user["createdAt"],"devices":devices,"passkeys":devices.len()});
    if !user["witnessed"].is_null() {
        result["witnessed"] = witnessed::summary(user);
    }
    result
}
fn cookie_name(r: &Request) -> String {
    let host = r.header("host");
    if host == "localhost" || host.starts_with("localhost:") {
        format!("web5-local-{}", host.split(':').nth(1).unwrap_or("80"))
    } else {
        "__Host-web5".into()
    }
}
fn cookie(r: &mut Request, value: &str) -> Result<()> {
    let age = if value.is_empty() { 0 } else { TTL };
    let secure = if r.origin.starts_with("https:") {
        "; Secure"
    } else {
        ""
    };
    r.set_header(
        "set-cookie",
        &format!(
            "{}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={age}{secure}",
            cookie_name(r)
        ),
    )
}
pub(crate) fn session_key(r: &Request) -> String {
    let key = cookie_name(r) + "=";
    r.header("cookie")
        .split(';')
        .find_map(|c| c.trim().strip_prefix(&key))
        .filter(|s| s.len() == 43)
        .map(digest)
        .unwrap_or_default()
}
fn active(v: &V) -> bool {
    num(&v["expires"]) > millis()
}
fn current<'a>(db: &'a V, r: &Request) -> Option<&'a V> {
    let key = session_key(r);
    if key.is_empty() {
        return None;
    }
    let session = find(&db["auth"]["sessions"], "hash", &key)
        .filter(|v| active(v) && v["profile"] == DEVICE_PROFILE)?;
    find(&db["auth"]["users"], "id", text(&session["userId"]))
}
pub fn session(db: &V, r: &Request) -> V {
    current(db, r).map(user_view).unwrap_or(V::Null)
}
fn member<'a>(db: &'a V, r: &Request) -> Result<&'a V> {
    current(db, r).ok_or_else(|| err(401, "Sign in with a passkey first."))
}
fn consume_for(db: &mut V, r: &Request, action: &str, approval: &str) -> Result<V> {
    let id = digest(approval);
    let user = member(db, r)?;
    let key = session_key(r);
    let idx = arr(&db["auth"]["approvals"])
        .iter()
        .position(|v| {
            v["id"] == id
                && v["session"] == key
                && v["proof"]["userId"] == user["id"]
                && v["proof"]["digest"] == action
                && v["authority"] == user["witnessed"]["checkpoint"]
                && (!witnessed::required()
                    || !user["witnessed"].is_null()
                    || (v["enrollment"] == true && r.path == "/api/auth/witnessed/verify"))
                && active(v)
        })
        .ok_or_else(|| {
            err(
                403,
                "A fresh passkey approval for this exact action is required.",
            )
        })?;
    Ok(db["auth"]["approvals"].as_array_mut().unwrap().remove(idx)["proof"].take())
}
pub fn consume(db: &mut V, r: &Request) -> Result<V> {
    consume_for(db, r, &r.digest, &r.approval_id)
}
fn clean(db: &mut V) {
    if db["auth"].is_null() {
        db["auth"] = json!({"users":[]});
    }
    for k in ["sessions", "approvals", "requests", "limits", "links"] {
        let a = &mut db["auth"][k];
        if let Some(items) = a.as_array_mut() {
            items.retain(active)
        } else if a.is_null() {
            *a = json!([]);
        }
    }
}
fn revoke(a: &mut V, key: &str) {
    // An approved, encrypted result remains available for a lost response
    // until expiry. Logout must terminate every pending enrollment.
    if let Some(links) = a["links"].as_array_mut() {
        links.retain(|v| v["session"] != key || v["box"].is_string());
    }
    for (k, field) in [
        ("sessions", "hash"),
        ("approvals", "session"),
        ("requests", "session"),
    ] {
        if let Some(items) = a[k].as_array_mut() {
            items.retain(|v| v[field] != key)
        }
    }
}
fn parse_proxy(value: &str) -> Result<Option<IpAddr>> {
    if value.is_empty() {
        return Ok(None);
    }
    value
        .parse::<IpAddr>()
        .ok()
        .map(|ip| ip.to_canonical())
        .filter(|ip| !ip.is_unspecified())
        .map(Some)
        .ok_or_else(|| {
            err(
                500,
                "WEB5_TRUSTED_PROXY_IP must be one specific IP address.",
            )
        })
}
pub fn trusted_proxy() -> Result<Option<IpAddr>> {
    parse_proxy(&std::env::var("WEB5_TRUSTED_PROXY_IP").unwrap_or_default())
}
pub(crate) fn client_ip(r: &Request) -> Result<String> {
    let remote = r.ip.parse::<IpAddr>().ok().map(|v| v.to_canonical());
    if remote.is_some() && remote == trusted_proxy()? {
        let error = || err(400, "Expected one proxy client IP.");
        if r.headers.get_all("x-real-ip").iter().count() != 1 {
            return Err(error());
        }
        return r
            .header("x-real-ip")
            .parse::<IpAddr>()
            .map(|v| v.to_canonical().to_string())
            .map_err(|_| error());
    }
    Ok(remote
        .map(|v| v.to_string())
        .unwrap_or_else(|| "local".into()))
}
fn throttle(a: &mut V, ip: &str) -> Result<()> {
    let id = digest(ip);
    let count = arr(&a["requests"]).len();
    let prev = find(&a["limits"], "id", &id)
        .map(|v| num(&v["count"]))
        .unwrap_or(0);
    check(
        count < 1024 && prev < 60,
        429,
        "Too many passkey requests. Wait a minute.",
    )?;
    let limits = a["limits"].as_array_mut().ok_or_else(denied)?;
    if let Some(v) = limits.iter_mut().find(|v| v["id"] == id) {
        v["count"] = json!(prev + 1)
    } else {
        limits.push(json!({"id":id,"count":1,"expires":millis()+60000}))
    }
    Ok(())
}
fn remove_target(user: &V, fingerprint: &V) -> Result<V> {
    let creds = arr(&user["credentials"]);
    check(
        creds.len() > 1,
        409,
        "Add another passkey before removing this one.",
    )?;
    creds
        .iter()
        .find(|c| fingerprint == &fp(c))
        .map(|v| v["id"].clone())
        .ok_or_else(|| err(404, "Passkey not enrolled."))
}
fn remove_digest(fingerprint: &V) -> String {
    hash(&json!(["web5.command.v1","/api/auth/remove",{"fingerprint":fingerprint}]))
}
fn approval_id(r: &Request) -> &str {
    r.input["approvalId"].as_str().unwrap_or(&r.approval_id)
}
fn remove(db: &mut V, r: &Request) -> Result<()> {
    let fingerprint = &r.input["fingerprint"];
    let target = remove_target(member(db, r)?, fingerprint)?;
    let proof = consume_for(db, r, &remove_digest(fingerprint), approval_id(r))?;
    let user = member(db, r)?;
    let id = user["id"].clone();
    check(
        arr(&user["credentials"]).iter().any(|c| {
            c["id"] == proof["credentialId"]
                && c["publicKey"] == proof["publicKey"]
                && c["id"] != target
                && fingerprint != &fp(c)
        }),
        403,
        "Confirm removal with a different enrolled passkey.",
    )?;
    let a = &mut db["auth"];
    let u = a["users"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|v| v["id"] == id)
        .unwrap();
    u["credentials"]
        .as_array_mut()
        .unwrap()
        .retain(|c| c["id"] != target);
    revoke_user(a, &id);
    Ok(())
}
fn revoke_user(a: &mut V, id: &V) {
    if let Some(links) = a["links"].as_array_mut() {
        links.retain(|v| &v["userId"] != id);
    }
    for key in ["sessions", "requests", "approvals"] {
        a[key].as_array_mut().unwrap().retain(|v| {
            if key == "approvals" {
                &v["proof"]["userId"] != id
            } else {
                &v["userId"] != id
            }
        });
    }
}
// A recovery authority is local to this RP. Portable identity, organizational
// quorum and possession of a server vault key never imply account recovery.
fn recovery_status(user: &V) -> V {
    let mut result =
        json!({"enabled":!user["recovery"].is_null(),"revision":user["recoveryRevision"]});
    if result["enabled"] == true {
        result["fingerprint"] = json!(hash(&user["recovery"]["key"]));
    }
    result
}

fn set_recovery(db: &mut V, r: &Request) -> Result<V> {
    let mut body = r.input.clone();
    body.as_object_mut()
        .ok_or_else(denied)?
        .remove("approvalId");
    let action = hash(&json!(["web5.command.v1", "/api/auth/recovery/set", body]));
    consume_for(db, r, &action, approval_id(r))?;
    let id = member(db, r)?["id"].clone();
    let user = db["auth"]["users"]
        .as_array_mut()
        .ok_or_else(denied)?
        .iter_mut()
        .find(|v| v["id"] == id)
        .ok_or_else(denied)?;
    let key = body.get("publicKey").ok_or_else(denied)?;
    ensure(body.get("revision") == Some(&user["recoveryRevision"]))?;
    if key.is_null() {
        ensure(!user["recovery"].is_null())?;
        user["recovery"] = V::Null;
    } else {
        ensure(
            !arr(&user["credentials"])
                .iter()
                .any(|c| c["devicePublicKey"] == *key),
        )?;
        let message = json!([
            "zweb.recovery.enroll.v2",
            r.origin,
            id,
            body["revision"],
            key
        ]);
        verify_wallet_proof(key, &message, &body["proof"])?;
        let fingerprint = json!(hash(key));
        ensure(!arr(&user["usedAuthorities"]).contains(&fingerprint))?;
        if user["usedAuthorities"].is_null() {
            user["usedAuthorities"] = json!([]);
        }
        push(&mut user["usedAuthorities"], fingerprint);
        user["recovery"] = json!({"key":key,"origin":r.origin,"enrolledAt":now()});
    }
    user["recoveryRevision"] = json!(token(32));
    Ok(recovery_status(user))
}

fn authorize_rebind(db: &V, r: &Request, ticket: &V) -> Result<()> {
    let user = find(&db["auth"]["users"], "id", text(&ticket["userId"])).ok_or_else(denied)?;
    ensure(
        user["recovery"]["origin"] == r.origin && user["recoveryRevision"] == ticket["revision"],
    )?;
    let message = json!([
        "zweb.recovery.replace.v2",
        r.origin,
        ticket["userId"],
        ticket["revision"],
        ticket["id"],
        ticket["challenge"],
        ticket["confirmation"],
        r.input["response"],
        r.input["assertion"],
        r.input["devicePublicKey"]
    ]);
    verify_wallet_proof(&user["recovery"]["key"], &message, &r.input["signature"])
}

fn creation_options(ticket: &V, rp: &str) -> V {
    json!({
        "rp":{"id":rp,"name":"Zweb"},
        "user":{
            "name":format!("{} · {}",text(&ticket["name"]),text(&ticket["userId"]).chars().take(8).collect::<String>()),
            "displayName":ticket["name"],"id":ticket["userId"]
        },
        "pubKeyCredParams":[{"type":"public-key","alg":-7},{"type":"public-key","alg":-257},{"type":"public-key","alg":-8}],
        "challenge":ticket["challenge"],"timeout":120000,"attestation":"none",
        "authenticatorSelection":{"residentKey":"required","requireResidentKey":true,"userVerification":"required"}
    })
}

fn options(r: &Request, kind: &str, rp: &str) -> Result<V> {
    let nonce = token(32);
    let mut ticket = json!({"id":token(32),"kind":kind,"origin":r.origin,"nonce":nonce,"challenge":nonce,"expires":millis()+180000});
    let mut descriptors = Vec::new();
    let ip = client_ip(r)?;
    r.store.update(|db| {
        clean(db);
        throttle(&mut db["auth"], &ip)?;
        if kind == "register" {
            let name: String = text(&r.input["name"]).trim().nfc().collect();
            check(
                (1..=80).contains(&name.encode_utf16().count())
                    && !regex::Regex::new(r"[\p{Cc}\p{Cf}]")
                        .unwrap()
                        .is_match(&name),
                400,
                "Use a display name of 1–80 characters.",
            )?;
            ticket["name"] = json!(name);
            ticket["userId"] = json!(token(32));
        } else if kind == "recover" {
            ensure(current(db, r).is_none())?;
            let requests = db["auth"]["requests"].as_array_mut().ok_or_else(denied)?;
            let idx = requests
                .iter()
                .position(|ticket| {
                    ticket["kind"] == "recover-start"
                        && ticket["id"] == r.input["start"]
                        && ticket["origin"] == r.origin
                })
                .ok_or_else(denied)?;
            requests.remove(idx);
            let user =
                find(&db["auth"]["users"], "id", text(&r.input["userId"])).ok_or_else(denied)?;
            let start = &r.input["start"];
            let message = json!(["zweb.recovery.start.v2", r.origin, user["id"], start]);
            ensure(user["recovery"]["origin"] == r.origin)?;
            verify_wallet_proof(&user["recovery"]["key"], &message, &r.input["proof"])?;
            ticket["userId"] = user["id"].clone();
            ticket["name"] = json!("Recovered workspace account");
            ticket["revision"] = user["recoveryRevision"].clone();
            ticket["confirmation"] = json!(token(32));
            ticket["expires"] = json!(millis() + 240000);
            descriptors = arr(&user["credentials"])
                .iter()
                .map(|c| json!({"id":c["id"],"type":"public-key"}))
                .collect();
        } else if kind == "login" {
            // A local profile may already know its passkey. Bind both IDs
            // before the ceremony, without revealing whether either exists.
            if r.input.get("credentialId").is_some() || r.input.get("userHandle").is_some() {
                let id = &r.input["credentialId"];
                let handle = &r.input["userHandle"];
                ensure(encoded(id)?.len() <= 1023 && encoded(handle)?.len() == 32)?;
                ticket["credentialId"] = id.clone();
                ticket["userHandle"] = handle.clone();
                ticket["challenge"] = json!(b64(&sha256(
                    canonical(&json!(["zweb.login.target/1", r.origin, nonce, id, handle]))
                        .as_bytes()
                )));
                descriptors.push(json!({"id":id,"type":"public-key"}));
            }
        } else {
            let user = member(db, r)?;
            ticket["userId"] = user["id"].clone();
            ticket["name"] = user["name"].clone();
            ticket["session"] = json!(session_key(r));
            descriptors = arr(&user["credentials"])
                .iter()
                .map(|c| json!({"id":c["id"],"type":"public-key","transports":c["transports"]}))
                .collect();
            if kind == "approve" {
                let d = text(&r.input["digest"]);
                let hex = d.strip_prefix("sha256:").unwrap_or(d);
                check(
                    hex.len() == 64
                        && hex
                            .bytes()
                            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
                    400,
                    "Expected an action digest.",
                )?;
                if let Some(fp) = r.input.get("removeFingerprint") {
                    ticket["excluded"] = remove_target(user, fp)?;
                    check(d == remove_digest(fp), 400, "Wrong passkey removal digest.")?;
                    descriptors.retain(|c| c["id"] != ticket["excluded"]);
                }
                ticket["digest"] = json!(d);
                ticket["challenge"] = json!(approval_challenge(
                    &user["id"],
                    &ticket["digest"],
                    &ticket["nonce"]
                ));
            } else {
                check(descriptors.len() < 10, 409, "Passkey limit reached.")?;
                let action = hash(&json!(["web5.add-passkey.v1", user["id"]]));
                consume_for(db, r, &action, approval_id(r))?;
            }
        }
        if matches!(kind, "approve" | "recover" | "add") {
            let u = find(&db["auth"]["users"], "id", text(&ticket["userId"])).ok_or_else(denied)?;
            witnessed::options(db, r, &mut ticket, u)?;
        }
        push(&mut db["auth"]["requests"], ticket.clone());
        Ok(())
    })?;
    let opts = if matches!(kind, "register" | "add" | "recover") {
        let mut create = creation_options(&ticket, rp);
        create["excludeCredentials"] = V::Array(descriptors);
        create
    } else {
        json!({"rpId":rp,"challenge":ticket["challenge"],"timeout":120000,"allowCredentials":descriptors,"userVerification":"required"})
    };
    let mut result = json!({"requestId":ticket["id"],"options":opts});
    if let Some(v) = ticket.get("witnessed") {
        result["witnessed"] = v.clone();
    }
    if let Some(v) = ticket.get("witnessedIntent") {
        result["witnessedIntent"] = v.clone();
    }
    if kind == "recover" {
        result["revision"] = ticket["revision"].clone();
        result["confirmation"] = ticket["confirmation"].clone();
    }
    Ok(result)
}

fn parse_cbor(bytes: &mut &[u8]) -> Result<Cbor> {
    ciborium::de::from_reader_with_recursion_limit(bytes, 16).map_err(|_| denied())
}
fn item(map: &Cbor, label: impl Into<Cbor>) -> Result<&Cbor> {
    let label = label.into();
    let mut found = map
        .as_map()
        .ok_or_else(denied)?
        .iter()
        .filter(|(k, _)| k == &label);
    let entry = found.next().ok_or_else(denied)?;
    ensure(found.next().is_none())?;
    Ok(&entry.1)
}
fn bytes(map: &Cbor, label: impl Into<Cbor>) -> Result<&[u8]> {
    item(map, label)?
        .as_bytes()
        .map(Vec::as_slice)
        .ok_or_else(denied)
}
fn int(map: &Cbor, k: i32) -> Result<i128> {
    Ok(item(map, k)?.as_integer().ok_or_else(denied)?.into())
}
fn signature(key: &Cbor, signed: Option<(&[u8], &[u8])>) -> Result<()> {
    match (int(key, 1)?, int(key, 3)?) {
        (2, -7) => {
            ensure(int(key, -1)? == 1)?;
            let x = bytes(key, -2)?;
            let y = bytes(key, -3)?;
            ensure(x.len() == 32 && y.len() == 32)?;
            let public = VerifyingKey::from_sec1_bytes(&[&[4_u8][..], x, y].concat())
                .map_err(|_| denied())?;
            if let Some((msg, sig)) = signed {
                let s = Signature::from_der(sig).map_err(|_| denied())?;
                public.verify(msg, &s).map_err(|_| denied())?;
            }
        }
        (1, -8) => {
            ensure(int(key, -1)? == 6)?;
            let public = ed25519_dalek::VerifyingKey::from_bytes(
                bytes(key, -2)?.try_into().map_err(|_| denied())?,
            )
            .map_err(|_| denied())?;
            ensure(!public.is_weak())?;
            if let Some((msg, sig)) = signed {
                let s = ed25519_dalek::Signature::from_slice(sig).map_err(|_| denied())?;
                public.verify_strict(msg, &s).map_err(|_| denied())?;
            }
        }
        (3, -257) => {
            let n = bytes(key, -1)?;
            let e = bytes(key, -2)?;
            // Registration has no signature. Reject invalid public components
            // here too. Some existing authenticators pad the exponent to u32.
            ensure((256..=512).contains(&n.len()) && n[0] > 0 && n[n.len() - 1] & 1 == 1)?;
            ensure((1..=4).contains(&e.len()))?;
            let e = &e[e.iter().position(|&b| b != 0).ok_or_else(denied)?..];
            ensure(e != [1] && e[e.len() - 1] & 1 == 1)?;
            if let Some((msg, sig)) = signed {
                ring::signature::RsaPublicKeyComponents { n, e }
                    .verify(&ring::signature::RSA_PKCS1_2048_8192_SHA256, msg, sig)
                    .map_err(|_| denied())?;
            }
        }
        _ => return Err(denied()),
    }
    Ok(())
}
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
    #[serde(default)]
    cross_origin: bool,
    top_origin: Option<String>,
}
fn credential(response: &V, ticket: &V, rp: &str, previous: Option<&V>) -> Result<V> {
    let create = previous.is_none();
    let id = encoded(&response["id"])?;
    ensure(
        id.len() <= 1023
            && response["id"] == response["rawId"]
            && response["id"] != ticket["excluded"]
            && response["type"] == "public-key",
    )?;
    let data = &response["response"];
    let client = encoded(&data["clientDataJSON"])?;
    let cd: ClientData = serde_json::from_slice(&client).map_err(|_| denied())?;
    ensure(
        cd.kind
            == if create {
                "webauthn.create"
            } else {
                "webauthn.get"
            }
            && ticket["origin"] == cd.origin
            && ticket["challenge"] == cd.challenge
            && !cd.cross_origin
            && cd.top_origin.is_none(),
    )?;
    let auth = if create {
        let att = encoded(&data["attestationObject"])?;
        let mut raw = att.as_slice();
        let obj = parse_cbor(&mut raw)?;
        ensure(
            raw.is_empty()
                && item(&obj, "fmt")?.as_text() == Some("none")
                && item(&obj, "attStmt")?.as_map().is_some_and(Vec::is_empty),
        )?;
        bytes(&obj, "authData")?.to_vec()
    } else {
        encoded(&data["authenticatorData"])?
    };
    ensure(auth.len() >= 37 && auth[..32] == sha256(rp.as_bytes()))?;
    let flags = auth[32];
    let eligible = flags & 8 != 0;
    let backed = flags & 16 != 0;
    // Require both presence and user verification. A backup state requires eligibility.
    ensure(flags & 5 == 5 && (eligible || !backed) && (flags & 64 != 0) == create)?;
    let counter = u32::from_be_bytes(auth[33..37].try_into().unwrap());
    let mut rest = &auth[37..];
    let result = if let Some(old) = previous {
        let saved = encoded(&old["publicKey"])?;
        let mut pk = saved.as_slice();
        let key = parse_cbor(&mut pk)?;
        ensure(
            pk.is_empty()
                && old["counter"]
                    .as_u64()
                    .is_some_and(|v| counter as u64 > v || (counter == 0 && v == 0)),
        )?;
        ensure(
            old["deviceType"]
                == if eligible {
                    "multiDevice"
                } else {
                    "singleDevice"
                },
        )?;
        let sig = encoded(&data["signature"])?;
        let signed = [auth.as_slice(), sha256(&client).as_slice()].concat();
        signature(&key, Some((&signed, &sig)))?;
        let mut updated = old.clone();
        updated["counter"] = json!(counter);
        updated["backedUp"] = json!(backed);
        updated
    } else {
        ensure(
            rest.len() >= 18 + id.len()
                && u16::from_be_bytes([rest[16], rest[17]]) as usize == id.len()
                && rest[18..18 + id.len()] == id,
        )?;
        rest = &rest[18 + id.len()..];
        let cose = rest;
        let key = parse_cbor(&mut rest)?;
        signature(&key, None)?;
        let raw = &cose[..cose.len() - rest.len()];
        let transports: Vec<&str> = arr(&data["transports"])
            .iter()
            .filter_map(V::as_str)
            .filter(|t| {
                matches!(
                    *t,
                    "usb" | "nfc" | "ble" | "internal" | "hybrid" | "smart-card"
                )
            })
            .collect();
        json!({"id":response["id"],"transports":transports,"createdAt":now(),"backedUp":backed,"deviceType":if eligible{"multiDevice"}else{"singleDevice"},"counter":counter,"publicKey":b64(raw)})
    };
    if flags & 128 != 0 {
        ensure(parse_cbor(&mut rest)?.is_map())?
    }
    ensure(rest.is_empty())?;
    Ok(result)
}
fn verify(r: &mut Request, kind: &str, rp: &str) -> Result<V> {
    // Burn request before cryptographic work, even on verification failure.
    let ticket = r.store.update(|db| {
        clean(db);
        let requests = db["auth"]["requests"].as_array_mut().ok_or_else(denied)?;
        let i = requests
            .iter()
            .position(|v| {
                v["id"] == r.input["requestId"] && v["origin"] == r.origin && v["kind"] == kind
            })
            .ok_or_else(denied)?;
        Ok(requests.remove(i))
    })?;
    let response = &r.input["response"];
    let data = &response["response"];
    let create = matches!(kind, "register" | "add" | "recover");
    let mut user_id = ticket["userId"].clone();
    let previous = if create {
        None
    } else {
        let snapshot = r.store.read()?;
        let (user, cred) = arr(&snapshot["auth"]["users"])
            .iter()
            .find_map(|u| find(&u["credentials"], "id", text(&response["id"])).map(|c| (u, c)))
            .ok_or_else(denied)?;
        ensure(user_id.is_null() || user_id == user["id"])?;
        user_id = user["id"].clone();
        let handle = &data["userHandle"];
        let expected = cred.get("userHandle").unwrap_or(&user_id);
        let targeted = kind == "login" && ticket["credentialId"].is_string();
        if targeted {
            ensure(ticket["credentialId"] == response["id"] && &ticket["userHandle"] == expected)?;
        }
        ensure(
            handle == expected
                || ((kind == "approve" || targeted) && (handle.is_null() || handle == "")),
        )?;
        check(
            cred["devicePublicKey"].is_string(),
            403,
            "This passkey has no enrolled ML-DSA-65 key. Use another enrolled device to link this workspace account.",
        )?;
        ensure(cred["devicePublicKey"] == r.input["devicePublicKey"])?;
        Some(cred.clone())
    };
    let mut verified = credential(response, &ticket, rp, previous.as_ref())?;
    verified["devicePublicKey"] = r.input["devicePublicKey"].clone();
    let approval = if kind == "approve" {
        let proof = json!({
            "type":"web5.approve.v1", "userId":user_id, "digest":ticket["digest"],
            "nonce":ticket["nonce"], "challenge":ticket["challenge"], "origin":r.origin,
            "rpID":rp, "publicKey":verified["publicKey"], "credentialId":verified["id"],
            "requestId":ticket["id"], "devicePublicKey":verified["devicePublicKey"],
            "deviceSignature":r.input["deviceSignature"], "assertion":response, "verifiedAt":now()
        });
        verify_approval_signature(&proof)?;
        Some(proof)
    } else {
        verify_device(
            &ticket["origin"],
            kind,
            &ticket["challenge"],
            response,
            &r.input,
        )?;
        None
    };
    // A "none" attestation alone is not proof of possession. Require the
    // freshly generated credential to sign a separate user-verified challenge.
    let verified = if kind == "recover" {
        let assertion = &r.input["assertion"];
        let handle = &assertion["response"]["userHandle"];
        ensure(
            assertion["id"] == verified["id"]
                && (handle.is_null() || handle == "" || handle == &user_id),
        )?;
        let confirm = json!({"origin":ticket["origin"],"challenge":ticket["confirmation"]});
        credential(assertion, &confirm, rp, Some(&verified))?
    } else {
        verified
    };
    let secret = token(32);
    let commit = |db: &mut V| -> Result<V> {
        clean(db);
        ensure(active(&ticket))?;
        witnessed::validate(db, r, &ticket)?;
        if !ticket["session"].is_null() {
            ensure(
                ticket["session"] == session_key(r)
                    && current(db, r).is_some_and(|u| u["id"] == user_id),
            )?;
        }
        if kind == "recover" {
            ensure(current(db, r).is_none())?;
            authorize_rebind(db, r, &ticket)?;
            revoke_user(&mut db["auth"], &user_id);
            witnessed::revoke_grants(db, &user_id);
        }
        let a = &mut db["auth"];
        let users = a["users"].as_array_mut().ok_or_else(denied)?;
        if create {
            check(
                !users.iter().any(|u| {
                    arr(&u["credentials"]).iter().any(|c| {
                        c["id"] == response["id"]
                            || c["devicePublicKey"] == verified["devicePublicKey"]
                    })
                }),
                409,
                "Passkey already registered.",
            )?;
            if kind == "register" {
                ensure(!users.iter().any(|u| u["id"] == user_id))?;
                users.push(
                    json!({"id":user_id,"name":ticket["name"],"createdAt":now(),"credentials":[]}),
                );
            }
        }
        let user = users
            .iter_mut()
            .find(|u| u["id"] == user_id)
            .ok_or_else(denied)?;
        if create {
            ensure(
                !arr(&user["usedAuthorities"]).contains(&json!(hash(&verified["devicePublicKey"]))),
            )?;
        }
        if kind == "recover" {
            ensure(
                !arr(&user["credentials"])
                    .iter()
                    .any(|c| fp(c) == fp(&verified)),
            )?;
            user["credentials"] = json!([]);
            // A response lost after commit must not strand the recovered
            // browser. Only an authenticated session can check the kit pin.
            user["lastRecoveryFingerprint"] = json!(hash(&user["recovery"]["key"]));
            user["recovery"] = V::Null;
            user["recoveryRevision"] = json!(token(32));
            user["lastRecoveryAt"] = json!(now());
        }
        let creds = user["credentials"].as_array_mut().ok_or_else(denied)?;
        if let Some(old) = previous.as_ref() {
            let saved = creds.iter_mut().find(|c| **c == *old).ok_or_else(denied)?;
            *saved = verified.clone();
        } else {
            ensure(creds.len() < 10)?;
            check(
                !creds.iter().any(|c| fp(c) == fp(&verified)),
                409,
                "This key is already enrolled.",
            )?;
            creds.push(verified.clone());
        }
        if let Some(proof) = approval {
            push(
                &mut a["approvals"],
                json!({"id":digest(&secret),"session":ticket["session"],"expires":millis()+120000,"proof":proof,"authority":ticket["prior"],"enrollment":ticket["enrollment"]}),
            );
            Ok(json!({"approvalId":secret}))
        } else {
            let result = json!({"user":user_view(user)});
            revoke(a, &session_key(r));
            push(
                &mut a["sessions"],
                json!({"hash":digest(&secret),"userId":user_id,"credentialId":verified["id"],"expires":millis()+TTL*1000,"profile":DEVICE_PROFILE}),
            );
            Ok(result)
        }
    };
    let result = r.store.update(commit)?;
    if kind != "approve" {
        cookie(r, &secret)?
    }
    Ok(result)
}
pub fn handle(r: &mut Request) -> Result<V> {
    let origin = url::Url::parse(&r.origin).map_err(|_| denied())?;
    let rp = origin.host_str().ok_or_else(denied)?;
    check(
        r.header("origin") == r.origin && (origin.scheme() == "https" || rp == "localhost"),
        403,
        "A trusted origin is required.",
    )?;
    let path = r.path.clone();
    match path.strip_prefix("/api/auth/").unwrap_or("") {
        action if action.starts_with("link/") => link::handle(r, &action["link/".len()..], rp),
        // Issue the same random challenge before looking up any account. The
        // start proof cannot be reused to enumerate devices or request options.
        "recover/start" => r.store.update(|db| {
            clean(db);
            ensure(current(db,r).is_none())?;
            throttle(&mut db["auth"], &client_ip(r)?)?;
            let start=token(32);
            push(&mut db["auth"]["requests"],json!({"id":start,"kind":"recover-start","origin":r.origin,"expires":millis()+60000}));
            Ok(json!({"start":start}))
        }),
        action @ ("witnessed/options"|"witnessed/verify"|"witnessed/recovery-intent") => witnessed::handle(r,action),
        "recovery/status" => {
            let db = r.store.read()?;
            let user = member(&db, r)?;
            let mut status = recovery_status(user);
            if let Some(pin) = user.get("lastRecoveryFingerprint") {
                status["lastRecoveryFingerprint"] = pin.clone();
            }
            Ok(status)
        },
        "recovery/set" => r.store.update(|db| {
            clean(db);
            set_recovery(db, r)
        }),
        "remove" | "logout" => {
            r.store.update(|db| {
                clean(db);
                if path.ends_with("/remove") {
                    remove(db, r)
                } else {
                    revoke(&mut db["auth"], &session_key(r));
                    Ok(())
                }
            })?;
            cookie(r, "")?;
            Ok(json!({"user":null}))
        }
        other => {
            let (kind, op) = other
                .split_once('/')
                .filter(|(kind, _)| {
                    matches!(*kind, "register" | "login" | "add" | "approve" | "recover")
                })
                .ok_or_else(|| err(404, "Unknown passkey endpoint."))?;
            match op {
                "options" => options(r, kind, rp),
                "verify" => verify(r, kind, rp),
                _ => Err(err(404, "Unknown passkey endpoint.")),
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ml_dsa::{Keypair as _, MlDsa65};
    use p256::ecdsa::{SigningKey, signature::Signer};
    use p256::elliptic_curve::Generate;

    fn assertion(key: &SigningKey, create: bool, flags: u8, count: u32) -> V {
        assertion_at(key, create, flags, count, "nonce")
    }
    fn assertion_at(key: &SigningKey, create: bool, flags: u8, count: u32, challenge: &str) -> V {
        let id = sha256(key.verifying_key().to_sec1_point(false).as_bytes());
        let client=json!({"type":if create{"webauthn.create"}else{"webauthn.get"},"challenge":challenge,"origin":"https://example.org"}).to_string();
        let mut data = sha256(b"example.org");
        data.push(flags | if create { 64 } else { 0 });
        data.extend_from_slice(&count.to_be_bytes());
        let mut response = json!({"clientDataJSON":b64(client.as_bytes())});
        if create {
            data.extend_from_slice(&[0; 16]);
            data.extend_from_slice(&[0, 32]);
            data.extend_from_slice(&id);
            let public = key.verifying_key().to_sec1_point(false);
            let cose = Cbor::Map(vec![
                (1.into(), 2.into()),
                (3.into(), (-7).into()),
                ((-1).into(), 1.into()),
                ((-2).into(), Cbor::Bytes(public.x().unwrap().to_vec())),
                ((-3).into(), Cbor::Bytes(public.y().unwrap().to_vec())),
            ]);
            ciborium::ser::into_writer(&cose, &mut data).unwrap();
            let obj = Cbor::Map(vec![
                ("fmt".into(), "none".into()),
                ("attStmt".into(), Cbor::Map(vec![])),
                ("authData".into(), Cbor::Bytes(data)),
            ]);
            let mut bytes = vec![];
            ciborium::ser::into_writer(&obj, &mut bytes).unwrap();
            response["attestationObject"] = json!(b64(&bytes));
        } else {
            response["authenticatorData"] = json!(b64(&data));
            data.extend_from_slice(&sha256(client.as_bytes()));
            let sig: Signature = key.sign(&data);
            response["signature"] = json!(b64(sig.to_der().as_bytes()));
        }
        json!({"response":response,"type":"public-key","id":b64(&id),"rawId":b64(&id)})
    }

    #[test]
    fn rs256_registration_and_assertion() {
        // Web Crypto RSASSA-PKCS1-v1_5, SHA-256, 2048-bit public key.
        let n = unb64(concat!(
            "021qJmL3EURu_xkKM5JjWaf1n3N7aCN3k2UrBclLza8btKfbFqhNSyHLhKZjq9DI",
            "mYzu41u8xz0scDNd3x8goEfh-V-hkrzMJ6FEv2OeGxVNmfAYNJxNtja9oE0aLTQT",
            "qQ89YQqJDKq78uXBt8ahHQf7SUDnxsRyTxJW8FA1PHjbz_-fN9rq7siS9i5jQVSG",
            "_mm6lz1dccePGzGUsCy0qSJkGgr6REZBxyB3phNme6UnaR4etzWftkd1X5XrA0wE",
            "gpuAaX_owHpDgCKZtE5xWJv78qrpuOUhVTSsSyvn_9OB1XimM5_pDBDAlMF4t4sb",
            "QHI22W-eTo_APcwNXFNMqw"
        ))
        .unwrap();
        let sig = unb64(concat!(
            "UAJqZjlNJsTj4PqFSNTo0J281zrrlxzEbavF5JuCWYlKxSuq0eH2jF-BNgrEZYYK",
            "aVAPrjAiSgjzjBrDOTvCqwYUSgwDA6lmHH9zYeoY6E4asCyVV0gHQTwlY8Fd6QQv",
            "21rMBFr9yzsNx-TjM8ZU8N1w4_mc2kFFYu3ORTC-QQUChfHM4tE9BkaM7ivnBzRt",
            "KOxXfEjVnjYyZemNlngnhwvKP_ZbhREbDkrFxHUH3wasZjnRKdNFwkqkKrNYnsuD",
            "0UIvlrZ5nyasyz0SnnUFticAHEzRMN4GZGwNmPcUTg0BshWVTKhxv6iv1R7w8RQW",
            "Fim_b-zyELxPxYVT8NNsSw"
        ))
        .unwrap();
        let key = |n: &[u8], e: &[u8]| {
            Cbor::Map(vec![
                (1.into(), 3.into()),
                (3.into(), (-257).into()),
                ((-1).into(), Cbor::Bytes(n.to_vec())),
                ((-2).into(), Cbor::Bytes(e.to_vec())),
            ])
        };
        let msg = b"Zweb RS256 test";
        for e in [&[1, 0, 1][..], &[0, 1, 0, 1]] {
            let public = key(&n, e);
            signature(&public, None).unwrap();
            signature(&public, Some((msg, &sig))).unwrap();
            assert!(signature(&public, Some((b"changed", &sig))).is_err());
            assert!(signature(&public, Some((msg, &sig[1..]))).is_err());
        }
        for e in [&[][..], &[0], &[1], &[0, 1], &[2], &[1, 0, 0, 0, 1]] {
            assert!(signature(&key(&n, e), None).is_err());
        }
        for invalid in [vec![], vec![1; 255], vec![2; 256], vec![1; 513]] {
            assert!(signature(&key(&invalid, &[1, 0, 1]), None).is_err());
        }
    }

    #[test]
    fn verifies_cbor_registration_and_der_assertion() {
        let key = SigningKey::generate();
        let ticket = json!({"challenge":"nonce","origin":"https://example.org"});
        let registration = assertion(&key, true, 5, 0);
        let rp = "example.org";
        let c = credential(&registration, &ticket, rp, None).unwrap();
        assert_eq!(c["deviceType"], "singleDevice");
        assert!(credential(&registration, &ticket, "other.org", None).is_err());
        let signed = assertion(&key, false, 5, 1);
        let updated = credential(&signed, &ticket, rp, Some(&c)).unwrap();
        assert_eq!(updated["counter"], 1);
        assert!(credential(&signed, &ticket, rp, Some(&updated)).is_err());
        let wrong = SigningKey::generate();
        assert!(credential(&assertion(&wrong, false, 5, 2), &ticket, rp, Some(&updated)).is_err());
        for flags in [1, 4, 21, 69, 133] {
            assert!(
                credential(
                    &assertion(&key, false, flags, 2),
                    &ticket,
                    rp,
                    Some(&updated)
                )
                .is_err()
            );
        }
        for field in ["excluded", "origin", "challenge"] {
            let mut bad = ticket.clone();
            bad[field] = signed["id"].clone();
            assert!(credential(&signed, &bad, rp, Some(&c)).is_err());
        }
    }
    #[test]
    fn throttle_and_proxy_normalization() {
        for bad in [
            "*",
            "0.0.0.0",
            "::",
            "192.0.2.0/24",
            "192.0.2.1,192.0.2.2",
            "localhost",
        ] {
            assert!(parse_proxy(bad).is_err())
        }
        assert_eq!(
            parse_proxy("::ffff:c000:201").unwrap(),
            parse_proxy("192.0.2.1").unwrap()
        );
        let mut db = json!({});
        clean(&mut db);
        for _ in 0..60 {
            throttle(&mut db["auth"], "192.0.2.1").unwrap()
        }
        assert!(throttle(&mut db["auth"], "192.0.2.1").is_err());
        assert!(throttle(&mut db["auth"], "192.0.2.2").is_ok());
        db["auth"]["limits"][0]["expires"] = json!(0);
        clean(&mut db);
        assert!(throttle(&mut db["auth"], "192.0.2.1").is_ok());
    }

    type DeviceKey = ml_dsa::SigningKey<MlDsa65>;
    fn device_key(key: &SigningKey) -> DeviceKey {
        // Stable per-fixture signer, never used outside this test module.
        DeviceKey::from_seed(&ml_dsa::Seed::try_from(key.to_bytes().as_slice()).unwrap())
    }
    fn public_key(key: &DeviceKey) -> V {
        json!(b64(&key.verifying_key().encode()))
    }
    fn sign_message(key: &DeviceKey, message: &V) -> V {
        let signature: ml_dsa::Signature<MlDsa65> =
            ml_dsa::Signer::try_sign(key, canonical(message).as_bytes()).unwrap();
        json!(b64(&signature.encode()))
    }
    fn device_proof(input: &mut V, key: &DeviceKey, kind: &str, challenge: &V) {
        let public = public_key(key);
        let message = json!([
            "zweb.device/1",
            "https://example.org",
            kind,
            input["requestId"],
            challenge,
            input["response"],
            public
        ]);
        input["devicePublicKey"] = public;
        input["deviceSignature"] = sign_message(key, &message);
    }
    pub(crate) fn signed_approval(user_id: &str, digest: &str) -> V {
        let first = SigningKey::from_slice(&sha256(user_id.as_bytes())).unwrap();
        let ticket = json!({"origin":"https://example.org","challenge":"nonce"});
        let registered =
            credential(&assertion(&first, true, 5, 0), &ticket, "example.org", None).unwrap();
        let nonce = json!(token(32));
        let challenge = approval_challenge(&json!(user_id), &json!(digest), &nonce);
        let mut response = assertion_at(&first, false, 5, 1, &challenge);
        response["response"]["userHandle"] = json!(user_id);
        response["clientExtensionResults"] = json!({});
        let mut input = json!({"requestId":token(32), "response":response});
        device_proof(
            &mut input,
            &device_key(&first),
            "approve",
            &json!(challenge),
        );
        json!({
            "type":"web5.approve.v1", "userId":user_id, "digest":digest,
            "nonce":nonce, "challenge":challenge, "origin":ticket["origin"],
            "rpID":"example.org", "publicKey":registered["publicKey"], "credentialId":registered["id"],
            "requestId":input["requestId"], "devicePublicKey":input["devicePublicKey"],
            "deviceSignature":input["deviceSignature"], "assertion":response, "verifiedAt":now()
        })
    }
    fn prepare(r: &mut Request, key: &SigningKey, kind: &str, input: V) -> Result<V> {
        r.path = format!("/api/auth/{kind}/options");
        r.input = input;
        let options = handle(r)?;
        let mut response = assertion_at(
            key,
            matches!(kind, "register" | "add"),
            5,
            0,
            text(&options["options"]["challenge"]),
        );
        if kind == "login" {
            response["response"]["userHandle"] = r.input["userId"].clone();
        }
        r.path = format!("/api/auth/{kind}/verify");
        r.input = json!({"requestId":options["requestId"],"response":response});
        device_proof(
            &mut r.input,
            &device_key(key),
            kind,
            &options["options"]["challenge"],
        );
        Ok(options["options"]["challenge"].clone())
    }
    fn ceremony(r: &mut Request, key: &SigningKey, kind: &str, input: V) -> Result<V> {
        prepare(r, key, kind, input)?;
        let result = handle(r)?;
        if kind != "approve" {
            accept_cookie(r);
        }
        Ok(result)
    }
    fn accept_cookie(r: &mut Request) {
        let cookie = r
            .response_headers
            .get("set-cookie")
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        r.headers.insert("cookie", cookie.parse().unwrap());
    }
    fn request(dir: &tempfile::TempDir) -> Request {
        let path = dir.path().join("data");
        let mut r = Request {
            store: Store::open(&path, "", "").unwrap(),
            data_dir: path,
            path: String::new(),
            input: V::Null,
            user: V::Null,
            origin: "https://example.org".into(),
            headers: Default::default(),
            ip: "127.0.0.1".into(),
            approval_id: String::new(),
            digest: String::new(),
            status: 200,
            response_headers: Default::default(),
        };
        r.headers.insert("host", "example.org".parse().unwrap());
        r.headers
            .insert("origin", "https://example.org".parse().unwrap());
        r
    }
    #[test]
    fn device_proofs_cover_the_exact_ceremony_and_pinned_key() -> Result<()> {
        let dir = tempfile::tempdir().unwrap();
        let mut r = request(&dir);
        let first = SigningKey::generate();
        let device = device_key(&first);
        let other = DeviceKey::from_seed(&[9; 32].into());
        let register = json!({"name":"Account"});
        for field in ["devicePublicKey", "deviceSignature"] {
            prepare(&mut r, &first, "register", register.clone())?;
            let original = r.input.clone();
            r.input.as_object_mut().unwrap().remove(field);
            assert_eq!(handle(&mut r).unwrap_err().status, 403);
            r.input = original;
            assert_eq!(handle(&mut r).unwrap_err().status, 403);
        }
        assert!(arr(&r.store.read()?["auth"]["users"]).is_empty());
        let user = ceremony(&mut r, &first, "register", register)?["user"].clone();
        let login = json!({"userId":user["id"]});
        let stored = r.store.read()?;
        let pinned = &stored["auth"]["users"][0]["credentials"][0];
        assert_eq!(pinned["devicePublicKey"], public_key(&device));
        assert_eq!(
            user["devices"][0]["bindingFingerprint"],
            hash(&json!([
                "zweb.device-binding/1",
                pinned["publicKey"],
                pinned["devicePublicKey"]
            ]))
        );
        r.headers.remove("cookie");
        let challenge = prepare(&mut r, &first, "login", login.clone())?;
        // A valid signature and correct passkey fail under a substituted key.
        device_proof(&mut r.input, &other, "login", &challenge);
        assert_eq!(handle(&mut r).unwrap_err().status, 403);
        let challenge = prepare(&mut r, &first, "login", login.clone())?;
        device_proof(&mut r.input, &device, "approve", &challenge);
        assert_eq!(handle(&mut r).unwrap_err().status, 403);
        prepare(&mut r, &first, "login", login.clone())?;
        r.input["response"]["authenticatorAttachment"] = json!("platform");
        assert_eq!(handle(&mut r).unwrap_err().status, 403);
        assert_eq!(
            ceremony(&mut r, &first, "login", login.clone())?["user"],
            user
        );
        assert_eq!(session(&r.store.read()?, &r), user);
        r.store.update(|db| {
            for session in db["auth"]["sessions"].as_array_mut().unwrap() {
                session.as_object_mut().unwrap().remove("profile");
            }
            db["auth"]["users"][0]["credentials"][0]
                .as_object_mut()
                .unwrap()
                .remove("devicePublicKey");
            Ok(())
        })?;
        assert!(session(&r.store.read()?, &r).is_null());
        let error = ceremony(&mut r, &first, "login", login).unwrap_err();
        assert_eq!(error.status, 403);
        assert!(error.message.contains("no enrolled ML-DSA-65 key"));
        assert_eq!(r.store.read()?["auth"]["users"][0]["id"], user["id"]);
        Ok(())
    }
    #[test]
    fn approval_receipts_are_self_contained_and_exclude_extension_results() -> Result<()> {
        let dir = tempfile::tempdir().unwrap();
        let mut r = request(&dir);
        let first = SigningKey::generate();
        ceremony(&mut r, &first, "register", json!({"name":"Account"}))?;
        let action = json!({"digest":hash(&json!("transfer"))});
        let challenge = prepare(&mut r, &first, "approve", action.clone())?;
        r.input["response"]["clientExtensionResults"] =
            json!({"prf":{"results":{"first":"private"}}});
        device_proof(&mut r.input, &device_key(&first), "approve", &challenge);
        assert_eq!(handle(&mut r).unwrap_err().status, 403);
        let challenge = prepare(&mut r, &first, "approve", action.clone())?;
        device_proof(
            &mut r.input,
            &DeviceKey::from_seed(&[29; 32].into()),
            "approve",
            &challenge,
        );
        assert_eq!(handle(&mut r).unwrap_err().status, 403);
        assert!(arr(&r.store.read()?["auth"]["approvals"]).is_empty());
        ceremony(&mut r, &first, "approve", action)?;
        let db = r.store.read()?;
        let proof = &db["auth"]["approvals"][0]["proof"];
        verify_device_receipt(proof)?;
        let unrelated = signed_approval(&token(32), text(&proof["digest"]));
        verify_device_receipt(&unrelated)?;
        for field in [
            "requestId",
            "nonce",
            "userId",
            "challenge",
            "digest",
            "origin",
            "deviceSignature",
            "devicePublicKey",
        ] {
            let mut modified = proof.clone();
            modified[field] = json!(token(32));
            assert!(verify_device_receipt(&modified).is_err(), "{field}");
        }
        let mut modified = proof.clone();
        modified["assertion"]["response"]["userHandle"] = json!("");
        assert!(verify_device_receipt(&modified).is_err());
        let mut modified = proof.clone();
        modified["publicKey"] = unrelated["publicKey"].clone();
        assert!(verify_device_receipt(&modified).is_err());
        let mut modified = proof.clone();
        modified["rpID"] = json!("different.example.org");
        assert!(verify_device_receipt(&modified).is_err());
        Ok(())
    }
    #[test]
    fn one_time_approvals_rotation_and_revocation() {
        let dir = tempfile::tempdir().unwrap();
        let mut r = request(&dir);
        let first = SigningKey::generate();
        let spare = SigningKey::generate();
        let user = ceremony(&mut r, &first, "register", json!({"name":"Account"})).unwrap()["user"]
            .clone();
        assert_eq!(session(&r.store.read().unwrap(), &r), user);
        let add = hash(&json!(["web5.add-passkey.v1", user["id"]]));
        let approval = ceremony(&mut r, &first, "approve", json!({"digest":add})).unwrap();
        prepare(&mut r, &spare, "add", approval).unwrap();
        r.input["deviceSignature"] = V::Null;
        assert_eq!(handle(&mut r).unwrap_err().status, 403);
        let approval = ceremony(&mut r, &first, "approve", json!({"digest":add})).unwrap();
        let challenge = prepare(&mut r, &spare, "add", approval).unwrap();
        device_proof(&mut r.input, &device_key(&first), "add", &challenge);
        assert_eq!(handle(&mut r).unwrap_err().status, 409);
        assert_eq!(session(&r.store.read().unwrap(), &r), user);
        let approval = ceremony(&mut r, &first, "approve", json!({"digest":add})).unwrap();
        assert!(handle(&mut r).is_err());
        assert_eq!(
            ceremony(&mut r, &spare, "add", approval.clone()).unwrap()["user"]["passkeys"],
            2
        );
        assert!(ceremony(&mut r, &spare, "add", approval).is_err());
        let target = &user["devices"][0]["fingerprint"];
        let remove = remove_digest(target);
        assert!(
            ceremony(
                &mut r,
                &first,
                "approve",
                json!({"digest":remove,"removeFingerprint":target})
            )
            .is_err()
        );
        let proof = ceremony(
            &mut r,
            &spare,
            "approve",
            json!({"digest":remove,"removeFingerprint":target}),
        )
        .unwrap();
        r.path = "/api/auth/remove".into();
        r.input = json!({"fingerprint":target,"approvalId":proof["approvalId"]});
        handle(&mut r).unwrap();
        let db = r.store.read().unwrap();
        assert!(session(&db, &r).is_null());
        assert_eq!(arr(&db["auth"]["users"][0]["credentials"]).len(), 1);
    }

    fn set_authority(
        r: &mut Request,
        key: &SigningKey,
        authority: Option<&DeviceKey>,
    ) -> Result<V> {
        let db = r.store.read()?;
        let user = member(&db, r)?;
        let revision = &user["recoveryRevision"];
        let mut body = json!({"revision":revision,"publicKey":null});
        if let Some(sk) = authority {
            let public = public_key(sk);
            let msg = json!([
                "zweb.recovery.enroll.v2",
                r.origin,
                user["id"],
                revision,
                public
            ]);
            body["proof"] = sign_message(sk, &msg);
            body["publicKey"] = public;
        }
        let digest = hash(&json!(["web5.command.v1", "/api/auth/recovery/set", body]));
        body["approvalId"] =
            ceremony(r, key, "approve", json!({"digest":digest}))?["approvalId"].clone();
        r.path = "/api/auth/recovery/set".into();
        r.input = body;
        handle(r)
    }
    fn replacement(r: &mut Request, uid: &V, sk: &DeviceKey, device: &SigningKey) -> Result<V> {
        r.path = "/api/auth/recover/start".into();
        let start = handle(r)?["start"].clone();
        r.path = "/api/auth/recover/options".into();
        let proof = sign_message(sk, &json!(["zweb.recovery.start.v2", r.origin, uid, start]));
        r.input = json!({"userId":uid,"proof":proof,"start":start});
        let opts = handle(r)?;
        assert!(handle(r).is_err());
        let challenge = &opts["options"]["challenge"];
        let response = assertion_at(device, true, 5, 0, text(challenge));
        let assertion = assertion_at(device, false, 5, 1, text(&opts["confirmation"]));
        let mut input =
            json!({"requestId":opts["requestId"], "response":response, "assertion":assertion});
        device_proof(&mut input, &device_key(device), "recover", challenge);
        let message = json!([
            "zweb.recovery.replace.v2",
            r.origin,
            uid,
            opts["revision"],
            opts["requestId"],
            challenge,
            opts["confirmation"],
            response,
            assertion,
            input["devicePublicKey"]
        ]);
        input["signature"] = sign_message(sk, &message);
        Ok(input)
    }

    #[test]
    fn recovery_requires_pre_enrollment_and_invalidates_prior_authority() {
        let dir = tempfile::tempdir().unwrap();
        let mut r = request(&dir);
        let first = SigningKey::generate();
        let new = SigningKey::generate();
        let uid = ceremony(&mut r, &first, "register", json!({"name":"Recover"})).unwrap()["user"]
            ["id"]
            .clone();
        let cookie = r.headers.remove("cookie").unwrap();
        let old = DeviceKey::from_seed(&[11; 32].into());
        let sk = DeviceKey::from_seed(&[12; 32].into());
        assert!(replacement(&mut r, &uid, &sk, &new).is_err());
        r.headers.insert("cookie", cookie.clone());
        assert!(set_authority(&mut r, &first, Some(&device_key(&first))).is_err());
        assert_eq!(
            set_authority(&mut r, &first, Some(&old)).unwrap()["enabled"],
            true
        );
        assert!(handle(&mut r).is_err()); // one-use enrollment approval
        r.headers.remove("cookie");
        let obsolete = replacement(&mut r, &uid, &old, &new).unwrap();
        r.headers.insert("cookie", cookie.clone());
        assert_eq!(
            set_authority(&mut r, &first, None).unwrap()["enabled"],
            false
        );
        assert!(set_authority(&mut r, &first, Some(&old)).is_err());
        set_authority(&mut r, &first, Some(&sk)).unwrap();
        ceremony(
            &mut r,
            &first,
            "approve",
            json!({"digest":hash(&json!("pending"))}),
        )
        .unwrap();
        r.headers.remove("cookie");
        r.path = "/api/auth/recover/verify".into();
        r.input = obsolete;
        assert!(handle(&mut r).is_err());
        assert!(replacement(&mut r, &uid, &old, &new).is_err());
        let valid = replacement(&mut r, &uid, &sk, &new).unwrap();
        let concurrent = replacement(&mut r, &uid, &sk, &new).unwrap();
        let tampered = replacement(&mut r, &uid, &sk, &new).unwrap();
        let mut substituted = replacement(&mut r, &uid, &sk, &new).unwrap();
        let db = r.store.read().unwrap();
        let ticket = find(
            &db["auth"]["requests"],
            "id",
            text(&substituted["requestId"]),
        )
        .unwrap();
        device_proof(
            &mut substituted,
            &DeviceKey::from_seed(&[13; 32].into()),
            "recover",
            &ticket["challenge"],
        );
        r.path = "/api/auth/recover/verify".into();
        r.input = substituted;
        assert_eq!(handle(&mut r).unwrap_err().status, 403);
        r.input = tampered.clone();
        r.input["signature"] = json!("invalid");
        assert!(handle(&mut r).is_err());
        r.input = tampered;
        assert!(handle(&mut r).is_err()); // even failed attempts consume challenge
        r.input = valid;
        let restored = handle(&mut r).unwrap();
        assert_eq!(restored["user"]["id"], uid);
        assert_eq!(restored["user"]["passkeys"], 1);
        assert!(handle(&mut r).is_err());
        r.input = concurrent;
        assert!(handle(&mut r).is_err());
        assert!(replacement(&mut r, &uid, &sk, &new).is_err());
        r.path = "/api/auth/recovery/status".into();
        assert_eq!(handle(&mut r).unwrap_err().status, 401);
        accept_cookie(&mut r);
        assert_eq!(
            handle(&mut r).unwrap()["lastRecoveryFingerprint"],
            hash(&public_key(&sk))
        );
        r.headers.insert("cookie", cookie);
        let db = r.store.read().unwrap();
        assert!(session(&db, &r).is_null());
        assert!(arr(&db["auth"]["approvals"]).is_empty());
        assert_eq!(arr(&db["auth"]["sessions"]).len(), 1);
        let user = &db["auth"]["users"][0];
        assert_eq!(
            user["credentials"][0]["id"],
            assertion(&new, true, 5, 0)["id"]
        );
        assert_eq!(recovery_status(user)["enabled"], false);
        assert!(!db.to_string().contains(&b64(&[12; 32])));
    }

    mod linking {
        use super::*;
        use ml_kem::{KeyExport, Seed, ml_kem_768::DecapsulationKey};

        fn call(r: &mut Request, action: &str, body: &V) -> Result<V> {
            r.path = format!("/api/auth/link/{action}");
            r.input = body.clone();
            r.response_headers.clear();
            let result = handle(r);
            assert!(r.response_headers.get("set-cookie").is_none());
            result
        }

        fn approve(r: &mut Request, signer: &SigningKey, mut body: V) -> Result<V> {
            let digest = hash(&json!(["web5.command.v1", "/api/auth/link/verify", body]));
            body["approvalId"] =
                ceremony(r, signer, "approve", json!({"digest":digest}))?["approvalId"].clone();
            Ok(body)
        }

        fn recipient(seed: u8) -> String {
            let sk = DecapsulationKey::from_seed(Seed::try_from(&[seed; 64][..]).unwrap());
            b64(&sk.encapsulation_key().to_bytes())
        }

        fn packet(r: &Request, offer: &V, key: &SigningKey) -> V {
            let device = device_key(key);
            let public = public_key(&device);
            let recipient = recipient(1);
            let challenge = &offer["options"]["challenge"];
            let response = assertion_at(key, true, 5, 0, text(challenge));
            let mut assertion = assertion_at(key, false, 5, 0, text(&offer["confirmation"]));
            assertion["response"]["userHandle"] =
                json!(link::user_handle(&offer["options"]["user"]["id"], &public));
            let proof = sign_message(
                &device,
                &json!([
                    "zweb.device/1",
                    r.origin,
                    "link",
                    offer["requestId"],
                    challenge,
                    response,
                    public,
                    recipient
                ]),
            );
            json!({"response":response,"assertion":assertion,"devicePublicKey":public,"deviceSignature":proof,"recipient":recipient})
        }

        #[test]
        fn enrolls_independent_credential_and_requires_both_device_and_source_proofs() -> Result<()>
        {
            let dir = tempfile::tempdir().unwrap();
            let mut owner = request(&dir);
            let mut target = request(&dir);
            let first = SigningKey::generate();
            let second = SigningKey::generate();
            let user =
                ceremony(&mut owner, &first, "register", json!({"name":"Owner"}))?["user"].clone();
            let channel = json!({"channel":hash(&json!(token(32)))});
            let offer = call(&mut owner, "options", &channel)?;
            assert_eq!(offer, call(&mut owner, "options", &channel)?);
            assert_eq!(offer, call(&mut target, "fetch", &channel)?);
            assert_ne!(offer["options"]["challenge"], offer["confirmation"]);
            assert_eq!(
                offer["options"]["authenticatorSelection"]["userVerification"],
                "required"
            );
            assert!(offer["options"].get("excludeCredentials").is_none());
            assert!(call(&mut target, "review", &channel).is_err());
            assert!(call(&mut owner, "fetch", &channel).is_err());
            let body = merge(
                &channel,
                &json!({"requestId":offer["requestId"],"packet":packet(&target,&offer,&second),"box":token(1200)}),
            );
            let approved = approve(&mut owner, &first, body.clone())?;
            assert!(call(&mut owner, "verify", &approved).is_err());
            assert!(
                call(
                    &mut target,
                    "submit",
                    &merge(&channel, &json!({"message":"+"}))
                )
                .is_err()
            );
            let submission = merge(&channel, &json!({"message":token(100)}));
            call(&mut target, "submit", &submission)?;
            call(&mut target, "submit", &submission)?;
            assert!(
                call(
                    &mut target,
                    "submit",
                    &merge(&channel, &json!({"message":token(100)}))
                )
                .is_err()
            );
            assert_eq!(
                call(&mut owner, "review", &channel)?["message"],
                submission["message"]
            );
            for field in ["requestId", "box", "approvalId"] {
                let mut tampered = approved.clone();
                tampered[field] = json!(token(32));
                assert!(call(&mut owner, "verify", &tampered).is_err(), "{field}");
            }
            let mut wrong = body.clone();
            wrong["packet"]["recipient"] = json!(recipient(2));
            let mut no_uv = body.clone();
            no_uv["packet"]["assertion"] =
                assertion_at(&second, false, 1, 0, text(&offer["confirmation"]));
            let mut wrong_handle = body.clone();
            wrong_handle["packet"]["assertion"]["response"]["userHandle"] = user["id"].clone();
            let mut extra = body.clone();
            extra["packet"]["unapproved"] = json!(true);
            for invalid in [wrong, no_uv, wrong_handle, extra] {
                let signed = approve(&mut owner, &first, invalid)?;
                assert!(call(&mut owner, "verify", &signed).is_err());
                assert!(call(&mut target, "result", &channel)?["box"].is_null());
                assert_eq!(session(&owner.store.read()?, &owner)["passkeys"], 1);
            }
            call(&mut owner, "verify", &approved)?;
            call(&mut owner, "verify", &approved)?;
            assert_eq!(session(&owner.store.read()?, &owner)["passkeys"], 2);
            assert_eq!(call(&mut target, "result", &channel)?["box"], body["box"]);
            assert!(call(&mut owner, "finish", &channel).is_err());
            assert!(call(&mut owner, "cancel", &channel).is_err());

            // A synced passkey may have the same display name, but its
            // credential ID, user handle, and signing key must all match.
            let alias = &body["packet"]["assertion"]["response"]["userHandle"];
            let cid = &body["packet"]["response"]["id"];
            let binding = json!({"credentialId":cid,"userHandle":alias});
            for bad in [
                json!({}),
                json!({"userId":user["id"]}),
                json!({"credentialId":token(32),"userHandle":alias}),
                json!({"credentialId":cid,"userHandle":user["id"]}),
                json!({"credentialId":cid,"userHandle":alias,"userId":token(32)}),
            ] {
                prepare(&mut target, &second, "login", bad)?;
                assert_eq!(handle(&mut target).unwrap_err().status, 403);
            }
            // Explicit prebinding permits an omitted handle.
            let logged = ceremony(&mut target, &second, "login", binding)?;
            assert_eq!(logged["user"]["id"], user["id"]);
            call(&mut target, "finish", &channel)?;
            call(&mut owner, "verify", &approved)?;
            assert!(call(&mut owner, "review", &channel).is_err());
            target.headers.remove("cookie");
            assert!(call(&mut target, "result", &channel).is_err());
            assert!(call(&mut target, "fetch", &channel).is_err());
            let logged = ceremony(&mut target, &second, "login", json!({"userId":alias}))?;
            assert_eq!(logged["user"]["id"], user["id"]);
            let challenge = prepare(
                &mut target,
                &second,
                "approve",
                json!({"digest":hash(&channel)}),
            )?;
            target.input["response"]["response"]["userHandle"] = alias.clone();
            device_proof(
                &mut target.input,
                &device_key(&second),
                "approve",
                &challenge,
            );
            let receipt = handle(&mut target)?;
            let db = target.store.read()?;
            let proof = find(
                &db["auth"]["approvals"],
                "id",
                &digest(text(&receipt["approvalId"])),
            )
            .unwrap();
            verify_device_receipt(&proof["proof"])?;
            assert_eq!(session(&db, &owner)["id"], user["id"]);
            Ok(())
        }

        #[test]
        fn expires_pending_mailboxes_and_keeps_only_approved_delivery_after_logout() -> Result<()> {
            let dir = tempfile::tempdir().unwrap();
            let mut owner = request(&dir);
            let mut target = request(&dir);
            let mut other = request(&dir);
            let first = SigningKey::generate();
            let second = SigningKey::generate();
            let uid =
                ceremony(&mut owner, &first, "register", json!({"name":"Owner"}))?["user"]["id"]
                    .clone();
            ceremony(&mut other, &first, "login", json!({"userId":uid}))?;
            let channel = json!({"channel":hash(&json!(token(32)))});
            call(&mut owner, "options", &channel)?;
            for action in ["review", "cancel", "options"] {
                assert!(call(&mut other, action, &channel).is_err());
            }
            owner.store.update(|db| {
                db["auth"]["users"][0]["witnessed"] = json!({"checkpoint":"changed"});
                Ok(())
            })?;
            assert!(call(&mut target, "fetch", &channel).is_err());
            owner.store.update(|db| {
                db["auth"]["users"][0]["witnessed"] = V::Null;
                db["auth"]["links"][0]["expires"] = json!(millis() - 1);
                Ok(())
            })?;
            assert!(call(&mut target, "fetch", &channel).is_err());
            let channel = json!({"channel":hash(&json!(token(32)))});
            let offer = call(&mut owner, "options", &channel)?;
            let body = merge(
                &channel,
                &json!({"requestId":offer["requestId"],"packet":packet(&target,&offer,&second),"box":token(1200)}),
            );
            let approved = approve(&mut owner, &first, body.clone())?;
            call(
                &mut target,
                "submit",
                &merge(&channel, &json!({"message":token(100)})),
            )?;
            call(&mut owner, "verify", &approved)?;
            let pending = json!({"channel":hash(&json!(token(32)))});
            call(&mut owner, "options", &pending)?;
            owner.path = "/api/auth/logout".into();
            handle(&mut owner)?;
            assert!(call(&mut target, "fetch", &pending).is_err());
            assert!(call(&mut owner, "verify", &approved).is_err());
            assert_eq!(call(&mut target, "result", &channel)?["box"], body["box"]);
            owner.store.update(|db| {
                revoke_user(&mut db["auth"], &uid);
                Ok(())
            })?;
            assert!(call(&mut target, "result", &channel).is_err());
            assert!(arr(&owner.store.read()?["auth"]["links"]).is_empty());
            Ok(())
        }
    }
}
