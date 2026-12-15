// WebAuthn RP. Only the RP's own origin and "none" attestation are requested.
// Authentication is proof of control of a user-verified credential, not identity.
mod hybrid;
use crate::common::*;
use ciborium::Value as Cbor;
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use std::net::IpAddr;
use unicode_normalization::UnicodeNormalization;
const TTL: i64 = 28800;
fn denied() -> Error {
    err(403, "Passkey verification failed. Start again.")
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
    let devices:Vec<V>=arr(&user["credentials"]).iter().map(|c|json!({"fingerprint":fp(c),"createdAt":c["createdAt"],"transports":c["transports"],"backedUp":c["backedUp"],"deviceType":c["deviceType"]})).collect();
    let mut result = json!({"id":user["id"],"name":user["name"],"createdAt":user["createdAt"],"devices":devices,"passkeys":devices.len()});
    if !user["hybrid"].is_null() {
        result["hybrid"] = hybrid::summary(user);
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
fn session_key(r: &Request) -> String {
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
    let session = find(&db["auth"]["sessions"], "hash", &key).filter(|v| active(v))?;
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
                && v["authority"] == user["hybrid"]["checkpoint"]
                && (!hybrid::required()
                    || !user["hybrid"].is_null()
                    || (v["enrollment"] == true && r.path == "/api/auth/hybrid/verify"))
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
    for k in ["sessions", "approvals", "requests", "limits"] {
        let a = &mut db["auth"][k];
        if let Some(items) = a.as_array_mut() {
            items.retain(active)
        } else if a.is_null() {
            *a = json!([]);
        }
    }
}
fn revoke(a: &mut V, key: &str) {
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
fn client_ip(r: &Request) -> Result<String> {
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
        ensure(key == &public_jwk(key))?;
        let message = json!([
            "zweb.recovery.enroll.v1",
            r.origin,
            id,
            body["revision"],
            key
        ]);
        ensure(verify_es256(
            key,
            canonical(&message).as_bytes(),
            text(&body["proof"]),
        ))?;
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
        "zweb.recovery.replace.v1",
        r.origin,
        ticket["userId"],
        ticket["revision"],
        ticket["id"],
        ticket["challenge"],
        ticket["confirmation"],
        r.input["response"],
        r.input["assertion"]
    ]);
    ensure(verify_es256(
        &user["recovery"]["key"],
        canonical(&message).as_bytes(),
        text(&r.input["signature"]),
    ))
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
            let message = json!(["zweb.recovery.start.v1", r.origin, user["id"], start]);
            ensure(
                user["recovery"]["origin"] == r.origin
                    && verify_es256(
                        &user["recovery"]["key"],
                        canonical(&message).as_bytes(),
                        text(&r.input["proof"]),
                    ),
            )?;
            ticket["userId"] = user["id"].clone();
            ticket["name"] = json!("Recovered wallet");
            ticket["revision"] = user["recoveryRevision"].clone();
            ticket["confirmation"] = json!(token(32));
            ticket["expires"] = json!(millis() + 240000);
            descriptors = arr(&user["credentials"])
                .iter()
                .map(|c| json!({"id":c["id"],"type":"public-key"}))
                .collect();
        } else if kind != "login" {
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
                ticket["challenge"] = json!(b64(&sha256(
                    json!(["web5.approve.v1", user["id"], d, nonce])
                        .to_string()
                        .as_bytes()
                )));
            } else {
                check(descriptors.len() < 10, 409, "Passkey limit reached.")?;
                let action = hash(&json!(["web5.add-passkey.v1", user["id"]]));
                consume_for(db, r, &action, approval_id(r))?;
            }
        }
        if matches!(kind, "approve" | "recover" | "add") {
            let u = find(&db["auth"]["users"], "id", text(&ticket["userId"])).ok_or_else(denied)?;
            hybrid::options(db, r, &mut ticket, u)?;
        }
        push(&mut db["auth"]["requests"], ticket.clone());
        Ok(())
    })?;
    let opts = if matches!(kind, "register" | "add" | "recover") {
        json!({"rp":{"id":rp,"name":"Zweb"},"user":{"name":format!("{} · {}",text(&ticket["name"]),text(&ticket["userId"]).chars().take(8).collect::<String>()),"displayName":ticket["name"],"id":ticket["userId"]},
 "pubKeyCredParams":[{"type":"public-key","alg":-7},{"type":"public-key","alg":-257},{"type":"public-key","alg":-8}],
 "challenge":ticket["challenge"],"timeout":120000,"attestation":"none","excludeCredentials":descriptors,
 "authenticatorSelection":{"residentKey":"required","requireResidentKey":true,"userVerification":"required"}})
    } else {
        json!({"rpId":rp,"challenge":ticket["challenge"],"timeout":120000,"allowCredentials":descriptors,"userVerification":"required"})
    };
    let mut result = json!({"requestId":ticket["id"],"options":opts});
    if let Some(v) = ticket.get("hybrid") {
        result["hybrid"] = v.clone();
    }
    if let Some(v) = ticket.get("hybridIntent") {
        result["hybridIntent"] = v.clone();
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
        ensure(handle == &user_id || (kind == "approve" && (handle.is_null() || handle == "")))?;
        Some(cred.clone())
    };
    let verified = credential(response, &ticket, rp, previous.as_ref())?;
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
        hybrid::validate(db, r, &ticket)?;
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
            hybrid::revoke_grants(db, &user_id);
        }
        let a = &mut db["auth"];
        let users = a["users"].as_array_mut().ok_or_else(denied)?;
        if create {
            check(
                !users
                    .iter()
                    .any(|u| find(&u["credentials"], "id", text(&response["id"])).is_some()),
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
        if kind == "recover" {
            ensure(
                !arr(&user["credentials"])
                    .iter()
                    .any(|c| fp(c) == fp(&verified)),
            )?;
            user["credentials"] = json!([]);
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
        if kind == "approve" {
            let assertion = json!({
                "id":response["id"], "rawId":response["id"], "type":"public-key",
                "clientExtensionResults":{},
                "response":{
                    "authenticatorData":data["authenticatorData"],
                    "clientDataJSON":data["clientDataJSON"],
                    "signature":data["signature"],
                    "userHandle":data["userHandle"]
                }
            });
            let proof = json!({
                "type":"web5.approve.v1", "userId":user_id, "digest":ticket["digest"],
                "nonce":ticket["nonce"], "challenge":ticket["challenge"], "origin":r.origin,
                "rpID":rp, "publicKey":verified["publicKey"], "credentialId":verified["id"],
                "assertion":assertion, "verifiedAt":now()
            });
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
                json!({"hash":digest(&secret),"userId":user_id,"expires":millis()+TTL*1000}),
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
        action @ ("hybrid/options"|"hybrid/verify"|"hybrid/recovery-intent") => hybrid::handle(r,action),
        "recovery/status" => Ok(recovery_status(member(&r.store.read()?, r)?)),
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
mod tests {
    use super::*;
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

    fn ceremony(r: &mut Request, key: &SigningKey, kind: &str, input: V) -> Result<V> {
        r.path = format!("/api/auth/{kind}/options");
        r.input = input;
        let options = handle(r)?;
        let response = assertion_at(
            key,
            matches!(kind, "register" | "add"),
            5,
            0,
            text(&options["options"]["challenge"]),
        );
        r.path = format!("/api/auth/{kind}/verify");
        r.input = json!({"requestId":options["requestId"],"response":response});
        let result = handle(r)?;
        if kind != "approve" {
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
        Ok(result)
    }
    #[test]
    fn one_time_approvals_rotation_and_revocation() {
        let dir = tempfile::tempdir().unwrap();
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
        let first = SigningKey::generate();
        let spare = SigningKey::generate();
        let user = ceremony(&mut r, &first, "register", json!({"name":"Account"})).unwrap()["user"]
            .clone();
        assert_eq!(session(&r.store.read().unwrap(), &r), user);
        let add = hash(&json!(["web5.add-passkey.v1", user["id"]]));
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

    fn set_authority(r: &mut Request, key: &SigningKey, authority: Option<&V>) -> Result<V> {
        let db = r.store.read()?;
        let user = member(&db, r)?;
        let revision = &user["recoveryRevision"];
        let mut body = json!({"revision":revision,"publicKey":null});
        if let Some(sk) = authority {
            let public = public_jwk(sk);
            let msg = json!([
                "zweb.recovery.enroll.v1",
                r.origin,
                user["id"],
                revision,
                public
            ]);
            body["proof"] = json!(sign_es256(sk, canonical(&msg).as_bytes())?);
            body["publicKey"] = public;
        }
        let digest = hash(&json!(["web5.command.v1", "/api/auth/recovery/set", body]));
        body["approvalId"] =
            ceremony(r, key, "approve", json!({"digest":digest}))?["approvalId"].clone();
        r.path = "/api/auth/recovery/set".into();
        r.input = body;
        handle(r)
    }
    fn replacement(r: &mut Request, uid: &V, sk: &V, device: &SigningKey) -> Result<V> {
        r.path = "/api/auth/recover/start".into();
        let start = handle(r)?["start"].clone();
        r.path = "/api/auth/recover/options".into();
        let proof = sign_es256(
            sk,
            canonical(&json!(["zweb.recovery.start.v1", r.origin, uid, start])).as_bytes(),
        )?;
        r.input = json!({"userId":uid,"proof":proof,"start":start});
        let opts = handle(r)?;
        assert!(handle(r).is_err());
        let challenge = &opts["options"]["challenge"];
        let response = assertion_at(device, true, 5, 0, text(challenge));
        let assertion = assertion_at(device, false, 5, 1, text(&opts["confirmation"]));
        let message = json!([
            "zweb.recovery.replace.v1",
            r.origin,
            uid,
            opts["revision"],
            opts["requestId"],
            challenge,
            opts["confirmation"],
            response,
            assertion
        ]);
        let signature = sign_es256(sk, canonical(&message).as_bytes())?;
        Ok(
            json!({"requestId":opts["requestId"],"response":response,"assertion":assertion,"signature":signature}),
        )
    }

    #[test]
    fn recovery_requires_pre_enrollment_and_invalidates_prior_authority() {
        let dir = tempfile::tempdir().unwrap();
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
        let first = SigningKey::generate();
        let new = SigningKey::generate();
        let uid = ceremony(&mut r, &first, "register", json!({"name":"Recover"})).unwrap()["user"]
            ["id"]
            .clone();
        let cookie = r.headers.remove("cookie").unwrap();
        let old = gen_jwk();
        let sk = gen_jwk();
        assert!(replacement(&mut r, &uid, &sk, &new).is_err());
        r.headers.insert("cookie", cookie.clone());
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
        r.path = "/api/auth/recover/verify".into();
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
        assert!(!db.to_string().contains(text(&sk["d"])));
    }
}
