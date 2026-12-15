//! Short-lived rendezvous between profiles. Knowledge of the channel is
//! enough to read the public challenge, relay one sealed request and retrieve
//! its sealed response. It never authorizes a device or issues a session.
use super::*;
use ml_kem::{TryKeyInit, ml_kem_768::EncapsulationKey};

const LIFE_MS: i64 = 300_000;
const MAX_LINKS: usize = 256;
const MAX_MESSAGE: usize = 65_536;
const MAX_BOX: usize = 4_096;
const VERIFY: &str = "/api/auth/link/verify";

// Distinct discoverable credentials in the same synced provider must not
// replace each other. A detached verifier can reproduce this handle given
// the wallet ID and the ML-DSA key in the signed approval.
pub(super) fn user_handle(user: &V, device: &V) -> String {
    b64(&sha256(
        canonical(&json!(["zweb.link.handle/1", user, device])).as_bytes(),
    ))
}

fn exact(value: &V, keys: &[&str]) -> Result<()> {
    ensure(value.as_object().is_some_and(|fields| {
        fields.len() == keys.len() && keys.iter().all(|k| fields.contains_key(*k))
    }))
}

fn offer(link: &V, rp: &str) -> V {
    json!({"requestId":link["id"],"confirmation":link["confirmation"],
           "expires":link["expires"],"options":creation_options(link,rp)})
}

fn source(db: &V, r: &Request, link: &V) -> Result<()> {
    ensure(link["session"] == session_key(r) && member(db, r)?["id"] == link["userId"])
}

// All readers, including signed-out pollers, must observe expiry, session
// revocation, and changes to the witness checkpoint. An already committed
// response can survive logout but never revocation of the linked credential.
fn lookup<'a>(db: &'a V, r: &Request) -> Result<&'a V> {
    let a = &db["auth"];
    let link = find(&a["links"], "channel", text(&r.input["channel"])).ok_or_else(denied)?;
    ensure(active(link) && link["origin"] == r.origin)?;
    let user = find(&a["users"], "id", text(&link["userId"])).ok_or_else(denied)?;
    ensure(
        user["witnessed"]["checkpoint"] == link["prior"]
            && (!witnessed::required() || !user["witnessed"].is_null()),
    )?;
    if link["action"].is_string() {
        ensure(
            find(&user["credentials"], "id", text(&link["credentialId"]))
                .is_some_and(|c| c["userHandle"] == link["userHandle"]),
        )?;
    } else {
        ensure(
            find(&a["sessions"], "hash", text(&link["session"])).is_some_and(|s| {
                active(s) && s["profile"] == DEVICE_PROFILE && s["userId"] == link["userId"]
            }),
        )?;
    }
    Ok(link)
}

fn ticket_mut<'a>(db: &'a mut V, channel: &str) -> Result<&'a mut V> {
    db["auth"]["links"]
        .as_array_mut()
        .ok_or_else(denied)?
        .iter_mut()
        .find(|v| v["channel"] == channel)
        .ok_or_else(denied)
}

fn options(db: &mut V, r: &Request, rp: &str) -> Result<V> {
    let user = member(db, r)?;
    let channel = &r.input["channel"];
    if find(&db["auth"]["links"], "channel", text(channel)).is_some() {
        let pending = lookup(db, r)?;
        source(db, r, pending)?;
        ensure(pending["action"].is_null())?;
        return Ok(offer(pending, rp));
    }
    check(
        arr(&user["credentials"]).len() < 10,
        409,
        "Passkey limit reached.",
    )?;
    check(
        !witnessed::required() || !user["witnessed"].is_null(),
        403,
        "Bind a witnessed authority in Wallet security before adding a device.",
    )?;
    let session = session_key(r);
    let ticket = json!({"id":token(32),"challenge":token(32),"confirmation":token(32),
        "userId":user["id"],"name":"Linked wallet","origin":r.origin,"prior":user["witnessed"]["checkpoint"],
        "expires":millis()+LIFE_MS,"channel":channel,"session":session});
    throttle(&mut db["auth"], &client_ip(r)?)?;
    let links = db["auth"]["links"].as_array_mut().ok_or_else(denied)?;
    // The source may have dismissed its last pairing window. Only replace
    // unapproved requests from this exact session, not committed deliveries.
    links.retain(|v| v["session"] != session || v["action"].is_string());
    check(
        links.len() < MAX_LINKS,
        429,
        "Too many device links. Try again shortly.",
    )?;
    let result = offer(&ticket, rp);
    links.push(ticket);
    Ok(result)
}

fn verify_target(link: &V, packet: &V, rp: &str) -> Result<V> {
    exact(
        packet,
        &[
            "response",
            "assertion",
            "devicePublicKey",
            "deviceSignature",
            "recipient",
        ],
    )?;
    let recipient = encoded(&packet["recipient"])?;
    ensure(
        recipient.len() == 1184
            && recipient.iter().any(|&b| b != 0)
            && EncapsulationKey::new_from_slice(&recipient).is_ok(),
    )?;
    let response = &packet["response"];
    let mut registration = credential(response, link, rp, None)?;
    // Unlike an ordinary device assertion, this proof also commits to
    // the ephemeral ML-KEM destination of the encrypted wallet key.
    let message = json!([
        DEVICE_PROFILE,
        link["origin"],
        "link",
        link["id"],
        link["challenge"],
        response,
        packet["devicePublicKey"],
        packet["recipient"]
    ]);
    verify_wallet_proof(
        &packet["devicePublicKey"],
        &message,
        &packet["deviceSignature"],
    )?;
    registration["devicePublicKey"] = packet["devicePublicKey"].clone();
    registration["userHandle"] = json!(user_handle(&link["userId"], &packet["devicePublicKey"]));

    // A "none" attestation alone does not prove possession of the new key.
    let assertion = &packet["assertion"];
    let handle = &assertion["response"]["userHandle"];
    ensure(
        assertion["id"] == registration["id"]
            && (handle.is_null() || handle == "" || *handle == registration["userHandle"]),
    )?;
    let confirm = json!({"challenge":link["confirmation"],"origin":link["origin"]});
    credential(assertion, &confirm, rp, Some(&registration))
}

fn verify(db: &mut V, r: &Request, rp: &str) -> Result<V> {
    let link = lookup(db, r)?;
    source(db, r, link)?;
    ensure(link["id"] == r.input["requestId"])?;
    let input = omit(&r.input, &["approvalId"]);
    ensure(
        canonical(&input["packet"]).len() <= MAX_MESSAGE
            && text(&input["box"]).len() <= MAX_BOX
            && !encoded(&input["box"])?.is_empty(),
    )?;
    let action = hash(&json!(["web5.command.v1", VERIFY, input]));
    let approval = approval_id(r);
    if link["action"].is_string() {
        ensure(link["action"] == action && link["approvalHash"] == digest(approval))?;
        return Ok(json!({"ok":true}));
    }
    ensure(link["message"].is_string())?;
    let user_id = link["userId"].clone();
    // Auth routes precede general command digest construction. Consume the
    // exact source approval, including the recipient and encrypted file key,
    // in the same transaction as inserting the credential and its delivery.
    consume_for(db, r, &action, approval)?;
    let link = lookup(db, r)?;
    let verified = verify_target(link, &input["packet"], rp)?;
    ensure(active(link))?;
    source(db, r, link)?;
    let users = db["auth"]["users"].as_array_mut().ok_or_else(denied)?;
    check(
        !users.iter().any(|u| {
            arr(&u["credentials"]).iter().any(|c| {
                c["id"] == verified["id"] || c["devicePublicKey"] == verified["devicePublicKey"]
            })
        }),
        409,
        "Passkey already registered.",
    )?;
    let user = users
        .iter_mut()
        .find(|u| u["id"] == user_id)
        .ok_or_else(denied)?;
    ensure(!arr(&user["usedAuthorities"]).contains(&json!(hash(&verified["devicePublicKey"]))))?;
    let creds = user["credentials"].as_array_mut().ok_or_else(denied)?;
    check(creds.len() < 10, 409, "Passkey limit reached.")?;
    check(
        !creds.iter().any(|c| fp(c) == fp(&verified)),
        409,
        "This key is already enrolled.",
    )?;
    let id = verified["id"].clone();
    let handle = verified["userHandle"].clone();
    creds.push(verified);
    let ticket = ticket_mut(db, text(&input["channel"]))?;
    ticket["box"] = input["box"].clone();
    ticket["credentialId"] = id;
    ticket["userHandle"] = handle;
    ticket["action"] = json!(action);
    ticket["approvalHash"] = json!(digest(approval));
    Ok(json!({"ok":true}))
}

pub(super) fn handle(r: &Request, action: &str, rp: &str) -> Result<V> {
    let channel = text(&r.input["channel"]);
    ensure(channel.strip_prefix("sha256:").is_some_and(|s| {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }))?;
    exact(
        &r.input,
        match action {
            "verify" => &["channel", "requestId", "packet", "box", "approvalId"],
            "submit" => &["channel", "message"],
            _ => &["channel"],
        },
    )?;
    if matches!(action, "fetch" | "review" | "result") {
        let db = r.store.read()?;
        let link = lookup(&db, r)?;
        ensure(link["action"].is_null() || link["box"].is_string())?;
        if action == "review" {
            source(&db, r, link)?;
            return Ok(json!({"message":link["message"]}));
        }
        ensure(current(&db, r).is_none())?;
        if action == "fetch" {
            ensure(link["action"].is_null())?;
            return Ok(offer(link, rp));
        }
        return Ok(json!({"box":link["box"]}));
    }
    r.store.update(|db| {
        clean(db);
        if action == "options" {
            return options(db, r, rp);
        }
        if action == "verify" {
            return verify(db, r, rp);
        }
        let link = lookup(db, r)?;
        match action {
            "submit" => {
                ensure(current(db, r).is_none() && link["action"].is_null())?;
                let message = &r.input["message"];
                ensure(text(message).len() <= MAX_MESSAGE && !encoded(message)?.is_empty())?;
                ensure(link["message"].is_null() || link["message"] == *message)?;
                ticket_mut(db, channel)?["message"] = message.clone();
            }
            "cancel" => {
                source(db, r, link)?;
                ensure(link["action"].is_null())?;
                db["auth"]["links"]
                    .as_array_mut()
                    .ok_or_else(denied)?
                    .retain(|v| v["channel"] != channel);
            }
            "finish" => {
                let user = member(db, r)?;
                ensure(
                    link["box"].is_string()
                        && link["userId"] == user["id"]
                        && find(&db["auth"]["sessions"], "hash", &session_key(r))
                            .is_some_and(|s| s["credentialId"] == link["credentialId"]),
                )?;
                // Close delivery but retain the exact source acknowledgment
                // until expiry in case its response was lost in transit.
                let ticket = ticket_mut(db, channel)?;
                ticket["message"] = V::Null;
                ticket["box"] = V::Null;
            }
            _ => return Err(err(404, "Unknown device link operation.")),
        }
        Ok(json!({"ok":true}))
    })
}
