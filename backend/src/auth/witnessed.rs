// The encrypted account row is the RP's local pin. Only a witnessed continuation
// can replace it. Witnesses supplement the mandatory device proof.
use super::*;
use zweb_authority::{
    self as pq, Intent, Proof,
    identity::{self, Event, Resolved},
};

// Enrolled users always require their current witnessed authority.
pub(super) fn required() -> bool {
    std::env::var_os("ZWEB_REQUIRE_WITNESSES").is_some_and(|v| v != "0")
}
fn seconds() -> u64 {
    (millis() / 1000) as u64
}
fn failure(_: impl std::fmt::Display) -> Error {
    err(403, "Witness verification failed. Start again.")
}
fn authority(value: &V) -> Result<Resolved> {
    serde_json::from_value(value.clone()).map_err(failure)
}
pub(super) fn summary(user: &V) -> V {
    let a = &user["witnessed"];
    let mut v = a["checkpoint"].clone();
    if v.is_object() {
        v["network"] = a["network"].clone();
        v["threshold"] = a["policy"]["current"]["threshold"].clone();
    }
    v
}
fn request(ticket: &V, who: &Resolved, action: &str, command: &str) -> Result<Intent> {
    let end = ticket["expires"].as_u64().ok_or_else(denied)? / 1000;
    let intent = Intent {
        profile: "zweb.intent/2".into(),
        network: who.network.clone(),
        audience: text(&ticket["origin"]).into(),
        purpose: "wallet.request".into(),
        epoch: who.checkpoint.epoch,
        operation: digest(text(&ticket["id"])),
        challenge: digest(text(&ticket["challenge"])),
        issued: ticket["issued"].as_u64().ok_or_else(denied)?,
        expires: end,
        body: json!({"did":who.checkpoint.did,"head":who.checkpoint.head,"action":action,"userId":ticket["userId"],"digest":command}),
    };
    intent.validate(seconds()).map_err(failure)?;
    Ok(intent)
}
fn wire(intent: &Intent) -> Result<V> {
    Ok(V::String(
        String::from_utf8(pq::canonical(intent).map_err(failure)?).map_err(failure)?,
    ))
}
fn verify_set(who: &Resolved, intent: &Intent, proofs: &V) -> Result<()> {
    let set: Vec<Proof> = serde_json::from_value(proofs.clone()).map_err(failure)?;
    pq::wallet::verify_request(who, intent, &set, seconds()).map_err(failure)
}
fn bind_hash(body: &V) -> String {
    hash(&json!(["web5.command.v1", "/api/auth/witnessed/verify", body]))
}
fn binding<'a>(db: &'a V, r: &Request, body: &V) -> Result<&'a V> {
    let request =
        find(&db["auth"]["requests"], "id", text(&body["requestId"])).ok_or_else(denied)?;
    let user = member(db, r)?;
    ensure(
        request["kind"] == "witnessed"
            && active(request)
            && request["userId"] == user["id"]
            && request["origin"] == r.origin
            && request["session"] == session_key(r)
            && request["prior"] == user["witnessed"]["checkpoint"],
    )?;
    let who = authority(&request["target"])?;
    let intent = request_intent(request, &who)?;
    verify_set(&who, &intent, &body["proofs"])?;
    Ok(request)
}
fn request_intent(ticket: &V, who: &Resolved) -> Result<Intent> {
    request(
        ticket,
        who,
        "bind",
        &hash(&json!([
            "zweb.wallet.bind/1",
            ticket["prior"],
            who.checkpoint,
            who.network
        ])),
    )
}
pub(super) fn options(db: &V, r: &Request, ticket: &mut V, user: &V) -> Result<()> {
    ticket["issued"] = json!(seconds());
    ticket["prior"] = user["witnessed"]["checkpoint"].clone();
    if user["witnessed"].is_null() {
        if required() {
            check(
                ticket["kind"] == "approve" && r.input["bindingRequest"].is_object(),
                403,
                "Bind a witnessed authority in Wallet security before approving commands.",
            )?;
            let body = &r.input["bindingRequest"];
            ensure(bind_hash(body) == ticket["digest"])?;
            binding(db, r, body)?;
            ticket["enrollment"] = json!(true);
        }
        return Ok(());
    }
    let who = authority(&user["witnessed"])?;
    match text(&ticket["kind"]) {
        "approve" => {
            if let Some(body) = r.input.get("bindingRequest") {
                ensure(bind_hash(body) == ticket["digest"])?;
                let pending = binding(db, r, body)?;
                if pending["recovered"] == true {
                    // Only the digest of this exact, previously verified transition may
                    // use the replacement authority instead of the lost key.
                    ticket["replacement"] = pending["id"].clone();
                    return Ok(());
                }
            }
            ticket["witnessedIntent"] =
                wire(&request(ticket, &who, "approve", text(&ticket["digest"]))?)?;
        }
        "recover" => {
            ticket["witnessedIntent"] = json!("replacement-required");
            ticket["witnessed"] = summary(user);
        }
        _ => {}
    }
    Ok(())
}
fn replacement_authority(ticket: &V, user: &V, input: &V) -> Result<Resolved> {
    let who = authority(&user["witnessed"])?;
    ensure(ticket["prior"] == user["witnessed"]["checkpoint"])?;
    let Some(value) = input.get("recoveryHistory") else {
        return Ok(who);
    };
    let history: Vec<Event> = serde_json::from_value(value.clone()).map_err(failure)?;
    ensure(
        history
            .last()
            .is_some_and(|e| e.intent.purpose == "identity.recover"),
    )?;
    identity::advance(
        &history,
        &who.checkpoint.did,
        &who.network,
        Some(&who.checkpoint),
        seconds(),
    )
    .map_err(failure)
}
fn replacement(ticket: &V, who: &Resolved, input: &V) -> Result<Intent> {
    let command = hash(&json!([
        "zweb.wallet.replace/1",
        ticket["revision"],
        input["response"],
        input["assertion"],
        input["signature"]
    ]));
    request(ticket, who, "recover", &command)
}
pub(super) fn validate(db: &mut V, r: &Request, ticket: &V) -> Result<()> {
    if !matches!(text(&ticket["kind"]), "approve" | "recover" | "add") {
        return Ok(());
    }
    let user = find(&db["auth"]["users"], "id", text(&ticket["userId"])).ok_or_else(denied)?;
    ensure(user["witnessed"]["checkpoint"] == ticket["prior"])?;
    if user["witnessed"].is_null() && required() {
        ensure(ticket["kind"] == "approve" && ticket["enrollment"] == true)?;
    }
    if user["witnessed"].is_null() || ticket["kind"] == "add" {
        return ensure(r.input.get("recoveryHistory").is_none());
    }
    if ticket["kind"] == "recover" {
        let who = replacement_authority(ticket, user, &r.input)?;
        verify_set(
            &who,
            &replacement(ticket, &who, &r.input)?,
            &r.input["witnessedProofs"],
        )?;
        let current = db["auth"]["users"]
            .as_array_mut()
            .ok_or_else(denied)?
            .iter_mut()
            .find(|u| u["id"] == ticket["userId"])
            .ok_or_else(denied)?;
        current["witnessed"] = json!(who);
        return Ok(());
    }
    let who = authority(&user["witnessed"])?;
    if !ticket["replacement"].is_null() {
        let t =
            find(&db["auth"]["requests"], "id", text(&ticket["replacement"])).ok_or_else(denied)?;
        return ensure(
            t["kind"] == "witnessed"
                && t["session"] == ticket["session"]
                && t["recovered"] == true
                && active(t),
        );
    }
    let expected = request(ticket, &who, "approve", text(&ticket["digest"]))?;
    verify_set(&who, &expected, &r.input["witnessedProofs"])
}
pub(super) fn handle(r: &Request, action: &str) -> Result<V> {
    if action == "witnessed/recovery-intent" {
        let db = r.store.read()?;
        let t =
            find(&db["auth"]["requests"], "id", text(&r.input["requestId"])).ok_or_else(denied)?;
        ensure(t["kind"] == "recover" && t["origin"] == r.origin && active(t))?;
        let user = find(&db["auth"]["users"], "id", text(&t["userId"])).ok_or_else(denied)?;
        let who = replacement_authority(t, user, &r.input)?;
        return Ok(json!({"intent":wire(&replacement(t,&who,&r.input)?)?}));
    }
    if action == "witnessed/options" {
        let db = r.store.read()?;
        let user = member(&db, r)?;
        let uid = user["id"].clone();
        let prior = user["witnessed"]["checkpoint"].clone();
        let pin = if user["witnessed"].is_null() {
            None
        } else {
            let old = authority(&user["witnessed"])?;
            ensure(old.network == r.input["network"])?;
            Some(old.checkpoint)
        };
        let history: Vec<Event> =
            serde_json::from_value(r.input["history"].clone()).map_err(failure)?;
        let who = identity::verify(
            &history,
            text(&r.input["did"]),
            text(&r.input["network"]),
            pin.as_ref(),
            seconds(),
        )
        .map_err(failure)?;
        ensure(who.policy.is_some() && who.checkpoint.head == r.input["head"])?;
        let mut recovered = false;
        if let Some(p) = pin {
            ensure(who.checkpoint.epoch == p.epoch + 1)?;
            let last = &history.last().ok_or_else(denied)?.intent;
            last.validate(seconds()).map_err(failure)?;
            recovered = last.purpose == "identity.recover";
        }
        let t = json!({"id":token(32),"challenge":token(32),"kind":"witnessed","origin":r.origin,"userId":uid,
 "session":session_key(r),"issued":seconds(),"expires":millis()+300000,"target":who,"prior":prior,"recovered":recovered});
        let intent = wire(&request_intent(&t, &who)?)?;
        return r.store.update(|db| {
            clean(db);
            throttle(&mut db["auth"], &client_ip(r)?)?;
            let user = member(db, r)?;
            ensure(user["id"] == uid && user["witnessed"]["checkpoint"] == prior)?;
            db["auth"]["requests"]
                .as_array_mut()
                .ok_or_else(denied)?
                .retain(|v| v["kind"] != "witnessed" || v["userId"] != uid);
            push(&mut db["auth"]["requests"], t.clone());
            Ok(json!({"requestId":t["id"],"intent":intent}))
        });
    }
    ensure(action == "witnessed/verify")?;
    r.store.update(|db| {
        clean(db);
        let mut body = r.input.clone();
        body.as_object_mut()
            .ok_or_else(denied)?
            .remove("approvalId");
        let t = binding(db, r, &body)?.clone();
        consume_for(db, r, &bind_hash(&body), approval_id(r))?;
        let uid = &t["userId"];
        let session = session_key(r);
        let a = &mut db["auth"];
        let user = a["users"]
            .as_array_mut()
            .ok_or_else(denied)?
            .iter_mut()
            .find(|u| u["id"] == *uid)
            .ok_or_else(denied)?;
        user["witnessed"] = t["target"].clone();
        let result = user_view(user);
        let keep = find(&a["sessions"], "hash", &session)
            .ok_or_else(denied)?
            .clone();
        revoke_user(a, uid);
        push(&mut a["sessions"], keep);
        revoke_grants(db, uid);
        Ok(json!({"user":result}))
    })
}
pub(super) fn revoke_grants(db: &mut V, id: &V) {
    if let Some(row) = db["leases"].get_mut(text(id)) {
        if row.is_object() {
            row["grant"] = V::Null;
        }
    }
}
