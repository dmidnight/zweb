//! Opt-in public witnessed histories. A controller binding, session, HTTP mirror or
//! prior publication alone never permits advertising a different head. The
//! encrypted account row and approval receipt stay on this service.
use super::*;
use serde::Deserialize;
use zweb_authority::{
    self as pq,
    discovery::{self, Advertisement, Publication, Resolver},
    identity::{self, Checkpoint, Event, Resolved},
};

const MAX_CONTACTS: usize = 1024;

fn seconds() -> u64 {
    (millis() / 1000) as u64
}
fn invalid(_: impl std::fmt::Display) -> Error {
    err(422, "Invalid witnessed discovery document")
}

fn bound(db: &V, uid: &str) -> Result<Resolved> {
    let binding = &find(&db["auth"]["users"], "id", uid)
        .ok_or_else(|| err(401, "Unknown account"))?["witnessed"];
    check(binding.is_object(), 409, "Bind a witnessed authority first.")?;
    serde_json::from_value(binding.clone()).map_err(invalid)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Share {
    history: Vec<Event>,
    advertisement: Advertisement,
}

fn packet(binding: &Resolved, input: &V, now: u64) -> Result<Publication> {
    let share: Share = serde_json::from_value(input.clone()).map_err(invalid)?;
    let pin = &binding.checkpoint;
    let tip = &share
        .history
        .last()
        .ok_or_else(|| invalid("missing history"))?
        .intent;
    check(
        tip.epoch == pin.epoch && identity::head(tip).map_err(invalid)? == pin.head,
        409,
        "Expected the bound authority head.",
    )?;
    discovery::publish(
        &pin.did,
        &binding.network,
        &share.history,
        Some(share.advertisement),
        now,
    )
    .map_err(invalid)
}

fn active(db: &V, uid: &str, row: &V, now: u64) -> bool {
    let ad = &row["share"]["advertisement"];
    ad["issued"].as_u64().is_some_and(|t| t <= now)
        && ad["expires"].as_u64().is_some_and(|t| t > now)
        && find(&db["auth"]["users"], "id", uid).is_some_and(|u| {
            u["witnessed"]["checkpoint"] == row["checkpoint"]
                && u["witnessed"]["network"] == row["network"]
        })
}

pub(super) fn publications(db: &V) -> Vec<Publication> {
    let now = seconds();
    db["witnessedPublic"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(uid, row)| active(db, uid, row, now))
        .filter_map(|(uid, row)| packet(&bound(db, uid).ok()?, &row["share"], now).ok())
        .collect()
}

fn publish(r: &Request, fields: &V, who: &Resolved, bytes: usize) -> Result<V> {
    let uid = text(&r.user["id"]);
    r.store.update(|db| {
        let proof = r.authorize(db)?;
        let now = seconds();
        check(
            bound(db, uid)? == *who
                && fields["advertisement"]["expires"]
                    .as_u64()
                    .is_some_and(|v| v > now),
            409,
            "Witnessed authority or advertisement changed.",
        )?;
        // Match the transport budget before committing a shared registry.
        let mut count = 1;
        let mut size = bytes;
        for (owner, row) in db["witnessedPublic"].as_object().into_iter().flatten() {
            if owner != uid && active(db, owner, row, now) {
                check(
                    row["checkpoint"]["did"] != who.checkpoint.did,
                    409,
                    "Identity is already advertised.",
                )?;
                count += 1;
                size = size.saturating_add(row["bytes"].as_u64().unwrap_or(u64::MAX) as usize);
            }
        }
        check(
            count <= 64 && size <= 16 * 1024 * 1024,
            409,
            "Witnessed publication limit reached.",
        )?;
        db["witnessedPublic"][uid] = json!({
            "share": fields, "checkpoint": who.checkpoint, "network": who.network,
            "approval": proof,"bytes": bytes
        });
        Ok(json!({"enabled": true, "checkpoint": who.checkpoint,
            "expires": fields["advertisement"]["expires"]}))
    })
}

fn withdraw(r: &Request, fields: &V) -> Result<V> {
    let uid = text(&r.user["id"]);
    r.store.update(|db| {
        r.authorize(db)?;
        let row = &db["witnessedPublic"][uid];
        check(
            row.is_object()
                && *fields
                    == json!({"did":row["checkpoint"]["did"],"head":row["checkpoint"]["head"]}),
            409,
            "Expected the published DID and head.",
        )?;
        if let Some(m) = db["witnessedPublic"].as_object_mut() {
            m.remove(uid);
        }
        Ok(json!({"enabled":false}))
    })
}

fn transport(node: Option<&Network>) -> Result<&Network> {
    node.ok_or_else(|| err(503, "Discovery is off"))
}

fn contact(input: &V) -> Result<String> {
    Resolver::new(text(&input["did"]), text(&input["network"]), None).map_err(invalid)?;
    pq::digest(&("zweb.directory/1", &input["did"], &input["network"])).map_err(invalid)
}

// A fresh client supplies null only on a cold lookup. Subsequent clients
// retain the checkpoint outside the operator's backup as a second rollback
// boundary. Do not silently take an unpinned path on a mismatch.
fn resolve(r: &Request, db: V, fetch: impl FnOnce(&Resolver) -> Result<Vec<Vec<u8>>>) -> Result<V> {
    let uid = text(&r.user["id"]);
    let id = contact(&r.input)?;
    let prior = db["witnessedPins"][uid][&id].clone();
    check(
        prior["quarantined"] != true,
        409,
        "Conflicting witnessed histories. Resolution suspended.",
    )?;
    let supplied = r.input.get("pin").ok_or_else(|| {
        err(
            422,
            "Specify a trusted checkpoint or explicit null for a cold lookup.",
        )
    })?;
    let external: Option<Checkpoint> = serde_json::from_value(supplied.clone()).map_err(invalid)?;
    let retained: Option<Checkpoint> =
        serde_json::from_value(prior["pin"].clone()).map_err(invalid)?;
    // A restored service may be behind its client. In that case replay
    // through both anchors, never discard the service's retained checkpoint.
    if let Some(previous) = &retained {
        check(
            external
                .as_ref()
                .is_some_and(|p| p == previous || p.epoch > previous.epoch),
            409,
            "Expected the retained discovery checkpoint or its successor.",
        )?;
    }
    let did = text(&r.input["did"]);
    let network = text(&r.input["network"]);
    let mut resolver = Resolver::new(did, network, retained.clone()).map_err(invalid)?;
    let client = if external != retained {
        Some(Resolver::new(did, network, external.clone()).map_err(invalid)?)
    } else {
        None
    };
    // Resolving one's own public DID must also respect the separately enrolled
    // controller, even if this device has never queried the public overlay.
    let binding = &r.user["witnessed"];
    let own = if binding["did"] == did && binding["network"] == network {
        let own: Checkpoint =
            serde_json::from_value(omit(binding, &["threshold", "network"])).map_err(invalid)?;
        if external
            .as_ref()
            .is_some_and(|p| p.epoch == own.epoch && *p != own)
        {
            return Err(err(409, "Discovery pin conflicts with the wallet binding."));
        }
        (retained.as_ref() != Some(&own)).then_some(own)
    } else {
        None
    };
    // Remote providers exclude self. Add only the explicitly public packet
    // when this same node hosts the requested DID.
    let local = db["witnessedPublic"]
        .as_object()
        .into_iter()
        .flatten()
        .find(|(owner, row)| {
            row["checkpoint"]["did"] == did
                && row["network"] == network
                && active(&db, owner, row, seconds())
        })
        .map(|(owner, row)| packet(&bound(&db, owner)?, &row["share"], seconds()))
        .transpose()?;
    drop(db);
    let mut packets = fetch(&resolver)?;
    if let Some(item) = local {
        packets.sort_unstable();
        packets.dedup();
        if !packets.iter().any(|p| p == item.packet()) {
            packets.push(item.packet().to_vec());
        }
    }
    let now = seconds();
    let mut outcome = resolver.select_packet(now, &packets);
    let mut quarantine = resolver.quarantined();
    if let Some(cp) = own {
        let mut controller = Resolver::new(did, network, Some(cp)).map_err(invalid)?;
        let checked = controller.resolve_packets(now, &packets);
        quarantine |= controller.quarantined();
        if let Err(msg) = checked {
            outcome = Err(msg);
        }
    }
    if let Some(mut client) = client {
        // A client must never poison the shared journal by supplying an
        // arbitrary digest. Only independently verified local evidence sticks.
        if let Err(msg) = client.resolve_packets(now, &packets) {
            outcome = Err(msg);
        }
    }
    let next = json!({"pin":resolver.checkpoint(),"quarantined":quarantine});
    // A valid newer but expired head or a fork still changes the high-water
    // mark. Commit it even when we must withhold the resolution response.
    if outcome.is_ok() || next["quarantined"] == true || next["pin"] != prior["pin"] {
        r.store.update(|db| {
            check(
                r.check_user(db)?["witnessed"] == r.user["witnessed"],
                409,
                "Authority changed during discovery.",
            )?;
            let pins = &mut db["witnessedPins"][uid];
            check(
                pins[&id] == prior,
                409,
                "Concurrent discovery update. Reload the checkpoint.",
            )?;
            check(
                !prior.is_null() || pins.as_object().is_none_or(|m| m.len() < MAX_CONTACTS),
                409,
                "Discovery pin limit reached.",
            )?;
            pins[&id] = next;
            Ok(())
        })?;
    }
    let (state, index) = outcome.map_err(|msg| err(409, msg))?;
    // The response includes verifiable evidence. A relying party should
    // verify the original packet against its own pinned state.
    Ok(json!({"state":state,"packet":b64(&packets[index])}))
}

pub(super) fn request(node: Option<&Network>, r: &mut Request, db: V) -> Result<V> {
    let uid = text(&r.user["id"]);
    match r.path.as_str() {
        "/api/network/witnessed/options" => {
            transport(node)?;
            let now = seconds();
            let locator = discovery::locator(&bound(&db, uid)?, now, now + 600).map_err(invalid)?;
            Ok(
                json!({"intent":String::from_utf8(pq::canonical(&locator).map_err(invalid)?).map_err(invalid)?}),
            )
        }
        "/api/network/witnessed/status" => {
            let row = &db["witnessedPublic"][uid];
            // A live locator is eligible for serving. Only Kademlia server
            // nodes announce, and even those cannot infer remote reachability.
            Ok(json!({
                "enabled":row.is_object(),
                "active":node.is_some() && active(&db,uid,row,seconds()),
                "checkpoint":row["checkpoint"], "network":row["network"],
                "expires":row["share"]["advertisement"]["expires"]
            }))
        }
        "/api/network/witnessed/publish" | "/api/network/witnessed/withdraw" => {
            r.approval_id = text(&r.input["approvalId"]).to_owned();
            let fields = omit(&r.input, &["approvalId"]);
            r.digest = hash(&json!(["web5.command.v1", r.path, fields]));
            let out = if r.path.ends_with("/publish") {
                let n = transport(node)?;
                let _slot = n
                    .queries
                    .try_acquire()
                    .map_err(|_| err(429, "Busy publishing identities"))?;
                let who = bound(&db, uid)?;
                drop(db);
                let bytes = packet(&who, &fields, seconds())?.packet().len();
                publish(r, &fields, &who, bytes)?
            } else {
                drop(db);
                withdraw(r, &fields)?
            };
            if let Some(n) = node {
                n.refresh()
            }
            Ok(out)
        }
        "/api/network/witnessed/pin" => {
            let id = contact(&r.input)?;
            let saved = &db["witnessedPins"][uid][id];
            Ok(json!({"pin":saved["pin"],"quarantined":saved["quarantined"]==true}))
        }
        "/api/network/witnessed/resolve" => {
            let node = transport(node)?;
            let _slot = node
                .queries
                .try_acquire()
                .map_err(|_| err(429, "Busy resolving identities"))?;
            resolve(r, db, |resolver| {
                tokio::runtime::Handle::current()
                    .block_on(node.handle.witnessed_candidates(resolver))
                    .map_err(|_| err(503, "Witnessed lookup unavailable"))
            })
        }
        _ => Err(err(404, "Unknown witnessed discovery operation")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pq::{Authority, Intent, Quorum, generate, public, sign};

    fn fixture() -> (Resolved, V) {
        let keys: Vec<Authority> = (0..8).map(|_| generate().unwrap()).collect();
        let q = |a: &[Authority], threshold| Quorum {
            keys: a.iter().map(public).collect(),
            threshold,
        };
        let policy = identity::Policy {
            current: q(&keys[0..1], 1),
            recovery: q(&keys[1..3], 2),
            witnesses: q(&keys[3..7], 3),
            successor: identity::commitment(&q(&keys[7..8], 1)).unwrap(),
        };
        let at = seconds();
        let intent = Intent {
            network: "private".into(),
            purpose: "identity.incept".into(),
            profile: "zweb.intent/2".into(),
            epoch: 1,
            audience: identity::INCEPTION.into(),
            challenge: "33".repeat(32),
            operation: "44".repeat(32),
            issued: at,
            expires: at + 300,
            body: json!({"previous":"","policy":policy}),
        };
        let did = identity::did(&intent).unwrap();
        let history = [Event {
            proofs: keys[..6]
                .iter()
                .map(|k| sign(k, &intent).unwrap())
                .collect(),
            intent,
        }];
        let who = identity::verify(&history, &did, "private", None, at).unwrap();
        let locator = discovery::locator(&who, at, at + 300).unwrap();
        let ad = Advertisement {
            issued: at,
            expires: at + 300,
            proofs: vec![sign(&keys[0], &locator).unwrap()],
        };
        let fields = json!({"history":history,"advertisement":ad});
        (who, fields)
    }

    // The browser exercise tests live passkeys. This unit fixture starts at
    // the encrypted session and one-time approval boundary.
    fn session(dir: &Path, who: &Resolved) -> Request {
        let store = Store::open(dir, "", "").unwrap();
        let cookie = token(32);
        let session = hex::encode(sha256(cookie.as_bytes()));
        store
            .update(|db| {
                *db = json!({"auth":{"users":[{"id":"me","witnessed":who}],
              "sessions":[{"profile":"zweb.device/1","userId":"me","hash":session,"expires":millis()+300000}],
              "approvals":[]}});
                Ok(())
            })
            .unwrap();
        let mut r = Request {
            store,
            data_dir: dir.into(),
            path: String::new(),
            input: V::Null,
            user: V::Null,
            origin: "https://local.example".into(),
            headers: Default::default(),
            ip: "127.0.0.1".into(),
            approval_id: String::new(),
            digest: String::new(),
            status: 200,
            response_headers: Default::default(),
        };
        r.headers
            .insert("cookie", format!("__Host-web5={cookie}").parse().unwrap());
        r.user = auth::session(&r.store.read().unwrap(), &r);
        r
    }

    fn issue(r: &mut Request, path: &str, fields: &V) {
        r.path = format!("/api/network/witnessed/{path}");
        r.digest = hash(&json!(["web5.command.v1", r.path, fields]));
        r.approval_id = token(32);
        r.store.update(|db|{
            let proof=json!({"id":hex::encode(sha256(r.approval_id.as_bytes())),"session":db["auth"]["sessions"][0]["hash"],
                "authority":db["auth"]["users"][0]["witnessed"]["checkpoint"],
                "expires":millis()+30000,"proof":{"userId":"me","digest":r.digest}});
            push(&mut db["auth"]["approvals"],proof);
            Ok(())
        }).unwrap();
    }

    #[test]
    fn signed_opt_in_and_withdrawal_survive_an_encrypted_restart() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("realm");
        let (who, fields) = fixture();
        let mut r = session(&data, &who);
        let public = packet(&who, &fields, seconds()).unwrap();
        let len = public.packet().len();
        assert!(publications(&r.store.read().unwrap()).is_empty());
        assert!(publish(&r, &fields, &who, len).is_err());
        let mut altered = fields.clone();
        altered["advertisement"]["proofs"][0]["signature"] = json!("00");
        assert!(packet(&who, &altered, seconds()).is_err());
        assert!(packet(&who, &fields, seconds() + 301).is_err());
        let mut other = who.clone();
        other.checkpoint.head = "ef".repeat(48);
        assert!(packet(&other, &fields, seconds()).is_err());
        issue(&mut r, "publish", &fields);
        publish(&r, &fields, &who, len).unwrap();
        assert!(publish(&r, &fields, &who, len).is_err());
        r.store = Store::open(&data, "", "").unwrap();
        let mut db = r.store.read().unwrap();
        assert_eq!(publications(&db)[0].packet(), public.packet());
        r.input = json!({"network":who.network,"did":who.checkpoint.did,"pin":null});
        let local = resolve(&r, db.clone(), |_| Ok(vec![])).unwrap();
        assert_eq!(local["state"], json!(who));
        db["auth"]["users"][0]["witnessed"] = json!(other);
        assert!(publications(&db).is_empty());
        let fields = json!({"did":who.checkpoint.did,"head":who.checkpoint.head});
        issue(&mut r, "withdraw", &fields);
        assert!(withdraw(&r, &json!({"did":who.checkpoint.did,"head":"other"})).is_err());
        withdraw(&r, &fields).unwrap();
        assert!(publications(&r.store.read().unwrap()).is_empty());
        r.input["pin"] = json!(who.checkpoint);
        assert!(resolve(&r, r.store.read().unwrap(), |_| Ok(vec![])).is_err());
    }

    #[test]
    fn caller_and_restarted_service_must_both_agree_on_checkpoint() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("realm");
        let (who, fields) = fixture();
        let public = packet(&who, &fields, seconds()).unwrap();
        let mut r = session(&data, &who);
        r.input = json!({"network":who.network,"did":who.checkpoint.did,"pin":null});
        let retrieve = |r: &Request| {
            resolve(r, r.store.read().unwrap(), |_| {
                Ok(vec![vec![1], public.packet().to_vec()])
            })
        };
        let first = retrieve(&r).unwrap();
        assert_eq!(first["state"], json!(who));
        assert_eq!(unb64(text(&first["packet"])).unwrap(), public.packet());
        r.store = Store::open(&data, "", "").unwrap();
        assert!(retrieve(&r).is_err());
        r.input["pin"] = json!(who.checkpoint);
        assert_eq!(retrieve(&r).unwrap(), first);
        r.input["pin"]["head"] = json!("ff".repeat(48));
        assert!(retrieve(&r).is_err());
        assert!(contact(&json!({"did":"did:zweb:solo:other","network":"private"})).is_err());
    }
}
