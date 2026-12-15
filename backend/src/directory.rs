//! Signed DWN locations, independently publishable by the DID controller.
//! Public mirrors and private authority logs must never share a serializer.
//! A public read cannot mutate the mirror or advertise a lookup on its behalf.
use crate::{common::*, network::Network};
use zweb_discovery::services;

const PUBLISH: &str = "/api/edge/directory/publish";
const RESOLVE: &str = "/api/edge/directory/resolve";
const MAX_PINS: usize = 4096;

// Slow remote lookups must not exhaust the publication queue.
static WRITERS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
static READERS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(8);

fn verify(publication: &V, did: &str) -> Result<()> {
    require(
        publication["bundle"]["did"] == did,
        "Service publication belongs to another DID.",
    )?;
    // The independent discovery verifier checks exact shapes, the solo
    // log, the signature under the last controller, and absolute expiry.
    services::verify(publication).map_err(|_| err(422, "Invalid or expired service publication."))
}

fn current(row: &V, now: i64) -> bool {
    num(&row["publication"]["descriptor"]["body"]["expires"]) > now
}

// The same service can already mirror a public solo rotation. Consult only
// published histories. Private workspace data must not influence public replies.
fn follows_public_history(db: &V, publication: &V) -> bool {
    let bundle = &publication["bundle"];
    let events = arr(&bundle["events"]);
    arr(&db["portable"])
        .iter()
        .filter(|r| r["published"] == true && r["bundle"]["did"] == bundle["did"])
        .all(|r| {
            let prior = arr(&r["bundle"]["events"]);
            events.len() >= prior.len()
                && events.iter().zip(prior).all(|(a, b)| a["raw"] == b["raw"])
        })
}

// Discard expired payloads on the next publication but retain compact
// high-water marks. Expiration does not authorize rollback. Bound the pin
// table as well, since any DID can submit a signed publication.
fn checkpoint(publication: &V) -> V {
    let descriptor = &publication["descriptor"];
    let body = &descriptor["body"];
    json!({"head":body["head"], "length":arr(&publication["bundle"]["events"]).len(),
        "version":body["version"], "digest":hash(descriptor)})
}

fn extends_known(db: &V, did: &str, publication: &V) -> Result<()> {
    check(
        follows_public_history(db, publication),
        409,
        "Stale public controller history.",
    )?;
    let pin = &db["directoryPins"][did];
    if pin.is_null() {
        return Ok(());
    }
    let desc = &publication["descriptor"];
    let body = &desc["body"];
    let events = arr(&publication["bundle"]["events"]);
    let depth = num(&pin["length"]) as usize;
    let ok = if body["head"] == pin["head"] {
        (body["version"] == pin["version"] && hash(desc) == pin["digest"])
            || (body["version"] == num(&pin["version"]) + 1 && body["previous"] == pin["digest"])
    } else {
        // A solo rotation can start a new service epoch only when it proves
        // extension of the independently verified, previously pinned head.
        depth > 0
            && depth < events.len()
            && body["version"] == 1
            && body["previous"].is_null()
            && serde_json::from_str::<V>(text(&events[depth - 1]["raw"]))
                .is_ok_and(|event| event["d"] == pin["head"])
    };
    check(ok, 409, "Conflicting or stale service publication.")
}

fn install(db: &mut V, did: &str, publication: &V, size: u64) -> Result<bool> {
    let now = millis();
    require(
        num(&publication["descriptor"]["body"]["expires"]) > now,
        "Expired service publication.",
    )?;
    extends_known(db, did, publication)?;
    // Replaying a public descriptor cannot force repeated swarm refreshes.
    if db["publicDirectory"][did]["publication"] == *publication {
        return Ok(false);
    }
    check(
        !db["directoryPins"][did].is_null()
            || db["directoryPins"]
                .as_object()
                .is_none_or(|p| p.len() < MAX_PINS),
        429,
        "Directory checkpoint limit reached.",
    )?;
    if let Some(rows) = db["publicDirectory"].as_object_mut() {
        rows.retain(|_, row| current(row, now));
    }
    let mut bytes = size;
    let mut count = 1;
    for (id, row) in db["publicDirectory"].as_object().into_iter().flatten() {
        if id != did {
            count += 1;
            bytes = bytes.saturating_add(row["bytes"].as_u64().unwrap_or(u64::MAX));
        }
    }
    check(
        count <= services::MAX_LOCAL && bytes <= services::MAX_LOCAL_BYTES as u64,
        429,
        "Directory is full.",
    )?;
    db["directoryPins"][did] = checkpoint(publication);
    db["publicDirectory"][did] = json!({"publication":publication,"bytes":size});
    Ok(true)
}

// Only explicitly public records at the transactionally verified checkpoint
// enter a swarm refresh. The transport verifies signatures independently.
pub(crate) fn publications(db: &V) -> Vec<V> {
    let now = millis();
    db["publicDirectory"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(did, row)| {
            let p = &row["publication"];
            current(row, now)
                && p["bundle"]["did"] == did.as_str()
                && follows_public_history(db, p)
                && db["directoryPins"][did.as_str()] == checkpoint(p)
        })
        .map(|(_, row)| row["publication"].clone())
        .collect()
}

fn resolve(r: &Request, node: Option<&Network>, did: &str) -> Result<V> {
    // A concurrent publication can advance the pin while waiting for the
    // network. Read the mirror after the lookup, never holding a DB lock.
    let remote = node.map(|n| n.services(did)).transpose()?.flatten();
    select(&r.store.read()?, did, remote)
}

fn select(db: &V, did: &str, remote: Option<V>) -> Result<V> {
    let row = &db["publicDirectory"][did];
    let local = current(row, millis()).then_some(&row["publication"]);
    let publication = match remote {
        Some(candidate) => {
            // In the small interval between an HTTP commit and the overlay
            // refresh, the swarm can still hold the direct predecessor.
            if let Some(latest) = local
                && candidate != *latest
                && services::extends(latest, &candidate).is_ok()
            {
                latest.clone()
            } else {
                candidate
            }
        }
        None => local
            .cloned()
            .ok_or_else(|| err(404, "No public service publication found."))?,
    };
    verify(&publication, did)?;
    extends_known(db, did, &publication)?;
    Ok(json!({"publication":publication}))
}

pub(crate) fn handle(r: &Request, node: Option<&Network>) -> Result<V> {
    let permits = if r.path == PUBLISH {
        &WRITERS
    } else {
        &READERS
    };
    let _permit = permits
        .try_acquire()
        .map_err(|_| err(429, "Directory busy."))?;
    require(
        r.input.as_object().is_some_and(|fields| fields.len() == 1),
        "Expected a single directory parameter.",
    )?;
    match r.path.as_str() {
        PUBLISH => {
            let publication = &r.input["publication"];
            let did = text(&publication["bundle"]["did"]);
            verify(publication, did)?;
            let size = canonical(publication).len() as u64;
            let changed = r.store.update(|db| install(db, did, publication, size))?;
            if changed && let Some(n) = node {
                n.refresh();
            }
            Ok(r.input.clone())
        }
        RESOLVE => {
            let did = text(&r.input["did"]);
            require(web5_identity::valid_did(did), "Expected a solo DID.")?;
            resolve(r, node, did)
        }
        _ => Err(err(404, "Unknown directory operation.")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(path: &Path) -> Request {
        Request {
            store: Store::open(path, "", "").unwrap(),
            data_dir: path.into(),
            path: PUBLISH.into(),
            input: V::Null,
            user: V::Null,
            origin: "https://other-client.example".into(),
            headers: Default::default(),
            ip: "127.0.0.1".into(),
            approval_id: String::new(),
            digest: String::new(),
            status: 200,
            response_headers: Default::default(),
        }
    }

    fn seed(key: &V) -> [u8; 32] {
        unb64(text(&key["priv"])).unwrap().try_into().unwrap()
    }

    fn inception(key: &V, successor: &V) -> V {
        web5_identity::create(
            &seed(key),
            &web5_identity::public(&seed(successor)).unwrap(),
        )
        .unwrap()
    }

    fn sign(bundle: &V, key: &V, body: &V) -> V {
        let signature = sign_ml_dsa(key, canonical(body).as_bytes()).unwrap();
        json!({"bundle":bundle,"descriptor":{"body":body,"signature":signature}})
    }

    fn first(bundle: &V, key: &V) -> V {
        let identity = web5_identity::verify(bundle).unwrap();
        sign(
            bundle,
            key,
            &json!({
                "profile":"zweb.wallet.services/1", "did":identity["did"], "head":identity["head"],
                "version":1, "previous":null, "expires":millis()+3_600_000,
                "services":[{"origin":"https://dwn.example", "pin":hash(&json!("provider"))}]
            }),
        )
    }

    fn publish(r: &mut Request, p: &V) -> Result<V> {
        r.path = PUBLISH.into();
        r.input = json!({"publication":p});
        handle(r, None)
    }

    fn lookup(r: &mut Request, did: &V) -> Result<V> {
        r.path = RESOLVE.into();
        r.input = json!({"did":did});
        handle(r, None)
    }

    #[test]
    fn public_capacity_is_bounded_and_expired_payloads_yield_their_space() {
        let key = gen_jwk();
        let bundle = inception(&key, &gen_jwk());
        let p = first(&bundle, &key);
        let did = text(&bundle["did"]);
        let size = canonical(&p).len() as u64;
        let mut db = json!({"publicDirectory":{"other":{"bytes":services::MAX_LOCAL_BYTES,
            "publication":{"descriptor":{"body":{"expires":millis()+3_600_000}}}}}});
        assert_eq!(install(&mut db, did, &p, size).unwrap_err().status, 429);
        assert!(db["directoryPins"][did].is_null());
        db["publicDirectory"]["other"]["publication"]["descriptor"]["body"]["expires"] = json!(0);
        assert!(install(&mut db, did, &p, size).unwrap());
        assert!(db["publicDirectory"]["other"].is_null());
        assert!(!install(&mut db, did, &p, size).unwrap());
        assert_eq!(publications(&db), vec![p]);
    }

    #[test]
    fn a_network_read_cannot_roll_back_or_republish_a_local_mirror() {
        let key = gen_jwk();
        let bundle = inception(&key, &gen_jwk());
        let did = text(&bundle["did"]);
        let p = first(&bundle, &key);
        let mut db = json!({});
        install(&mut db, did, &p, canonical(&p).len() as u64).unwrap();
        let mut body = p["descriptor"]["body"].clone();
        body["previous"] = json!(hash(&p["descriptor"]));
        body["version"] = json!(2);
        let fork = sign(&bundle, &key, &body);
        body["services"] = json!([]);
        let next = sign(&bundle, &key, &body);
        let latest = json!({"publication":next});
        assert_eq!(select(&db, did, Some(next.clone())).unwrap(), latest);
        assert_eq!(publications(&db), vec![p.clone()]);
        install(&mut db, did, &next, canonical(&next).len() as u64).unwrap();
        assert_eq!(select(&db, did, Some(p)).unwrap(), latest);
        assert_eq!(select(&db, did, Some(fork)).unwrap_err().status, 409);
        let alien = inception(&gen_jwk(), &gen_jwk());
        assert_eq!(
            select(&db, text(&alien["did"]), Some(next))
                .unwrap_err()
                .status,
            422
        );
    }

    #[test]
    fn only_public_solo_rotations_suppress_an_old_advertisement() {
        let key = gen_jwk();
        let next = gen_jwk();
        let bundle = inception(&key, &next);
        let did = text(&bundle["did"]);
        let rotated = web5_identity::rotate(
            &bundle,
            &seed(&next),
            &web5_identity::public(&[7; 32]).unwrap(),
        )
        .unwrap();
        let p = first(&bundle, &key);
        let size = canonical(&p).len() as u64;
        let mut db = json!({"portable":[{"published":false,"bundle":rotated}]});
        assert!(install(&mut db, did, &p, size).unwrap());
        assert_eq!(publications(&db), vec![p.clone()]);
        db["portable"][0]["published"] = json!(true);
        assert!(publications(&db).is_empty());
        assert_eq!(install(&mut db, did, &p, size).unwrap_err().status, 409);
        let superseding = first(&rotated, &next);
        assert!(
            install(
                &mut db,
                did,
                &superseding,
                canonical(&superseding).len() as u64
            )
            .unwrap()
        );
        assert_eq!(publications(&db), vec![superseding]);
    }

    #[test]
    fn only_explicitly_signed_public_fields_reach_the_mirror() {
        let dir = tempfile::tempdir().unwrap();
        let mut r = request(&dir.path().join("mirror"));
        let key = gen_jwk();
        let bundle = inception(&key, &gen_jwk());
        let publication = first(&bundle, &key);
        let did = &bundle["did"];
        let body = &publication["descriptor"]["body"];
        r.store.update(|db| {
            *db = json!({"edge":{"authority":{"bundle":bundle,"events":[{"devices":["private"]}]}}});
            Ok(())
        }).unwrap();
        assert!(publications(&r.store.read().unwrap()).is_empty());
        assert_eq!(lookup(&mut r, did).unwrap_err().status, 404);
        let mut extra = publication.clone();
        extra["events"] = json!([]);
        assert_eq!(publish(&mut r, &extra).unwrap_err().status, 422);
        for (field, value) in [
            ("devices", json!([])),
            ("expires", json!(millis() - 1)),
            (
                "services",
                json!([{"origin":"https://evil.example/path","pin":hash(&json!("k"))}]),
            ),
            ("head", json!("invalid")),
        ] {
            let mut changed = body.clone();
            changed[field] = value;
            let invalid = sign(&bundle, &key, &changed);
            assert_eq!(publish(&mut r, &invalid).unwrap_err().status, 422);
        }
        assert_eq!(
            publish(&mut r, &sign(&bundle, &gen_jwk(), body))
                .unwrap_err()
                .status,
            422
        );
        assert!(publications(&r.store.read().unwrap()).is_empty());
        let expected = json!({"publication":publication});
        assert_eq!(publish(&mut r, &publication).unwrap(), expected);
        assert_eq!(publish(&mut r, &publication).unwrap(), expected);
        assert_eq!(lookup(&mut r, did).unwrap(), expected);
        r.input["devices"] = json!([]);
        assert_eq!(handle(&r, None).unwrap_err().status, 422);
        assert_eq!(publications(&r.store.read().unwrap()), vec![publication]);
    }

    #[test]
    fn signed_withdrawals_and_rotations_pin_history_across_restart_and_pruning() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mirror");
        let mut r = request(&path);
        let key = gen_jwk();
        let next = gen_jwk();
        let bundle = inception(&key, &next);
        let did = &bundle["did"];
        let published = first(&bundle, &key);
        publish(&mut r, &published).unwrap();
        let mut withdrawn = published["descriptor"]["body"].clone();
        withdrawn["services"] = json!([]);
        assert_eq!(
            publish(&mut r, &sign(&bundle, &key, &withdrawn))
                .unwrap_err()
                .status,
            409
        );
        withdrawn["previous"] = json!(hash(&published["descriptor"]));
        withdrawn["version"] = json!(3);
        assert_eq!(
            publish(&mut r, &sign(&bundle, &key, &withdrawn))
                .unwrap_err()
                .status,
            409
        );
        withdrawn["version"] = json!(2);
        let update = sign(&bundle, &key, &withdrawn);
        publish(&mut r, &update).unwrap();
        drop(r);
        let mut r = request(&path);
        assert_eq!(lookup(&mut r, did).unwrap(), json!({"publication":update}));
        // Simulate an expired payload being removed without changing the pin.
        r.store
            .update(|db| {
                db["publicDirectory"] = json!({});
                Ok(())
            })
            .unwrap();
        assert_eq!(lookup(&mut r, did).unwrap_err().status, 404);
        assert_eq!(publish(&mut r, &published).unwrap_err().status, 409);
        let rotated = web5_identity::rotate(
            &bundle,
            &seed(&next),
            &web5_identity::public(&[7; 32]).unwrap(),
        )
        .unwrap();
        let fresh = first(&rotated, &next);
        let mut skipped = fresh["descriptor"]["body"].clone();
        skipped["version"] = json!(2);
        skipped["previous"] = json!(hash(&fresh["descriptor"]));
        assert_eq!(
            publish(&mut r, &sign(&rotated, &next, &skipped))
                .unwrap_err()
                .status,
            409
        );
        publish(&mut r, &fresh).unwrap();
        assert_eq!(publish(&mut r, &update).unwrap_err().status, 409);
        assert_eq!(lookup(&mut r, did).unwrap(), json!({"publication":fresh}));
    }
}
