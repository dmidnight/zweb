//! Optional storage for self-certifying, client-controlled identities.
//! A mirror is an untrusted transport. It never issues an identifier, holds
//! a controller secret or vouches for freshness outside its own snapshot.
use crate::common::*;

const LIST: &str = "/api/portable/list";
const SAVE: &str = "/api/portable/save";

fn challenge(r: &Request, state: &V) -> String {
    canonical(&json!([
        "zweb.solo.save/1",
        r.origin,
        r.user["id"],
        state["did"],
        state["head"],
        r.input["previous"],
        r.input["published"]
    ]))
}

fn verify_save(r: &Request) -> Result<V> {
    let input = &r.input;
    require(
        input.as_object().is_some_and(|m| m.len() == 4)
            && input["published"].is_boolean()
            && input.get("previous").is_some_and(|v| {
                v.is_null() || v.as_str().is_some_and(web5_identity::valid_digest)
            })
            && text(&input["proof"]).len() == web5_identity::SIGNATURE_CHARS,
        "Expected a signed portable identity update.",
    )?;
    let state = web5_identity::verify(&input["bundle"])
        .map_err(|_| err(422, "Invalid portable identity history."))?;
    let current = arr(&state["keys"])
        .last()
        .and_then(V::as_str)
        .ok_or_else(|| err(422, "Missing controller key."))?;
    check(
        web5_identity::verify_signature(
            current,
            challenge(r, &state).as_bytes(),
            text(&input["proof"]),
        ),
        403,
        "The active identity key must sign this wallet update.",
    )?;
    Ok(state)
}

fn view(record: &V) -> V {
    json!({"bundle":record["bundle"], "published":record["published"]})
}

fn save(db: &mut V, r: &Request, state: &V) -> Result<V> {
    let user = &r.user["id"];
    let did = &state["did"];
    let events = arr(&r.input["bundle"]["events"]);
    let mut prior = None;
    // Check every copy, including private copies and withdrawn publications.
    // A recovered controller may be using a new passkey account. A signature
    // from a retired key must never restore a stale mirror via a new account.
    for (i, record) in arr(&db["portable"]).iter().enumerate() {
        if record["bundle"]["did"] != *did {
            continue;
        }
        // Detached signatures may differ over identical event bodies.
        let known = arr(&record["bundle"]["events"]);
        check(
            events.len() >= known.len()
                && events.iter().zip(known).all(|(a, b)| a["raw"] == b["raw"]),
            409,
            "Identity history is stale or conflicts with a known event.",
        )?;
        if record["userId"] == *user {
            prior = Some(i);
        }
    }
    let previous = prior
        .map(|i| &db["portable"][i]["head"])
        .unwrap_or(&V::Null);
    check(
        previous == &r.input["previous"],
        409,
        "Wallet identity changed. Reload before saving.",
    )?;
    let approval = r.authorize(db)?;
    let record = json!({"userId":user,"bundle":r.input["bundle"],"head":state["head"],
        "published":r.input["published"],"proof":r.input["proof"],"approval":approval});
    // Exactly one mirror per DID. Never copy the new history back into a
    // different account, which may have been lost or compromised.
    if let Some(records) = db["portable"].as_array_mut() {
        for row in records
            .iter_mut()
            .filter(|row| row["bundle"]["did"] == *did)
        {
            row["published"] = json!(false);
        }
    }
    let mut record = record;
    if record["published"] == true
        && prior.is_some_and(|i| db["portable"][i]["discoverable"] == true)
    {
        record["discoverable"] = json!(true);
    }
    let out = view(&record);
    if let Some(i) = prior {
        db["portable"][i] = record;
    } else {
        push(&mut db["portable"], record);
    }
    Ok(out)
}

pub fn handle(r: &mut Request) -> Result<V> {
    match r.path.as_str() {
        LIST => {
            require(r.input == json!({}), "Expected an empty request.")?;
            let db = r.store.read()?;
            let user = r.check_user(&db)?;
            let items: Vec<V> = arr(&db["portable"])
                .iter()
                .filter(|row| row["userId"] == user["id"])
                .map(view)
                .collect();
            Ok(json!({"items":items}))
        }
        SAVE => {
            // Check approval on a snapshot before expensive signature checks.
            // Consume it in the same transaction as the final prefix check.
            r.authorize(&mut r.store.read()?)?;
            let state = verify_save(r)?;
            r.store.update(|db| save(db, r, &state))
        }
        _ => Err(err(404, "Unknown portable identity endpoint.")),
    }
}

pub fn public(store: &Store, aid: &str) -> Result<V> {
    check(web5_identity::valid_digest(aid), 404, "Unknown identity.")?;
    let did = format!("{}{aid}", web5_identity::PREFIX);
    // Only verified, strictly typed public event bundles are persisted by save.
    // Keep the wallet approval and account metadata out of this projection.
    let db = store.read()?;
    arr(&db["portable"])
        .iter()
        .find(|row| row["published"] == true && row["bundle"]["did"] == did)
        .map(|row| row["bundle"].clone())
        .ok_or_else(|| err(404, "Unknown identity."))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_dsa::{MlDsa65, Seed, Signature, Signer, SigningKey};

    fn key(n: u8) -> web5_identity::Public {
        web5_identity::public(&[n; 32]).unwrap()
    }

    fn request(store: Store, user: &str) -> Result<Request> {
        let cookie = token(32);
        let session = hex::encode(sha256(cookie.as_bytes()));
        let mut r = Request {
            path: LIST.into(),
            input: json!({}),
            user: json!({"id":user}),
            origin: "http://localhost:4180".into(),
            data_dir: Default::default(),
            store,
            headers: Default::default(),
            ip: "127.0.0.1".into(),
            approval_id: String::new(),
            digest: String::new(),
            status: 200,
            response_headers: Default::default(),
        };
        r.headers.insert("host", "localhost:4180".parse().unwrap());
        r.headers.insert(
            "cookie",
            format!("web5-local-4180={cookie}").parse().unwrap(),
        );
        r.store.update(|db| {
            push(
                &mut db["auth"]["sessions"],
                json!({"hash":session,"userId":user,"expires":millis()+120000,"profile":"zweb.device/1"}),
            );
            push(&mut db["auth"]["users"], json!({"id":user}));
            Ok(())
        })?;
        Ok(r)
    }

    fn prepare(r: &mut Request, bundle: &V, previous: &V, published: bool, signer: u8) {
        let state = web5_identity::verify(bundle).unwrap();
        r.path = SAVE.into();
        r.input = json!({"bundle":bundle,"previous":previous,"published":published});
        let key = SigningKey::from_seed(&Seed::from([signer; 32]));
        let proof: Signature<MlDsa65> = key.sign(challenge(r, &state).as_bytes());
        r.input["proof"] = json!(b64(&proof.encode()));
    }

    fn approve(r: &mut Request) -> Result<()> {
        r.digest = hash(&json!(["web5.command.v1", r.path, r.input]));
        r.approval_id = token(32);
        let cookie = r.header("cookie").split_once('=').unwrap().1;
        let session = hex::encode(sha256(cookie.as_bytes()));
        let receipt = crate::auth::tests::signed_approval(text(&r.user["id"]), &r.digest);
        r.store.update(|db| {
            push(
                &mut db["auth"]["approvals"],
                json!({"session":session,"expires":millis()+120000,
                "id":hex::encode(sha256(r.approval_id.as_bytes())),"proof":receipt}),
            );
            Ok(())
        })
    }

    fn list(r: &mut Request) -> Result<V> {
        r.path = LIST.into();
        r.input = json!({});
        Ok(handle(r)?["items"].take())
    }

    #[test]
    fn mirror_requires_active_control_consent_and_a_fresh_approval() -> Result<()> {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("wallet"), "", "")?;
        let mut r = request(store.clone(), &token(32))?;
        let mut other = request(store.clone(), &token(32))?;
        let bundle = web5_identity::create(&[1; 32], &key(2)).unwrap();
        let state = web5_identity::verify(&bundle).unwrap();
        let head = &state["head"];
        let aid = text(&bundle["did"])
            .strip_prefix(web5_identity::PREFIX)
            .unwrap();
        assert_eq!(list(&mut r)?, json!([]));
        prepare(&mut r, &bundle, &V::Null, false, 1);
        assert_eq!(handle(&mut r).unwrap_err().status, 403);
        approve(&mut r)?;
        assert_eq!(handle(&mut r)?, json!({"bundle":bundle,"published":false}));
        assert_eq!(handle(&mut r).unwrap_err().status, 403);
        assert_eq!(public(&store, aid).unwrap_err().status, 404);
        assert_eq!(list(&mut other)?, json!([]));

        prepare(&mut r, &bundle, head, false, 1);
        r.input["published"] = json!(true);
        approve(&mut r)?;
        assert_eq!(handle(&mut r).unwrap_err().status, 403);
        prepare(&mut r, &bundle, head, true, 1);
        other.path = SAVE.into();
        other.input = r.input.clone();
        approve(&mut other)?;
        assert_eq!(handle(&mut other).unwrap_err().status, 403);
        approve(&mut r)?;
        handle(&mut r)?;
        assert_eq!(public(&store, aid)?, bundle);

        let next = web5_identity::rotate(&bundle, &[2; 32], &key(3)).unwrap();
        prepare(&mut r, &next, head, true, 1);
        approve(&mut r)?;
        assert_eq!(handle(&mut r).unwrap_err().status, 403);
        prepare(&mut r, &next, &V::Null, true, 2);
        approve(&mut r)?;
        assert_eq!(handle(&mut r).unwrap_err().status, 409);
        prepare(&mut other, &next, &V::Null, false, 2);
        approve(&mut other)?;
        handle(&mut other)?;
        assert_eq!(public(&store, aid).unwrap_err().status, 404);
        assert_eq!(list(&mut r)?, json!([{"bundle":bundle,"published":false}]));
        prepare(&mut r, &bundle, head, true, 1);
        approve(&mut r)?;
        assert_eq!(handle(&mut r).unwrap_err().status, 409);
        let fork = web5_identity::rotate(&bundle, &[2; 32], &key(4)).unwrap();
        prepare(&mut r, &fork, head, true, 2);
        approve(&mut r)?;
        assert_eq!(handle(&mut r).unwrap_err().status, 409);
        assert_eq!(public(&store, aid).unwrap_err().status, 404);
        assert_eq!(
            list(&mut other)?,
            json!([{"bundle":next,"published":false}])
        );
        Ok(())
    }
}
