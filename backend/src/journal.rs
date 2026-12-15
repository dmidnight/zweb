//! Serialize each realm's command admission separately from signer and witness
//! I/O. The stored reservation burns the exact approval before dispatch. A
//! witnessed proposal cannot be replaced by a conflicting retry after a crash.
use crate::{common::*, custody, kernel, witness};

const LEASE_MS: i64 = 90_000;
const LOCAL: &str = "organization-journal-ml-dsa-65";

fn book<'a>(db: &'a V, realm: &str) -> &'a V {
    find(&db["organizations"], "realm", realm).unwrap_or(&V::Null)
}
fn lease<'a>(db: &'a V, realm: &str) -> &'a V {
    find(&db["journalPending"], "realm", realm).unwrap_or(&V::Null)
}
fn remove(db: &mut V, realm: &str) {
    if let Some(rows) = db["journalPending"].as_array_mut() {
        rows.retain(|r| text(&r["realm"]) != realm);
    }
}
fn signer(store: &Store, prior: &V) -> Result<V> {
    let old = &prior["keyHistory"];
    if !custody::enabled() {
        check(old.is_null(), 503, "Independent custody required.")?;
        let secret = store.read_key(LOCAL)?;
        return Ok(json!({"publicKey":signing_public_jwk(&secret)?,"privateKey":secret}));
    }
    let mut keys = arr(&custody::history("journal")?).to_vec();
    check(!keys.is_empty(), 503, "Missing signer history.")?;
    if !old.is_null() {
        let previous = arr(old);
        check(!previous.is_empty(), 409, "Missing previous signer.")?;
        if previous[0]["kid"] != keys[0]["kid"] {
            // A previous local-to-custody migration includes one additional
            // root and its signed bridge into the external certificate chain.
            check(
                previous.len() >= 2 && previous[1]["kid"] == keys[0]["kid"],
                409,
                "Wrong signer history.",
            )?;
            keys[0] = previous[1].clone();
            keys.insert(0, previous[0].clone());
        }
        check(keys.starts_with(previous), 409, "Signer continuity broken.")?;
    } else if !prior.is_null() {
        check(
            std::env::var("WEB5_MIGRATE_JOURNAL").as_deref() == Ok("1"),
            503,
            "Explicit local signing migration required.",
        )?;
        let secret = store.read_key(LOCAL)?;
        let public = signing_public_jwk(&secret)?;
        check(
            public == prior["publicKey"],
            503,
            "Missing local journal signer.",
        )?;
        let kid = hash(&public);
        let body = json!({"type":"web5.rotate.v1","purpose":"journal","previousKid":kid,
            "kid":keys[0]["kid"],"publicKey":keys[0]["publicKey"]});
        let signature = sign_ml_dsa(&secret, canonical(&body).as_bytes())?;
        keys[0]["transition"] = json!({"body":body,"signature":signature});
        keys.insert(0, json!({"kid":kid,"publicKey":public}));
    }
    Ok(json!({"publicKey":keys[0]["publicKey"],"history":keys,"kid":keys[keys.len()-1]["kid"]}))
}

fn complete(key: &V, next: &mut V) -> Result<()> {
    if !key["history"].is_null() {
        let sign =
            |v: &V| custody::sign_bytes("journal", canonical(v).as_bytes(), text(&key["kid"]));
        let count = arr(&next["events"]).len();
        check(count > 0, 409, "Missing journal entry.")?;
        next["events"][count - 1]["signature"] =
            V::String(sign(&next["events"][count - 1]["body"])?);
        let summary = json!({"profile":next["profile"],"realm":next["realm"],"head":next["head"],"count":count});
        next["seal"] = V::String(sign(&summary)?);
    }
    kernel::verify(next, &hash(&key["publicKey"]), "")
        .map_err(|_| err(503, "Journal signature check failed."))
}

fn owns(db: &V, row: &V) -> bool {
    let realm = text(&row["realm"]);
    lease(db, realm)["id"] == row["id"] && book(db, realm)["head"] == row["head"]
}
fn publish(store: &Store, row: &V, next: V) -> Result<V> {
    let realm = text(&row["realm"]);
    store.update(|db| {
        let previous = book(db, realm);
        if !previous.is_null() && previous["head"] == next["head"] {
            return Ok(previous.clone());
        }
        check(owns(db, row), 409, "Stale journal commit.")?;
        if let Some(i) = arr(&db["organizations"])
            .iter()
            .position(|b| text(&b["realm"]) == realm)
        {
            db["organizations"][i] = next.clone();
        } else {
            push(&mut db["organizations"], next.clone());
        }
        remove(db, realm);
        Ok(next)
    })
}
fn promote(store: &Store, row: &V) -> Result<V> {
    let mut next = row["book"].clone();
    let receipt = witness::witness_next(&next)?;
    check(
        !receipt.is_null(),
        503,
        "A staged write requires its witness.",
    )?;
    next["witness"] = receipt;
    publish(store, row, next)
}
fn available(db: &V, realm: &str, now: i64) -> Result<()> {
    let busy = lease(db, realm);
    check(
        busy.is_null() || (busy["book"].is_null() && num(&busy["until"]) <= now),
        409,
        "Another journal write is pending.",
    )
}
fn previous_head(next: &V) -> Result<&V> {
    arr(&next["events"])
        .last()
        .map(|entry| &entry["body"]["previous"])
        .ok_or_else(|| err(409, "Missing journal entry."))
}

pub fn update(
    r: &Request,
    realm: &str,
    prepare: impl FnOnce(&mut V, &V, &V) -> Result<V>,
) -> Result<V> {
    update_store(&r.store, realm, prepare)
}

pub(crate) fn update_store(
    store: &Store,
    realm: &str,
    prepare: impl FnOnce(&mut V, &V, &V) -> Result<V>,
) -> Result<V> {
    require(!realm.is_empty(), "Missing workspace identifier.")?;
    let snapshot = store.read()?;
    let old = lease(&snapshot, realm);
    // Do not let a contending request publish the active winner's staged
    // write. Expired sealed proposals can only complete their original bytes.
    check(
        old.is_null() || num(&old["until"]) <= millis(),
        409,
        "Another journal write is pending.",
    )?;
    if !old["book"].is_null() {
        promote(store, old)?;
        return Err(err(
            409,
            "Previous witnessed write recovered. Refresh and retry.",
        ));
    }
    let prior = book(&snapshot, realm);
    if !prior.is_null() {
        witness::assert_prior(prior)?;
    }
    let key = signer(store, prior)?;
    let mut row = json!({"realm":realm,"id":uuid(),"head":prior["head"],"until":millis()+LEASE_MS});
    let (mut next, retry) = store.update(|db| {
        available(db, realm, millis())?;
        let previous = book(db, realm).clone();
        check(
            previous["head"] == row["head"],
            409,
            "Workspace changed. Refresh and review.",
        )?;
        let candidate = prepare(db, &previous, &key)?;
        check(
            text(&candidate["realm"]) == realm,
            409,
            "Invalid journal proposal.",
        )?;
        if !previous.is_null() && previous == candidate {
            return Ok((candidate, true));
        }
        check(
            previous_head(&candidate)? == &row["head"],
            409,
            "Invalid journal predecessor.",
        )?;
        remove(db, realm);
        push(&mut db["journalPending"], row.clone());
        Ok((candidate, false))
    })?;
    if retry {
        return Ok(next);
    }
    let mut staged = false;
    let result = (|| {
        complete(&key, &mut next)?;
        if !witness::enabled() {
            return publish(store, &row, next);
        }
        row["book"] = next;
        store.update(|db| {
            check(owns(db, &row), 409, "Journal lease expired.")?;
            let slot = db["journalPending"]
                .as_array_mut()
                .and_then(|rows| rows.iter_mut().find(|entry| entry["id"] == row["id"]))
                .ok_or_else(|| err(409, "Missing journal reservation."))?;
            *slot = row.clone();
            Ok(())
        })?;
        staged = true;
        promote(store, &row)
    })();
    if result.is_err() && !staged {
        store.update(|db| {
            let current = lease(db, realm);
            if current["id"] == row["id"] && current["book"].is_null() {
                remove(db, realm);
            }
            Ok(())
        })?;
    }
    result
}

/// Run before accepting requests. Never manufacture signatures for incomplete
/// pre-dispatch writes. A durable signed proposal can be retried verbatim.
pub fn recover(store: &Store) -> Result<()> {
    let db = store.read()?;
    for row in arr(&db["journalPending"]) {
        let proposed = &row["book"];
        if proposed.is_null() {
            continue;
        }
        check(
            owns(&db, row)
                && proposed["realm"] == row["realm"]
                && previous_head(proposed)? == &row["head"],
            409,
            "Pending journal mismatch.",
        )?;
        promote(store, row)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn committed_snapshot_replays_and_a_failed_seal_cannot_publish() {
        // Never contact deployment custody or witness endpoints in a unit test.
        if custody::enabled() || witness::enabled() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::open(&tmp.path().join("wallet"), "", &"11".repeat(32)).unwrap();
        store
            .update(|db| {
                *db = json!({});
                Ok(())
            })
            .unwrap();
        let realm = uuid();
        let owner = token(32);
        let digest =
            hash(&json!(["web5.command.v1","/api/org/create",{"name":"First organization"}]));
        let options = json!({"realm":realm,"name":"First organization","user":{"id":owner,"name":"Owner"},
            "proof":crate::auth::tests::signed_approval(&owner,&digest)});
        let first = update_store(&store, &realm, |_, previous, key| {
            assert!(previous.is_null());
            kernel::create(key, &options)
        })
        .unwrap();
        assert!(kernel::replay(&first).is_ok());
        let second_realm = uuid();
        let broken = update_store(&store, &second_realm, |db, _, key| {
            db["approvalConsumed"] = json!(true);
            let mut bad = kernel::create(key, &merge(&options, &json!({"realm":second_realm})))?;
            bad["seal"] = json!("malformed");
            Ok(bad)
        });
        assert!(broken.is_err());
        let db = store.read().unwrap();
        assert_eq!(db["approvalConsumed"], true);
        assert!(lease(&db, &second_realm).is_null());
        assert_eq!(db["organizations"], json!([first]));
    }

    #[test]
    fn active_witness_stage_excludes_all_contenders_and_winner_publishes_once() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::open(&tmp.path().join("wallet"), "", &"22".repeat(32)).unwrap();
        let next = json!({"realm":"A","head":"new","events":[{"body":{"previous":"old"}}]});
        let row =
            json!({"id":"winner","realm":"A","head":"old","until":millis()+90_000,"book":next});
        store
            .update(|db| {
                *db = json!({"organizations":[{"realm":"A","head":"old"}],"journalPending":[row]});
                Ok(())
            })
            .unwrap();
        std::thread::scope(|scope| {
            for _ in 0..100 {
                let s = store.clone();
                scope.spawn(move || {
                    let result =
                        update_store(&s, "A", |_, _, _| panic!("contender consumed approval"));
                    assert_eq!(result.unwrap_err().status, 409);
                });
            }
        });
        assert_eq!(book(&store.read().unwrap(), "A")["head"], "old");
        let stale = merge(&row, &json!({"id":"other"}));
        assert_eq!(
            publish(&store, &stale, next.clone()).unwrap_err().status,
            409
        );
        assert_eq!(publish(&store, &row, next.clone()).unwrap(), next);
        assert_eq!(publish(&store, &row, next.clone()).unwrap(), next);
        let db = store.read().unwrap();
        assert!(arr(&db["journalPending"]).is_empty());
        assert_eq!(db["organizations"], json!([next]));
    }

    #[test]
    fn sealed_reserved_write_is_never_replaced_after_lease_expiry() {
        let mut db = json!({"journalPending":[{"id":"X","realm":"A","until":42}]});
        assert!(available(&db, "A", 41).is_err());
        assert!(available(&db, "A", 42).is_ok());
        db["journalPending"][0]["book"] = json!({"head":"one"});
        assert!(available(&db, "A", 43).is_err());
        assert!(available(&db, "B", 43).is_ok());
    }

    #[test]
    fn boot_rejects_a_pending_proposal_with_a_different_ancestor() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::open(&tmp.path().join("wallet"), "", &"44".repeat(32)).unwrap();
        store.update(|db|{
            *db=json!({"organizations":[{"realm":"A","head":"original"}],"journalPending":[
                {"id":"bad","realm":"A","head":"original","book":{"realm":"A","events":[{"body":{"previous":"other"}}]}}
            ]});
            Ok(())
        }).unwrap();
        assert_eq!(recover(&store).unwrap_err().status, 409);
        assert_eq!(book(&store.read().unwrap(), "A")["head"], "original");
    }
}
