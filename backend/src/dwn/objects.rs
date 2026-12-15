//! Resolve opaque references only after selecting committed rows within the
//! authenticated tenant's snapshot. Staged rows never enter these lookups.
use super::*;
use crate::storage::Objects;
use std::collections::{HashMap, HashSet};

fn stored_field(objects: &mut Objects<'_>, reference: &V, field: &str) -> Result<V> {
    objects
        .get(text(reference))?
        .as_object_mut()
        .and_then(|object| object.remove(field))
        .ok_or_else(|| err(503, "Malformed storage object."))
}

// The SQL object is authenticated under its random reference. Also bind the
// receipt to this snapshot row before returning anything to the requester.
fn receipt(row: &V, user: &str, objects: &mut Objects<'_>) -> Result<V> {
    let receipt = stored_field(objects, &row["receiptRef"], "receipt")?;
    let body = &receipt["body"];
    check(
        body["profile"] == "zweb.storage/1"
            && body["account"] == user
            && ["id", "bytes", "seq", "deleted", "createdAt"]
                .iter()
                .all(|&key| body[key] == row[key]),
        503,
        "Stored receipt does not match its record.",
    )?;
    Ok(receipt)
}

// list() and Commit::change() construct the same public view. An immutable
// retry can reference an existing external row. Resolve just the returned
// receipts, never copying their ciphertext or receipt into the snapshot.
fn receipts(db: &V, user: &str, items: &mut [V], objects: &mut Objects<'_>) -> Result<()> {
    let rows = records(db, user);
    for item in items {
        if item.get("receipt").is_some_and(V::is_null) {
            let row = rows
                .binary_search_by_key(&num(&item["seq"]), |row| num(&row["seq"]))
                .ok()
                .map(|i| &rows[i])
                .filter(|row| row["id"] == item["id"])
                .ok_or_else(|| err(503, "Missing storage receipt."))?;
            item["receipt"] = receipt(row, user, objects)?;
        }
    }
    Ok(())
}

pub(super) fn list_stored(
    db: &V,
    user: &str,
    input: &V,
    signer: &Signer,
    origin: &str,
    objects: &mut Objects<'_>,
) -> Result<V> {
    let mut output = list(db, user, input, signer, origin)?;
    if let Some(items) = output["items"].as_array_mut() {
        receipts(db, user, items, objects)?;
    }
    Ok(output)
}

pub(crate) fn read_stored(db: &V, user: &str, input: &V, objects: &mut Objects<'_>) -> Result<V> {
    let mut fetch = |row: &V, id: &str| {
        if row.get("blobRef").is_none() {
            return read_item(row, id);
        }
        let mut full = row.clone();
        full["receipt"] = receipt(row, user, objects)?;
        full["ciphertext"] = stored_field(objects, &row["blobRef"], "ciphertext")?;
        read_item(&full, id)
    };
    if input.get("ids").is_some() {
        return batch::read_many(db, user, input, fetch);
    }
    fields(input, &["id"])?;
    let id = object_id(&input["id"])?;
    let row = find(&db["dwn"][user]["records"], "id", id)
        .filter(|row| row["deleted"] != true)
        .ok_or_else(|| err(404, "Record not found."))?;
    fetch(row, id)
}

// Existing signed commands can delete externally stored objects. Only remove
// references replaced by a successful mutation, in the same SQL transaction.
// Grant, revoke and immutable replay leave all live objects in place.
pub(super) fn mutate(
    db: &mut V,
    user: &str,
    objects: &mut Objects<'_>,
    input: &V,
    f: impl FnOnce(&mut V) -> Result<V>,
) -> Result<V> {
    let targets: HashSet<_> = arr(&input["delete"])
        .iter()
        .chain(input.get("id"))
        .filter_map(V::as_str)
        .collect();
    let mut previous = HashMap::new();
    let before = head(db, user);
    if !targets.is_empty() {
        for row in records(db, user) {
            let id = text(&row["id"]);
            if row.get("blobRef").is_some() && targets.contains(id) {
                previous.insert(
                    id.to_owned(),
                    ["blobRef", "receiptRef"].map(|key| text(&row[key]).to_owned()),
                );
            }
        }
    }
    let mut output = f(db)?;
    let items = if let Some(items) = output.get_mut("items").and_then(V::as_array_mut) {
        items.as_mut_slice()
    } else {
        std::slice::from_mut(&mut output)
    };
    receipts(db, user, items, objects)?;
    if !previous.is_empty() {
        // A small deletion batch may target transfer rows. Keep those
        // tombstones external too, without using up inline history slots.
        let rows = db["dwn"][user]["records"]
            .as_array_mut()
            .ok_or_else(|| err(503, "Missing storage records."))?;
        for row in rows
            .iter_mut()
            .rev()
            .take_while(|row| num(&row["seq"]) > before)
        {
            if row["deleted"] == true
                && let Some(refs) = previous.remove(text(&row["id"]))
            {
                let fields = row.as_object_mut().unwrap();
                let receipt = fields
                    .remove("receipt")
                    .ok_or_else(|| err(503, "Missing deletion receipt."))?;
                let approval = fields.remove("approval");
                let reference = objects.put(&json!({"receipt":receipt,"approval":approval}))?;
                fields.insert("receiptRef".into(), json!(reference));
                for reference in refs {
                    objects.remove(&reference)?;
                }
            }
        }
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::super::tests::signer;
    use super::*;

    fn tenant(signer: &Signer) -> Commit<'_> {
        Commit {
            user: "owner",
            origin: "https://example.invalid",
            signer,
            quota: None,
        }
    }

    // Take a signed inline row and store its receipt and ciphertext as
    // independent objects. A deletion marker needs only the receipt.
    fn offload(row: &mut V, objects: &mut Objects<'_>) -> Result<()> {
        let projection = view(row);
        let fields = row.as_object_mut().unwrap();
        let receipt = fields.remove("receipt").unwrap();
        fields.insert(
            "receiptRef".into(),
            json!(objects.put(&json!({ "receipt":receipt }))?),
        );
        if let Some(ciphertext) = fields.remove("ciphertext") {
            fields.insert(
                "blobRef".into(),
                json!(objects.put(&json!({ "ciphertext":ciphertext }))?),
            );
            fields.insert("prefix".into(), projection["prefix"].clone());
        }
        Ok(())
    }

    #[test]
    fn pages_and_reads_resolve_only_committed_records_and_bind_each_digest() -> Result<()> {
        let temp = tempfile::tempdir().unwrap();
        let store = Store::open(&temp.path().join("data"), "", "")?;
        let key = signer();
        let owner = tenant(&key);
        let uid = owner.user;
        let a = b64(&[42; 80]);
        let b = b64(&[43; 80]);
        let id_a = ciphertext(&a)?.0;
        let id_b = ciphertext(&b)?.0;
        let (first, second) = store.dwn_tx(true, |db, objects| {
            let first = owner.change(db, &id_a, Some((&a, 80)), V::Null)?;
            let second = owner.change(db, &id_b, Some((&b, 80)), V::Null)?;
            offload(&mut db["dwn"][uid]["records"][1], objects)?;
            Ok((first, second))
        })?;
        store.dwn_tx(false, |db, objects| {
            let staged = json!({"id":ciphertext(&b64(&[44;80]))?.0,"seq":3,"blobRef":token(32)});
            db["dwn"][uid]["uploads"] = json!([{"rows":[staged]}]);
            let start = list_stored(db, uid, &json!({"limit":1}), &key, owner.origin, objects)?;
            assert_eq!(start["items"], json!([first]));
            assert_eq!(start["more"], true);
            let end = list_stored(db, uid, &json!({"after":1}), &key, owner.origin, objects)?;
            assert_eq!(end["items"], json!([second]));
            assert_eq!(end["more"], false);
            assert_eq!(end["usedBytes"], 160);
            let staged_id = &db["dwn"][uid]["uploads"][0]["rows"][0]["id"];
            assert_eq!(
                read_stored(db, uid, &json!({"id":staged_id}), objects)
                    .unwrap_err()
                    .status,
                404
            );
            let query = json!({"ids":[id_b,id_a]});
            assert_eq!(
                read_stored(db, "other", &query, objects)
                    .unwrap_err()
                    .status,
                404
            );
            let got = read_stored(db, uid, &query, objects)?;
            assert_eq!(got["items"][0], merge(&second, &json!({"ciphertext":b})));
            assert_eq!(got["items"][1], merge(&first, &json!({"ciphertext":a})));
            assert_eq!(
                read_stored(db, uid, &json!({"id":id_b}), objects)?,
                got["items"][0]
            );

            // Swapping an authenticated reference into a different tenant
            // must still fail, even if the ciphertext ID is identical.
            db["dwn"]["other"] = db["dwn"][uid].clone();
            assert_eq!(
                read_stored(db, "other", &query, objects)
                    .unwrap_err()
                    .status,
                503
            );
            // Listing never opens ciphertext objects. Reads must open them.
            db["dwn"][uid]["records"][1]["blobRef"] = json!(token(32));
            assert_eq!(
                list_stored(db, uid, &json!({"after":1}), &key, owner.origin, objects)?,
                end
            );
            assert!(read_stored(db, uid, &query, objects).is_err());
            Ok(())
        })?;
        store
            .dwn_tx(true, |db, objects| {
                db["dwn"][uid]["records"][1]["blobRef"] =
                    json!(objects.put(&json!({"ciphertext":a}))?);
                let query = json!({"ids":[id_a,id_b]});
                read_stored(db, uid, &query, objects)
            })
            .expect_err("mismatched ciphertext must fail the whole read");
        Ok(())
    }

    #[test]
    fn retries_retain_receipts_and_deletes_remove_objects_in_the_same_transaction() -> Result<()> {
        let temp = tempfile::tempdir().unwrap();
        let store = Store::open(&temp.path().join("data"), "", "")?;
        let key = signer();
        let owner = tenant(&key);
        let uid = owner.user;
        let data = b64(&[7; 80]);
        let id = ciphertext(&data)?.0;
        let writes = json!({"write":[data]});
        let deletes = json!({"delete":[id]});
        let (saved, refs) = store.dwn_tx(true, |db, objects| {
            let saved = batch::apply(&owner, db, batch::prepare(&writes)?, V::Null)?;
            let row = &mut db["dwn"][uid]["records"][0];
            offload(row, objects)?;
            Ok((
                saved,
                ["blobRef", "receiptRef"].map(|key| text(&row[key]).to_owned()),
            ))
        })?;
        assert_eq!(refs.len(), 2);
        store.dwn_tx(true, |db, objects| {
            let before = db.clone();
            assert_eq!(
                mutate(db, uid, objects, &writes, |db| {
                    batch::apply(&owner, db, batch::prepare(&writes)?, V::Null)
                })?,
                saved
            );
            assert_eq!(
                mutate(db, uid, objects, &json!({"ciphertext":data}), |db| {
                    owner.change(db, &id, Some((&data, 80)), V::Null)
                })?,
                saved["items"][0]
            );
            mutate(db, uid, objects, &json!({"id":id}), |_| {
                Ok(json!({"revoked":true}))
            })?;
            assert_eq!(*db, before);
            Ok(())
        })?;
        let remove = |db: &mut V, objects: &mut Objects<'_>| {
            mutate(db, uid, objects, &deletes, |db| {
                batch::apply(&owner, db, batch::prepare(&deletes)?, V::Null)
            })
        };
        let rollback: Result<()> = store.dwn_tx(true, |db, objects| {
            remove(db, objects)?;
            Err(err(409, "transaction aborted"))
        });
        assert_eq!(rollback.unwrap_err().status, 409);
        let (tomb, receipt_ref) = store.dwn_tx(true, |db, objects| {
            for reference in &refs {
                assert!(objects.get(reference).is_ok());
            }
            let deleted = remove(db, objects)?;
            for reference in &refs {
                assert!(objects.get(reference).is_err());
            }
            assert_eq!(used(db, uid), 0);
            let row = &db["dwn"][uid]["records"][0];
            assert_eq!(inline_count(records(db, uid)), 0);
            assert!(row.get("receipt").is_none() && row.get("approval").is_none());
            assert!(row.get("blobRef").is_none());
            Ok((
                deleted["items"][0].clone(),
                text(&row["receiptRef"]).to_owned(),
            ))
        })?;
        store.dwn_tx(true, |db, objects| {
            let query = json!({"id":id});
            assert_eq!(
                read_stored(db, uid, &query, objects).unwrap_err().status,
                404
            );
            assert_eq!(
                mutate(db, uid, objects, &query, |db| owner.change(
                    db,
                    &id,
                    None,
                    V::Null
                ))?,
                tomb
            );
            assert_eq!(
                list_stored(db, uid, &json!({}), &key, owner.origin, objects)?["items"],
                json!([tomb])
            );
            assert!(objects.get(&receipt_ref).is_ok());
            Ok(())
        })
    }
}
