//! One authorization covers one ordered group of ciphertext IDs. Preparing the
//! immutable request does not access or reserve any storage. All mutable checks,
//! approval consumption and signed rows share the same Store::update transaction.
use super::*;
use serde::{
    Deserialize, Deserializer,
    de::{SeqAccess, Visitor},
};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

pub(crate) const BATCH_PATH: &str = "/api/dwn/batch";
pub(super) const MAX_ITEMS: usize = 256;
const MAX_BYTES: i64 = 32 * 1024 * 1024;

// The upload endpoint has a larger HTTP body budget than other commands.
// Reject foreign fields, nested JSON and duplicated keys before constructing
// a generic Value tree. The normal command authorization still runs after this.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Submission<'a> {
    #[serde(default, deserialize_with = "strings")]
    write: Option<Vec<V>>,
    #[serde(default, deserialize_with = "strings")]
    delete: Option<Vec<V>>,
    approval_id: Option<&'a str>,
}
pub(super) fn strings<'de, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Vec<V>>, D::Error> {
    struct Entries;
    impl<'de> Visitor<'de> for Entries {
        type Value = Option<Vec<V>>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("an array of storage strings")
        }
        fn visit_seq<A: SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut entries = Vec::new();
            while let Some(value) = seq.next_element::<&str>()? {
                if entries.len() == MAX_ITEMS {
                    return Err(serde::de::Error::custom("too many storage records"));
                }
                entries.push(V::String(value.to_owned()));
            }
            Ok(Some(entries))
        }
    }
    d.deserialize_seq(Entries)
}

pub(crate) fn decode_batch(bytes: &[u8]) -> Result<V> {
    // Serde's derived struct decoder also accepts positionally encoded arrays.
    require(
        bytes.trim_ascii_start().first() == Some(&b'{'),
        "Expected a storage action object.",
    )?;
    let wire: Submission<'_> = serde_json::from_slice(bytes)
        .map_err(|_| err(422, "Expected at most 256 ciphertexts or record IDs."))?;
    let (field, entries) = match (wire.write, wire.delete) {
        (Some(values), None) => ("write", values),
        (None, Some(values)) => ("delete", values),
        _ => return Err(err(422, "Specify exactly one storage action.")),
    };
    let mut input = json!({});
    input[field] = V::Array(entries);
    if let Some(approval) = wire.approval_id {
        require(approval.len() <= 128, "Invalid storage approval.")?;
        input["approvalId"] = json!(approval);
    }
    Ok(input)
}

// After removing approvalId the strict decoder guarantees a single key
// and an ordered list of strings. This is already canonical JSON, so hash
// the command incrementally without cloning several full upload buffers.
pub(crate) fn digest_batch(input: &V) -> Result<String> {
    let mut digest = Sha256::new();
    serde_json::to_writer(&mut digest, &("web5.command.v1", BATCH_PATH, input))
        .map_err(|_| err(500, "Cannot digest storage batch."))?;
    Ok(format!("sha256:{}", hex::encode(digest.finalize())))
}

fn index(rows: &[V]) -> HashMap<&str, &V> {
    rows.iter().map(|row| (text(&row["id"]), row)).collect()
}

// A read uses a single tenant snapshot. Check bounds before copying large
// ciphertexts. A missing, deleted or corrupt member fails the entire read.
pub(super) fn read_many(
    db: &V,
    user: &str,
    input: &V,
    mut fetch: impl FnMut(&V, &str) -> Result<V>,
) -> Result<V> {
    fields(input, &["ids"])?;
    let ids = arr(&input["ids"]);
    require(!ids.is_empty(), "Expected a non-empty list of record IDs.")?;
    check(ids.len() <= MAX_ITEMS, 413, "Too many storage records.")?;
    let current = index(records(db, user));
    let mut selected = Vec::with_capacity(ids.len());
    let mut seen = HashSet::with_capacity(ids.len());
    let mut total = 0;
    for value in ids {
        let id = object_id(value)?;
        require(seen.insert(id), "Repeated record in storage batch.")?;
        let row = current
            .get(id)
            .filter(|row| row["deleted"] != true)
            .ok_or_else(|| err(404, "Record not found."))?;
        let size = num(&row["bytes"]);
        check(
            (48..=MAX).contains(&size),
            503,
            "Invalid stored record size.",
        )?;
        total += size;
        check(total <= MAX_BYTES, 413, "Batch exceeds 32 MiB.")?;
        selected.push((row, id));
    }
    let items = selected
        .into_iter()
        .map(|(row, id)| fetch(row, id))
        .collect::<Result<Vec<_>>>()?;
    let mut output = json!({});
    output["items"] = V::Array(items);
    Ok(output)
}

#[derive(Debug)]
pub(super) struct Change<'a> {
    pub(super) id: String,
    pub(super) write: Option<(&'a str, i64)>,
}

pub(super) fn prepare(input: &V) -> Result<Vec<Change<'_>>> {
    let writing = input.get("write").is_some();
    let key = if writing { "write" } else { "delete" };
    fields(input, &[key])?;
    changes(&input[key], writing)
}

pub(super) fn changes(values: &V, writing: bool) -> Result<Vec<Change<'_>>> {
    let entries = arr(values);
    require(!entries.is_empty(), "Expected a non-empty storage batch.")?;
    check(entries.len() <= MAX_ITEMS, 413, "Too many storage records.")?;
    let mut total = 0;
    let mut seen = HashSet::with_capacity(entries.len());
    let mut group = Vec::with_capacity(entries.len());
    for item in entries {
        let change = if writing {
            let value = text(item);
            let (id, bytes) = ciphertext(value)?;
            total += bytes;
            check(total <= MAX_BYTES, 413, "Batch exceeds 32 MiB.")?;
            Change {
                id,
                write: Some((value, bytes)),
            }
        } else {
            Change {
                id: object_id(item)?.to_owned(),
                write: None,
            }
        };
        require(
            seen.insert(change.id.clone()),
            "Repeated record in storage batch.",
        )?;
        group.push(change);
    }
    Ok(group)
}

pub(super) fn apply(
    commit: &Commit<'_>,
    db: &mut V,
    group: Vec<Change<'_>>,
    approval: V,
) -> Result<V> {
    // Check the complete live tenant state before asking the signer for the
    // first receipt. Existing immutable writes retain their original receipts
    // on retries and consume neither capacity nor new history slots.
    let rows = records(db, commit.user);
    let current = index(rows);
    let mut count = 0;
    let mut bytes = 0;
    for change in &group {
        match (current.get(change.id.as_str()), change.write) {
            (Some(old), Some((_, size))) => check(
                old["deleted"] != true && old["bytes"] == size,
                409,
                "Record retired or size mismatch.",
            )?,
            (None, Some((_, size))) => {
                count += 1;
                bytes += size;
            }
            (None, None) => return Err(err(404, "Record not found.")),
            (Some(_), None) => {}
        }
    }
    if count > 0 {
        capacity(db, commit.user, bytes, commit.quota)?;
        check(
            inline_count(rows) + count <= MAX_IDS,
            409,
            "Storage record history limit reached.",
        )?;
    }
    let mut items = Vec::with_capacity(group.len());
    for change in group {
        items.push(commit.change(db, &change.id, change.write, approval.clone())?);
    }
    Ok(json!({"items": items}))
}

#[cfg(test)]
mod tests {
    use super::super::tests::signer;
    use super::*;

    #[test]
    fn group_commits_once_in_order_and_replays_without_consuming_more_quota() -> Result<()> {
        let signer = signer();
        let owner = Commit {
            user: "operator",
            origin: "https://test.invalid",
            signer: &signer,
            quota: None,
        };
        let mut db = json!({});
        let upload = json!({"write":[b64(&vec![1;MAX as usize]),b64(&[2;128])]});
        let saved = apply(
            &owner,
            &mut db,
            prepare(&upload)?,
            json!({"digest":"example"}),
        )?;
        assert_eq!(used(&db, owner.user), MAX + 128);
        let items = arr(&saved["items"]);
        assert_eq!(items.len(), 2);
        for (i, item) in items.iter().enumerate() {
            assert_eq!(item["seq"], i + 1);
            assert_eq!(item["prefix"], b64(&[1 + i as u8; 8]));
            let data = read(&db, owner.user, &json!({"id":item["id"]}))?;
            assert_eq!(data["ciphertext"], upload["write"][i]);
            assert_eq!(data["prefix"], item["prefix"]);
            assert_eq!(data["receipt"], item["receipt"]);
            assert_eq!(item["receipt"]["body"]["id"], item["id"]);
            assert_eq!(item["receipt"]["body"]["account"], owner.user);
            assert_eq!(item["receipt"]["publicKeyJwk"]["alg"], "ML-DSA-65");
            assert!(signature::verify(
                &signer.public,
                canonical(&item["receipt"]["body"]).as_bytes(),
                text(&item["receipt"]["signature"])
            ));
        }
        let expired = Commit {
            quota: Some(0),
            ..owner
        };
        assert_eq!(apply(&expired, &mut db, prepare(&upload)?, V::Null)?, saved);
        assert_eq!(head(&db, owner.user), 2);
        let delete = json!({"delete":[items[1]["id"],items[0]["id"]]});
        let query = json!({"ids":delete["delete"]});
        let retrieved = read(&db, owner.user, &query)?;
        for (i, item) in arr(&retrieved["items"]).iter().enumerate() {
            assert_eq!(item["id"], items[1 - i]["id"]);
            assert_eq!(item["receipt"], items[1 - i]["receipt"]);
            assert_eq!(item["ciphertext"], upload["write"][1 - i]);
        }
        assert_eq!(arr(&retrieved["items"]).len(), 2);
        assert_eq!(read(&db, "other", &query).unwrap_err().status, 404);
        let tombstones = apply(&expired, &mut db, prepare(&delete)?, V::Null)?;
        assert_eq!(read(&db, owner.user, &query).unwrap_err().status, 404);
        assert_eq!(used(&db, owner.user), 0);
        for (i, tomb) in arr(&tombstones["items"]).iter().enumerate() {
            assert_eq!(tomb["deleted"], true);
            assert_eq!(tomb["id"], delete["delete"][i]);
            assert_eq!(tomb["seq"], i + 3);
            assert!(tomb.get("prefix").is_none());
        }
        assert_eq!(
            apply(&expired, &mut db, prepare(&delete)?, V::Null)?,
            tombstones
        );
        assert_eq!(
            apply(&owner, &mut db, prepare(&upload)?, V::Null)
                .unwrap_err()
                .status,
            409
        );
        assert_eq!(head(&db, owner.user), 4);
        Ok(())
    }

    #[test]
    fn quota_and_cross_tenant_failures_leave_every_record_unchanged() -> Result<()> {
        let signer = signer();
        let first = Commit {
            user: "first",
            origin: "https://test.invalid",
            signer: &signer,
            quota: Some(100),
        };
        let second = Commit {
            user: "other",
            ..first
        };
        let mut db = json!({});
        let a = b64(&[1; 80]);
        let b = b64(&[2; 80]);
        let both = json!({"write":[a,b]});
        assert_eq!(
            apply(&first, &mut db, prepare(&both)?, V::Null)
                .unwrap_err()
                .status,
            413
        );
        assert_eq!(db, json!({}));
        apply(&first, &mut db, prepare(&json!({"write":[a]}))?, V::Null)?;
        apply(&second, &mut db, prepare(&json!({"write":[b]}))?, V::Null)?;
        let before = db.clone();
        let delete = json!({"delete":[ciphertext(&a)?.0,ciphertext(&b)?.0]});
        assert_eq!(
            apply(&first, &mut db, prepare(&delete)?, V::Null)
                .unwrap_err()
                .status,
            404
        );
        assert_eq!(db, before);
        let query = json!({"ids":delete["delete"]});
        assert_eq!(read(&db, first.user, &query).unwrap_err().status, 404);
        let mut full = json!({});
        full["dwn"][first.user]["records"] = V::Array(vec![V::Null; MAX_IDS - 1]);
        let owner = Commit {
            quota: None,
            ..first
        };
        assert_eq!(
            apply(&owner, &mut full, prepare(&both)?, V::Null)
                .unwrap_err()
                .status,
            409
        );
        assert_eq!(records(&full, owner.user).len(), MAX_IDS - 1);
        assert_eq!(head(&full, owner.user), 0);
        Ok(())
    }

    #[test]
    fn read_requires_distinct_bounded_ids_and_intact_ciphertexts() -> Result<()> {
        let mut db = json!({});
        let raw = b64(&[1; 80]);
        let id = ciphertext(&raw)?.0;
        db["dwn"]["owner"]["records"] = json!([{"id":id,"ciphertext":raw,"bytes":80}]);
        for bad in [
            json!({"ids":[]}),
            json!({"ids":"bad"}),
            json!({"ids":[id,id]}),
            json!({"ids":[id,"bad"]}),
            json!({"ids":[id],"id":id}),
            json!({"ids":[id],"account":"other"}),
        ] {
            assert_eq!(read(&db, "owner", &bad).unwrap_err().status, 422);
        }
        let many = json!({"ids":vec![&id;MAX_ITEMS+1]});
        assert_eq!(read(&db, "owner", &many).unwrap_err().status, 413);
        db["dwn"]["owner"]["records"][0]["ciphertext"] = json!(b64(&[2; 80]));
        let query = json!({"ids":[id]});
        assert_eq!(read(&db, "owner", &query).unwrap_err().status, 503);
        let ids: Vec<_> = (0..=MAX_BYTES / MAX)
            .map(|n| format!("sha256:{n:064x}"))
            .collect();
        db["dwn"]["owner"]["records"] =
            V::Array(ids.iter().map(|id| json!({"id":id,"bytes":MAX})).collect());
        let large = json!({"ids":ids});
        assert_eq!(read(&db, "owner", &large).unwrap_err().status, 413);
        Ok(())
    }

    #[test]
    fn restricted_http_decoder_preserves_the_signed_action() -> Result<()> {
        let input = json!({"write":[b64(&[1;80]),b64(&[2;80])],"approvalId":"test"});
        assert_eq!(decode_batch(input.to_string().as_bytes())?, input);
        for action in [
            json!({"write": input["write"]}),
            json!({"delete": [ciphertext(text(&input["write"][0]))?.0]}),
        ] {
            assert_eq!(
                digest_batch(&action)?,
                hash(&json!(["web5.command.v1", BATCH_PATH, action]))
            );
        }
        for bad in [
            r#"[["abc"]]"#,
            r#"{"write":[],"write":["abc"]}"#,
            r#"{"delete":[[null]]}"#,
            r#"{"delete":[],"write":[]}"#,
            r#"{"write":["abc"],"user":"other"}"#,
        ] {
            assert!(decode_batch(bad.as_bytes()).is_err());
        }
        let too_many = json!({"write":vec!["abc";MAX_ITEMS+1]});
        assert!(decode_batch(too_many.to_string().as_bytes()).is_err());
        Ok(())
    }

    #[test]
    fn strict_batch_shape_and_bounds() -> Result<()> {
        let a = b64(&[42; 80]);
        let id = ciphertext(&a)?.0;
        for bad in [
            json!({}),
            json!({"write":[]}),
            json!({"delete":"bad"}),
            json!({"write":[a],"account":"other"}),
            json!({"write":[a],"delete":[id]}),
            json!({"write":[a,a]}),
            json!({"delete":[id,id]}),
            json!({"write":[a,null]}),
            json!({"delete":[id,"invalid"]}),
        ] {
            assert_eq!(prepare(&bad).unwrap_err().status, 422);
        }
        assert_eq!(
            prepare(&json!({"write":vec![a;MAX_ITEMS+1]}))
                .unwrap_err()
                .status,
            413
        );
        assert_eq!(
            prepare(&json!({"write":[b64(&vec![3;MAX as usize+1])]}))
                .unwrap_err()
                .status,
            413
        );
        let entries: Vec<_> = (0..MAX_ITEMS).map(|n| b64(&[n as u8; 48])).collect();
        assert_eq!(prepare(&json!({"write":entries}))?.len(), MAX_ITEMS);
        Ok(())
    }

    #[test]
    fn aggregate_limit_counts_decoded_bytes() {
        let mut input = json!({});
        let mut values: Vec<_> = (0..MAX_BYTES / MAX)
            .map(|n| V::String(b64(&vec![n as u8; MAX as usize])))
            .collect();
        values.push(V::String(b64(&[255; 48])));
        input["write"] = V::Array(values);
        let error = prepare(&input).unwrap_err();
        assert_eq!(error.status, 413);
        assert_eq!(error.message, "Batch exceeds 32 MiB.");
    }
}
