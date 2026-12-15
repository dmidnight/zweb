//! Tenant-scoped opaque ciphertext objects with signed commit receipts.
//! The public discovery cache is never consulted for data authorization.
use crate::{common::*, custody, lease};

mod batch;
pub(crate) mod edge;
mod objects;
mod transfer;
pub(crate) use transfer::sweep;
mod transfer_wire;
pub(crate) use objects::read_stored;
pub(crate) use transfer_wire::{PART_PATH, decode_part};
pub(crate) mod signature;
pub(crate) use batch::{BATCH_PATH, decode_batch, digest_batch};

pub(crate) const PURPOSE: &str = "dwn-ml-dsa-65";
pub(crate) const READ_PATH: &str = "/api/dwn/read";
const MAX: i64 = 524288;
const MAX_IDS: usize = 16384;
const TTL: i64 = 900_000;

pub(crate) struct Signer {
    pub(crate) public: V,
    key: Option<V>,
    kid: String,
}
impl Signer {
    fn load(store: &Store) -> Result<Self> {
        if custody::enabled() {
            let record = custody::current(PURPOSE)?;
            check(
                signature::valid(&record["publicKey"]),
                503,
                "Invalid storage key.",
            )?;
            Ok(Self {
                public: record["publicKey"].clone(),
                kid: text(&record["kid"]).into(),
                key: None,
            })
        } else {
            let key = store.read_key(PURPOSE)?;
            Ok(Self {
                public: public_jwk(&key),
                kid: String::new(),
                key: Some(key),
            })
        }
    }
    fn sign(&self, body: &V) -> Result<V> {
        let raw = canonical(body);
        let signature = match &self.key {
            Some(key) => sign_ml_dsa(key, raw.as_bytes())?,
            None => custody::sign_bytes(PURPOSE, raw.as_bytes(), &self.kid)?,
        };
        check(
            signature::verify(&self.public, raw.as_bytes(), &signature),
            503,
            "Storage signer mismatch.",
        )?;
        Ok(json!({"body":body,"publicKeyJwk":self.public,"signature":signature}))
    }
}

fn fields(input: &V, allowed: &[&str]) -> Result<()> {
    require(
        input
            .as_object()
            .is_some_and(|m| m.keys().all(|k| allowed.contains(&k.as_str()))),
        "Unexpected storage parameter.",
    )
}
fn object_id(v: &V) -> Result<&str> {
    let id = text(v);
    require(
        id.strip_prefix("sha256:").is_some_and(|s| {
            s.len() == 64
                && s.bytes()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        }),
        "Invalid record digest.",
    )?;
    Ok(id)
}
fn opaque(input: &V) -> Result<(String, i64)> {
    fields(input, &["ciphertext"])?;
    ciphertext(text(&input["ciphertext"]))
}
fn ciphertext(value: &str) -> Result<(String, i64)> {
    check(value.len() <= 699051, 413, "Ciphertext exceeds 512 KiB.")?;
    let raw = unb64(value)?;
    require(
        (48..=MAX).contains(&(raw.len() as i64)) && b64(&raw) == value,
        "Expected 48 to 524288 ciphertext bytes in unpadded base64url.",
    )?;
    Ok((
        format!("sha256:{}", hex::encode(sha256(&raw))),
        raw.len() as i64,
    ))
}
fn records<'a>(db: &'a V, user: &str) -> &'a [V] {
    arr(&db["dwn"][user]["records"])
}
pub(super) fn used(db: &V, user: &str) -> i64 {
    records(db, user)
        .iter()
        .filter(|x| x["deleted"] != true)
        .map(|x| num(&x["bytes"]))
        .sum()
}
fn view(row: &V) -> V {
    let mut item = json!({"id":row["id"],"bytes":row["bytes"],"seq":row["seq"],"createdAt":row["createdAt"],"deleted":row["deleted"],"receipt":row["receipt"]});
    // A listing hint, never an authentication tag. The client verifies the
    // signed content ID and decrypts the whole manifest before using it.
    if let Some(raw) = text(&row["ciphertext"])
        .get(..12)
        .and_then(|s| unb64(s).ok())
        .filter(|b| b.len() >= 8)
    {
        item["prefix"] = json!(b64(&raw[..8]));
    } else if row["prefix"].is_string() {
        item["prefix"] = row["prefix"].clone();
    }
    item
}
fn head(db: &V, user: &str) -> i64 {
    num(&db["dwn"][user]["head"])
}
fn list(db: &V, user: &str, input: &V, signer: &Signer, origin: &str) -> Result<V> {
    fields(input, &["after", "limit"])?;
    let cursor = input
        .get("after")
        .unwrap_or(&json!(0))
        .as_i64()
        .unwrap_or(-1);
    let limit = input
        .get("limit")
        .unwrap_or(&json!(100))
        .as_i64()
        .unwrap_or(-1);
    require(
        cursor >= 0 && (1..=100).contains(&limit),
        "Invalid page cursor or size.",
    )?;
    let end = head(db, user);
    check(
        cursor <= end,
        409,
        "Cursor exceeds this wallet's storage history.",
    )?;
    let mut page = records(db, user)
        .iter()
        .filter(|row| num(&row["seq"]) > cursor);
    let items: Vec<V> = page.by_ref().take(limit as usize).map(view).collect();
    let next = items.last().map_or(cursor, |row| num(&row["seq"]));
    let quota = lease::quota(db, user, origin);
    Ok(
        json!({"items":items,"cursor":next,"more":page.next().is_some(),"head":end,
        "storageMode":if quota.is_some(){"hosted"}else{"self-hosted"},
        "usedBytes":used(db,user),"quotaBytes":quota,"publicKeyJwk":signer.public}),
    )
}
#[cfg(test)]
fn read(db: &V, user: &str, input: &V) -> Result<V> {
    if input.get("ids").is_some() {
        return batch::read_many(db, user, input, read_item);
    }
    fields(input, &["id"])?;
    let id = object_id(&input["id"])?;
    let row = find(&db["dwn"][user]["records"], "id", id)
        .filter(|x| x["deleted"] != true)
        .ok_or_else(|| err(404, "Record not found."))?;
    read_item(row, id)
}

fn read_item(row: &V, id: &str) -> Result<V> {
    let (digest, size) = ciphertext(text(&row["ciphertext"]))
        .map_err(|_| err(503, "Stored ciphertext unavailable."))?;
    check(
        digest == id && row["bytes"] == size,
        503,
        "Stored ciphertext does not match its digest.",
    )?;
    let mut item = view(row);
    item["ciphertext"] = row["ciphertext"].clone();
    Ok(item)
}

// Only inline writes consume the bounded journal budget. Streamed objects
// store their payloads and receipts in a separate table.
fn inline_count(rows: &[V]) -> usize {
    rows.iter()
        .filter(|row| row.get("receiptRef").is_none())
        .count()
}
fn capacity(db: &V, user: &str, size: i64, limit: Option<i64>) -> Result<()> {
    check(
        used(db, user)
            .checked_add(size)
            .is_some_and(|sum| limit.is_none_or(|cap| sum <= cap)),
        413,
        "Insufficient storage capacity. Renew the lease or remove records.",
    )?;
    check(
        inline_count(records(db, user)) < MAX_IDS,
        409,
        "Storage record history limit reached.",
    )
}

struct Commit<'a> {
    user: &'a str,
    origin: &'a str,
    signer: &'a Signer,
    quota: Option<i64>,
}
impl Commit<'_> {
    fn change(&self, db: &mut V, id: &str, write: Option<(&str, i64)>, approval: V) -> Result<V> {
        let user = self.user;
        let index = records(db, user).iter().position(|r| r["id"] == id);
        let old = index.map(|i| &records(db, user)[i]);
        let deleted = write.is_none();
        let at = now();
        let (bytes, created) = match (old, write) {
            (Some(row), Some(_)) => {
                check(
                    row["deleted"] != true,
                    409,
                    "Record retired. Re-encrypt before uploading again.",
                )?;
                return Ok(view(row));
            }
            (Some(row), None) if row["deleted"] == true => return Ok(view(row)),
            (Some(row), None) => (num(&row["bytes"]), text(&row["createdAt"]).to_string()),
            (None, None) => return Err(err(404, "Record not found.")),
            (None, Some((_, size))) => {
                capacity(db, user, size, self.quota)?;
                (size, at.clone())
            }
        };
        let seq = head(db, user) + 1;
        let mut row =
            json!({"id":id,"bytes":bytes,"createdAt":created,"deleted":deleted,"seq":seq});
        let body = merge(
            &row,
            &json!({"profile":"zweb.storage/1","origin":self.origin,"at":at,"account":user}),
        );
        row["receipt"] = self.signer.sign(&body)?;
        if let Some((ciphertext, _)) = write {
            row["ciphertext"] = json!(ciphertext)
        }
        let result = view(&row);
        row["approval"] = approval;
        let tenant = &mut db["dwn"][user];
        if let Some(i) = index {
            tenant["records"].as_array_mut().unwrap().remove(i);
            if let Some(grants) = tenant["grants"].as_array_mut() {
                grants.retain(|g| g["id"] != id)
            }
        }
        // Keep the latest row for each immutable ID in sequence order. A
        // tombstone moves to the end so scanners cannot miss concurrent deletes.
        push(&mut tenant["records"], row);
        tenant["head"] = json!(seq);
        Ok(result)
    }
}

fn grant(db: &mut V, r: &Request, user: &str, signer: &Signer, approval: V) -> Result<V> {
    fields(&r.input, &["id", "bytes"])?;
    let id = object_id(&r.input["id"])?;
    let size = num(&r.input["bytes"]);
    require((48..=MAX).contains(&size), "Invalid object size.")?;
    if let Some(old) = find(&db["dwn"][user]["records"], "id", id) {
        check(
            old["deleted"] != true && old["bytes"] == size,
            409,
            "Record retired or size mismatch.",
        )?;
    } else {
        capacity(db, user, size, lease::quota(db, user, &r.origin))?;
    }
    let grants = &mut db["dwn"][user]["grants"];
    if let Some(rows) = grants.as_array_mut() {
        rows.retain(|g| num(&g["until"]) > millis() && g["id"] != id)
    }
    check(arr(grants).len() < 64, 429, "Too many live upload grants.")?;
    let secret = token(32);
    let until = millis() + TTL;
    let scope =
        json!({"id":id,"bytes":size,"origin":r.origin,"account":user,"publicKeyJwk":signer.public});
    push(
        grants,
        merge(
            &scope,
            &json!({"hash":hash(&json!(secret)),"until":until,"approval":approval}),
        ),
    );
    Ok(merge(
        &scope,
        &json!({"token":secret,"expiresAt":iso(until)}),
    ))
}
fn bearer<'a>(db: &'a V, r: &Request) -> Result<&'a V> {
    let denied = || err(403, "Upload grant unavailable.");
    let secret = r
        .header("authorization")
        .strip_prefix("Bearer ")
        .filter(|s| s.len() == 43)
        .ok_or_else(denied)?;
    let digest = hash(&json!(secret));
    db["dwn"]
        .as_object()
        .into_iter()
        .flat_map(|m| m.values())
        .filter_map(|t| find(&t["grants"], "hash", &digest))
        .find(|g| g["origin"] == r.origin && num(&g["until"]) > millis())
        .ok_or_else(denied)
}
pub fn handle(r: &mut Request) -> Result<V> {
    let path = r.path.as_str();
    if path.starts_with("/api/dwn/transfer/") {
        return transfer::handle(r);
    }
    if path == "/api/dwn/deliver" {
        check(
            r.header("cookie").is_empty(),
            403,
            "Send the upload grant without cookies.",
        )?;
        bearer(&r.store.read()?, r)?;
        let (id, bytes) = opaque(&r.input)?;
        let signer = Signer::load(&r.store)?;
        return r.store.dwn_tx(true, |db, objects| {
            let g = bearer(db, r)?;
            check(
                g["id"] == id && g["bytes"] == bytes && g["publicKeyJwk"] == signer.public,
                403,
                "Delivery outside upload grant.",
            )?;
            let user = text(&g["account"]).to_string();
            let approval = g["approval"].clone();
            objects::mutate(db, &user, objects, &r.input, |db| {
                Commit {
                    user: &user,
                    origin: &r.origin,
                    signer: &signer,
                    quota: lease::quota(db, &user, &r.origin),
                }
                .change(
                    db,
                    &id,
                    Some((text(&r.input["ciphertext"]), bytes)),
                    approval,
                )
            })
        });
    }
    let user = text(&r.user["id"]);
    if path == "/api/dwn/list" {
        let signer = Signer::load(&r.store)?;
        return r.store.dwn_tx(false, |db, objects| {
            r.check_user(db)?;
            objects::list_stored(db, user, &r.input, &signer, &r.origin, objects)
        });
    }
    check(
        matches!(
            path,
            "/api/dwn/write"
                | "/api/dwn/delete"
                | "/api/dwn/grant"
                | "/api/dwn/revoke"
                | BATCH_PATH
        ),
        404,
        "Unknown storage operation.",
    )?;
    r.authorize(&mut r.store.read()?)?;
    let group = (path == BATCH_PATH)
        .then(|| batch::prepare(&r.input))
        .transpose()?;
    let signer = Signer::load(&r.store)?;
    r.store.dwn_tx(true, |db, objects| {
        let approval = r.authorize(db)?;
        objects::mutate(db, user, objects, &r.input, |db| {
            let commit = Commit {
                user,
                origin: &r.origin,
                signer: &signer,
                quota: lease::quota(db, user, &r.origin),
            };
            if let Some(group) = group {
                return batch::apply(&commit, db, group, approval);
            }
            match path {
                "/api/dwn/write" => {
                    let (id, bytes) = opaque(&r.input)?;
                    commit.change(
                        db,
                        &id,
                        Some((text(&r.input["ciphertext"]), bytes)),
                        approval,
                    )
                }
                "/api/dwn/grant" => grant(db, r, user, &signer, approval),
                _ => {
                    fields(&r.input, &["id"])?;
                    let id = object_id(&r.input["id"])?;
                    if path == "/api/dwn/delete" {
                        return commit.change(db, id, None, approval);
                    }
                    if let Some(a) = db["dwn"][user]["grants"].as_array_mut() {
                        a.retain(|g| g["id"] != id)
                    }
                    Ok(json!({"revoked":true}))
                }
            }
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    pub(super) fn signer() -> Signer {
        let key = gen_jwk();
        Signer {
            public: signing_public_jwk(&key).unwrap(),
            kid: String::new(),
            key: Some(key),
        }
    }
    fn sample(n: u8) -> (String, String) {
        let blob = b64(&[n; 80]);
        let (id, _) = opaque(&json!({"ciphertext":blob})).unwrap();
        (id, blob)
    }
    #[test]
    fn local_receipt_seed_is_independent_and_persistent() -> Result<()> {
        let temp = tempfile::tempdir().unwrap();
        let data = temp.path().join("data");
        let store = Store::open(&data, "", "")?;
        let other = store.read_key("journal")?;
        let secret = store.read_key(PURPOSE)?;
        let key = signing_public_jwk(&secret)?;
        assert!(signature::valid(&key));
        assert_ne!(key, public_jwk(&other));
        assert!(!signature::valid(&secret));
        assert!(signing_public_jwk(&key).is_err());
        assert!(sign_ml_dsa(&key, b"sample").is_err());
        drop(store);
        let reopened = Store::open(&data, "", "")?;
        let reloaded = reopened.read_key(PURPOSE)?;
        assert_eq!(reloaded, secret);
        let proof = sign_ml_dsa(&reloaded, b"sample")?;
        assert!(signature::verify(&key, b"sample", &proof));
        assert!(!signature::verify(&public_jwk(&other), b"sample", &proof));
        assert!(!signature::verify(&key, b"changed", &proof));
        assert_eq!(reopened.read_key("journal")?, other);
        Ok(())
    }
    #[test]
    fn self_hosted_writes_cross_the_hosted_ceiling_and_keep_history_limits() -> Result<()> {
        let key = signer();
        let user = token(32);
        let owner = Commit {
            user: &user,
            signer: &key,
            origin: "http://localhost:4180",
            quota: None,
        };
        let cap = 10 * 1024 * 1024;
        let mut db = json!({});
        db["dwn"][&user]["records"] = json!(vec![json!({"bytes":MAX}); (cap / MAX) as usize]);
        let hosted = Commit {
            quota: Some(cap),
            ..owner
        };
        let (id, data) = sample(7);
        let write = Some((data.as_str(), 80));
        assert_eq!(
            hosted
                .change(&mut db, &id, write, V::Null)
                .unwrap_err()
                .status,
            413
        );
        owner.change(&mut db, &id, write, V::Null)?;
        assert_eq!(used(&db, &user), cap + 80);
        db["dwn"][&user]["records"] = V::Array(vec![V::Null; MAX_IDS]);
        assert_eq!(
            owner
                .change(&mut db, &id, write, V::Null)
                .unwrap_err()
                .status,
            409
        );
        Ok(())
    }
    #[test]
    fn immutable_objects_and_expiry() -> Result<()> {
        let key = signer();
        let uid = token(32);
        let c = Commit {
            user: &uid,
            signer: &key,
            origin: "https://node.test",
            quota: Some(80),
        };
        let mut db = json!({});
        let (id, data) = sample(2);
        let item = c.change(&mut db, &id, Some((&data, 80)), V::Null)?;
        let r = &item["receipt"];
        assert!(signature::verify(
            &key.public,
            canonical(&r["body"]).as_bytes(),
            text(&r["signature"])
        ));
        assert_eq!(read(&db, &uid, &json!({"id":id}))?["ciphertext"], data);
        assert_eq!(
            read(&db, "other", &json!({"id":id})).unwrap_err().status,
            404
        );
        assert_eq!(used(&db, &uid), 80);
        let expired = Commit {
            quota: Some(0),
            ..c
        };
        assert_eq!(
            expired.change(&mut db, &id, Some((&data, 80)), V::Null)?,
            item
        );
        let (other, blob) = sample(3);
        assert_eq!(
            expired
                .change(&mut db, &other, Some((&blob, 80)), V::Null)
                .unwrap_err()
                .status,
            413
        );
        assert_eq!(head(&db, &uid), 1);
        let tomb = expired.change(&mut db, &id, None, V::Null)?;
        assert_eq!(expired.change(&mut db, &id, None, V::Null)?, tomb);
        assert_eq!(head(&db, &uid), 2);
        assert_eq!(used(&db, &uid), 0);
        assert_eq!(read(&db, &uid, &json!({"id":id})).unwrap_err().status, 404);
        assert_eq!(
            c.change(&mut db, &id, Some((&data, 80)), V::Null)
                .unwrap_err()
                .status,
            409
        );
        assert!(!db.to_string().contains(&data));
        Ok(())
    }
    #[test]
    fn pagination_and_stale_cursors() -> Result<()> {
        let key = signer();
        let uid = token(32);
        let c = Commit {
            user: &uid,
            signer: &key,
            origin: "https://node.test",
            quota: Some(240),
        };
        let mut db = json!({});
        for i in 0..3 {
            let (id, data) = sample(i);
            c.change(&mut db, &id, Some((&data, 80)), V::Null)?;
        }
        let first = list(&db, &uid, &json!({"limit":1}), &key, c.origin)?;
        assert_eq!(first["cursor"], 1);
        assert_eq!(first["more"], true);
        assert!(!first.to_string().contains("ciphertext"));
        c.change(&mut db, &sample(0).0, None, V::Null)?;
        let tail = list(&db, &uid, &json!({"after":1}), &key, c.origin)?;
        assert_eq!(tail["cursor"], 4);
        assert_eq!(tail["more"], false);
        assert_eq!(tail["items"][2]["deleted"], true);
        assert_eq!(tail["usedBytes"], 160);
        assert_eq!(
            list(&db, &uid, &json!({"after":5}), &key, c.origin)
                .unwrap_err()
                .status,
            409
        );
        assert!(list(&db, &uid, &json!({"limit":0}), &key, c.origin).is_err());
        assert!(list(&db, &uid, &json!({"account":uid}), &key, c.origin).is_err());
        Ok(())
    }
    #[test]
    fn strict_wire_boundary() {
        assert!(opaque(&json!({"ciphertext":b64(&[0;47])})).is_err());
        assert!(opaque(&json!({"ciphertext":"..."})).is_err());
        assert!(opaque(&json!({"ciphertext":sample(1).1,"name":"test"})).is_err());
        assert_eq!(
            opaque(&json!({"ciphertext":b64(&vec![0;MAX as usize])}))
                .unwrap()
                .1,
            MAX
        );
        assert_eq!(
            opaque(&json!({"ciphertext":b64(&vec![0;MAX as usize+1])}))
                .unwrap_err()
                .status,
            413
        );
    }
}
