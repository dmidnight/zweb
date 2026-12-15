//! Opaque, immutable DWN objects. Their owner, digest, size and ordering are
//! resolved exclusively through the authenticated realm snapshot.
use super::*;
use hkdf::Hkdf;
use sha2::Sha256;

// Bound one database row and backup frame, including base64url expansion of
// a 512 KiB ciphertext and the signed receipt. A file spans many such rows.
pub(super) const MAX_SEALED: usize = 1024 * 1024;

fn context(reference: &str) -> Result<String> {
    if reference.len() != 43 || unb64(reference).map_err(bad_key)?.len() != 32 {
        return Err(bad_key(()));
    }
    Ok(format!("zweb:dwn-object:1:{reference}"))
}

// Keep object writes out of the snapshot key's nonce budget. Each insert
// gets an independent key derived from the realm master and its random ref.
fn object_key(master: &Secret, aad: &[u8]) -> Result<Secret> {
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, &master[..])
        .expand(aad, &mut key[..])
        .map_err(storage_error)?;
    Ok(key)
}

pub(super) fn open(master: &Secret, reference: &str, bytes: &[u8]) -> Result<V> {
    check(bytes.len() <= MAX_SEALED, 503, "Invalid DWN object size")?;
    let aad = context(reference)?;
    let key = object_key(master, aad.as_bytes())?;
    unseal_json(&key, aad.as_bytes(), bytes)
}

pub(crate) struct Objects<'a> {
    table: &'a mut dyn Table,
    master: &'a Secret,
    write: bool,
}

impl<'a> Objects<'a> {
    pub(super) fn new(table: &'a mut dyn Table, master: &'a Secret, write: bool) -> Self {
        Self {
            table,
            master,
            write,
        }
    }

    pub(crate) fn put(&mut self, value: &V) -> Result<String> {
        check(self.write, 500, "Read-only DWN transaction")?;
        let reference = token(32);
        let aad = context(&reference)?;
        let key = object_key(self.master, aad.as_bytes())?;
        let bytes = seal_json(&key, aad.as_bytes(), value)?;
        check(bytes.len() <= MAX_SEALED, 413, "DWN object too large")?;
        self.table.insert(&reference, &bytes)?;
        Ok(reference)
    }

    pub(crate) fn get(&mut self, reference: &str) -> Result<V> {
        open(self.master, reference, &self.table.fetch(reference)?)
    }

    pub(crate) fn remove(&mut self, reference: &str) -> Result<()> {
        check(self.write, 500, "Read-only DWN transaction")?;
        self.table.delete(reference)
    }
}

// Only an active parent transaction may supply object access.
pub(super) trait Table {
    fn insert(&mut self, reference: &str, bytes: &[u8]) -> Result<()>;
    fn fetch(&mut self, reference: &str) -> Result<Vec<u8>>;
    fn delete(&mut self, reference: &str) -> Result<()>;
}

const INSERT: &str = "INSERT INTO web5_dwn_object(ref,payload) VALUES($1,$2)";
// Also enforce the limit in SQL, before allocating a corrupt or oversized row.
const FETCH: &str =
    "SELECT payload FROM web5_dwn_object WHERE ref=$1 AND octet_length(payload)<=$2";
const DELETE: &str = "DELETE FROM web5_dwn_object WHERE ref=$1";

impl Table for rusqlite::Transaction<'_> {
    fn insert(&mut self, reference: &str, bytes: &[u8]) -> Result<()> {
        let count = self
            .execute(INSERT, (reference, bytes))
            .map_err(storage_error)?;
        check(count == 1, 503, "DWN object insert failed")
    }
    fn fetch(&mut self, reference: &str) -> Result<Vec<u8>> {
        self.query_row(FETCH, (reference, MAX_SEALED as i32), |row| row.get(0))
            .map_err(storage_error)
    }
    fn delete(&mut self, reference: &str) -> Result<()> {
        let count = self.execute(DELETE, [reference]).map_err(storage_error)?;
        check(count == 1, 503, "DWN object delete failed")
    }
}

impl Table for postgres::Transaction<'_> {
    fn insert(&mut self, reference: &str, bytes: &[u8]) -> Result<()> {
        let count = self
            .execute(INSERT, &[&reference, &bytes])
            .map_err(storage_error)?;
        check(count == 1, 503, "DWN object insert failed")
    }
    fn fetch(&mut self, reference: &str) -> Result<Vec<u8>> {
        self.query_one(FETCH, &[&reference, &(MAX_SEALED as i32)])
            .and_then(|row| row.try_get(0))
            .map_err(storage_error)
    }
    fn delete(&mut self, reference: &str) -> Result<()> {
        let count = self.execute(DELETE, &[&reference]).map_err(storage_error)?;
        check(count == 1, 503, "DWN object delete failed")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opaque_objects_survive_restart_and_authenticate_their_reference() -> Result<()> {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("data");
        let store = Store::open(&dir, "", "")?;
        let object = json!({"ciphertext": b64(&vec![42; 524288]),"receipt":"private-receipt"});
        let (a, b) = store.dwn_tx(true, |state, objects| {
            let a = objects.put(&object)?;
            let b = objects.put(&object)?;
            *state = json!({"objects":[a,b]});
            Ok((a, b))
        })?;
        assert_ne!(a, b);
        assert_eq!(unb64(&a)?.len(), 32);
        drop(store);
        let store = Store::open(&dir, "", "")?;
        store.dwn_tx(false, |state, objects| {
            assert_eq!(state["objects"], json!([a, b]));
            assert_eq!(objects.get(&a)?, object);
            assert_eq!(objects.get(&b)?, object);
            Ok(())
        })?;
        let db = Connection::open(dir.join("realm.sqlite")).unwrap();
        let snapshot: Vec<u8> = db.query_row(SELECT, [], |row| row.get(0)).unwrap();
        assert!(snapshot.len() < 1024);
        let encrypted: Vec<u8> = db
            .query_row(
                "SELECT payload FROM web5_dwn_object WHERE ref=?",
                [&a],
                |row| row.get(0),
            )
            .unwrap();
        assert!(!String::from_utf8_lossy(&encrypted).contains("private-receipt"));
        assert!(unseal(&store.secret, &encrypted).is_err());
        assert!(open(&store.secret, &a, &snapshot).is_err());
        assert!(open(&store.secret, &b, &encrypted).is_err());
        assert!(open(&Zeroizing::new([0; 32]), &a, &encrypted).is_err());
        db.execute(
            "UPDATE web5_dwn_object SET payload=? WHERE ref=?",
            (&encrypted, &b),
        )
        .unwrap();
        assert!(store.dwn_tx(false, |_, objects| objects.get(&b)).is_err());
        assert_eq!(store.dwn_tx(false, |_, objects| objects.get(&a))?, object);
        Ok(())
    }

    #[test]
    fn object_writes_and_index_changes_rollback_together() -> Result<()> {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("data");
        let store = Store::open(&dir, "", "")?;
        let first = store.dwn_tx(true, |state, objects| {
            let first = objects.put(&json!("first"))?;
            *state = json!({"ref":first});
            Ok(first)
        })?;
        let db = Connection::open(dir.join("realm.sqlite")).unwrap();
        let count = || {
            db.query_row("SELECT count(*) FROM web5_dwn_object", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap()
        };
        // Force a failure *after* the object modifications.
        db.execute_batch("CREATE TRIGGER fail_snapshot BEFORE UPDATE ON web5_realm BEGIN SELECT RAISE(ABORT, 'full'); END;").unwrap();
        let changed = store.dwn_tx(true, |state, objects| {
            objects.remove(&first)?;
            state["ref"] = json!(objects.put(&json!("second"))?);
            Ok(())
        });
        assert!(changed.is_err());
        db.execute_batch("DROP TRIGGER fail_snapshot").unwrap();
        assert_eq!(count(), 1);
        store.dwn_tx(false, |state, objects| {
            assert_eq!(state["ref"], first);
            assert_eq!(objects.get(&first)?, "first");
            assert!(objects.put(&json!("forbidden")).is_err());
            assert!(objects.remove(&first).is_err());
            Ok(())
        })?;
        assert!(
            store
                .dwn_tx(true, |state, objects| {
                    objects.remove(&first)?;
                    *state = V::Null;
                    Ok(())
                })
                .is_err()
        );
        assert_eq!(count(), 1);
        store.dwn_tx(true, |state, objects| {
            objects.remove(&first)?;
            *state = json!({});
            Ok(())
        })?;
        assert_eq!(count(), 0);
        assert!(
            store
                .dwn_tx(false, |_, objects| objects.get(&first))
                .is_err()
        );
        assert!(
            store
                .dwn_tx(true, |_, objects| objects.remove(&first))
                .is_err()
        );
        assert!(
            store
                .dwn_tx(true, |_, objects| objects
                    .put(&json!("x".repeat(MAX_SEALED))))
                .is_err()
        );
        assert_eq!(count(), 0);
        Ok(())
    }
}
