//! Encrypted wallet and signer snapshots. Signing and MAC keys have separate namespaces.
//! Synchronous transactions run on blocking service threads. No update is ever
//! replayed after an ambiguous commit. Readers never regenerate missing keys.
use crate::common::*;
use aes_gcm::{aead::AeadInPlace, Aes256Gcm, KeyInit, Nonce, Tag};
use postgres::{Client, NoTls};
use rand::{rngs::OsRng, RngCore};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    sync::{Arc, Mutex},
    time::Duration,
};
use zeroize::Zeroizing;

const SCHEMA: &str = include_str!("../../db/migrations/001_realm.sql");
const SELECT: &str = "SELECT snapshot FROM web5_realm WHERE slot=1";
const SEED: &str = "INSERT INTO web5_realm(slot) VALUES(1) ON CONFLICT(slot) DO NOTHING";
const AAD: &[u8] = b"web5:local-realm:1";
type Secret = Zeroizing<[u8; 32]>;
fn storage_error<E>(_: E) -> Error {
    err(503, "Storage unavailable")
}
fn bad_key<E>(_: E) -> Error {
    err(
        503,
        "Cannot authenticate storage. Check original key and snapshot.",
    )
}
fn private(path: &Path, directory: bool) -> Result<()> {
    let m = fs::symlink_metadata(path).map_err(storage_error)?;
    check(
        (if directory { m.is_dir() } else { m.is_file() }) && m.mode() & 0o077 == 0,
        503,
        "Expected private storage permissions",
    )
}
fn create_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .map_err(storage_error)?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(storage_error)?;
    sync_dir(
        path.parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    )
}
fn sync_dir(path: &Path) -> Result<()> {
    File::open(path)
        .and_then(|d| d.sync_all())
        .map_err(storage_error)
}
fn key(dir: &Path, external: &str, init: bool) -> Result<Secret> {
    let mut bytes = Zeroizing::new([0; 32]);
    if !external.is_empty() {
        hex::decode_to_slice(external, &mut bytes[..])
            .map_err(|_| err(503, "WEB5_STORE_KEY must contain 64 hex characters"))?;
    } else {
        let path = dir.join("master.key");
        if !path.try_exists().map_err(storage_error)? {
            check(
                init,
                503,
                "Storage key missing. Restore original master.key.",
            )?;
            OsRng.fill_bytes(&mut bytes[..]);
            let mut tmp = tempfile::NamedTempFile::new_in(dir).map_err(storage_error)?;
            tmp.write_all(&bytes[..])
                .and_then(|_| tmp.as_file().sync_all())
                .map_err(storage_error)?;
            match fs::hard_link(tmp.path(), &path) {
                Ok(()) => sync_dir(dir)?,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(storage_error(e)),
            }
        }
        private(&path, false)?;
        let saved = Zeroizing::new(fs::read(path).map_err(storage_error)?);
        check(saved.len() == 32, 503, "Invalid master.key")?;
        bytes.copy_from_slice(&saved);
    }
    Ok(bytes)
}
fn seal(secret: &Secret, record: &V) -> Result<Vec<u8>> {
    // v1 order is nonce || tag || ciphertext (not the conventional trailing tag).
    let mut data = serde_json::to_vec(record).map_err(storage_error)?;
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let mut out = nonce.to_vec();
    let cipher = Aes256Gcm::new_from_slice(&secret[..]).map_err(storage_error)?;
    let tag = cipher
        .encrypt_in_place_detached(&Nonce::from(nonce), AAD, &mut data)
        .map_err(storage_error)?;
    out.extend_from_slice(&tag);
    out.extend_from_slice(&data);
    Ok(out)
}
fn unseal(secret: &Secret, bytes: &[u8]) -> Result<V> {
    if bytes.len() < 28 {
        return Err(bad_key(()));
    }
    let mut data = Zeroizing::new(bytes[28..].to_vec());
    let cipher = Aes256Gcm::new_from_slice(&secret[..]).map_err(bad_key)?;
    cipher
        .decrypt_in_place_detached(
            &Nonce::from(<[u8; 12]>::try_from(&bytes[..12]).map_err(bad_key)?),
            AAD,
            &mut data,
            &Tag::from(<[u8; 16]>::try_from(&bytes[12..28]).map_err(bad_key)?),
        )
        .map_err(bad_key)?;
    let record: V = serde_json::from_slice(&data).map_err(bad_key)?;
    if record["version"] != 1 || !record["keys"].is_array() || record.get("state").is_none() {
        return Err(bad_key(()));
    }
    Ok(record)
}
fn pg_connect(url: &str) -> Result<Client> {
    let mut conf = url.parse::<postgres::Config>().map_err(storage_error)?;
    conf.connect_timeout(Duration::from_secs(8));
    let mut client = conf.connect(NoTls).map_err(storage_error)?;
    client
        .batch_execute("SET statement_timeout='30s'; SET lock_timeout='10s'")
        .map_err(storage_error)?;
    Ok(client)
}
enum Database {
    SQLite(Connection),
    Postgres { url: String, conn: Box<Client> },
}
impl Database {
    fn transaction<T>(
        &mut self,
        write: bool,
        f: impl FnOnce(Option<Vec<u8>>) -> Result<(T, Option<Vec<u8>>)>,
    ) -> Result<T> {
        match self {
            Self::SQLite(db) => {
                let tx = db
                    .transaction_with_behavior(if write {
                        TransactionBehavior::Immediate
                    } else {
                        TransactionBehavior::Deferred
                    })
                    .map_err(storage_error)?;
                let row = tx
                    .query_row(SELECT, [], |r| r.get::<_, Vec<u8>>(0))
                    .optional()
                    .map_err(storage_error)?;
                let empty = row.is_none();
                let (out, next) = f(row)?;
                if let Some(bytes) = next {
                    if empty {
                        tx.execute(SEED, []).map_err(storage_error)?;
                    }
                    check(
                        tx.execute("UPDATE web5_realm SET snapshot=? WHERE slot=1", [bytes])
                            .map_err(storage_error)?
                            == 1,
                        503,
                        "Missing snapshot",
                    )?;
                }
                tx.commit().map_err(storage_error)?;
                Ok(out)
            }
            Self::Postgres { url, conn } => {
                if conn.is_closed() {
                    **conn = pg_connect(url)?;
                }
                let mut tx = conn.transaction().map_err(storage_error)?;
                let first = write && tx.execute(SEED, &[]).map_err(storage_error)? == 1;
                let sql = if write {
                    "SELECT snapshot FROM web5_realm WHERE slot=1 FOR UPDATE"
                } else {
                    SELECT
                };
                let row = tx.query_one(sql, &[]).map_err(storage_error)?;
                let (out, next) = f(if first {
                    None
                } else {
                    Some(row.try_get(0).map_err(storage_error)?)
                })?;
                if let Some(bytes) = next {
                    check(
                        tx.execute("UPDATE web5_realm SET snapshot=$1 WHERE slot=1", &[&bytes])
                            .map_err(storage_error)?
                            == 1,
                        503,
                        "Missing snapshot",
                    )?;
                }
                tx.commit().map_err(storage_error)?;
                Ok(out)
            }
        }
    }
}
#[derive(Clone)]
pub struct Store {
    db: Arc<Mutex<Database>>,
    secret: Arc<Secret>,
}
impl Store {
    pub fn open(data_dir: &Path, database_url: &str, store_key: &str) -> Result<Self> {
        if database_url.is_empty() || store_key.is_empty() {
            fs::DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(data_dir)
                .map_err(storage_error)?;
            private(data_dir, true)?;
        }
        let mut db = if database_url.is_empty() {
            let path = data_dir.join("realm.sqlite");
            match OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&path)
            {
                Ok(_) => sync_dir(data_dir)?,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(storage_error(e)),
            }
            private(&path, false)?;
            let conn = Connection::open(path).map_err(storage_error)?;
            conn.execute_batch("PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000;")
                .map_err(storage_error)?;
            conn.execute_batch(SCHEMA).map_err(storage_error)?;
            Database::SQLite(conn)
        } else {
            let mut conn = pg_connect(database_url)?;
            if conn
                .query_one("SELECT to_regclass('web5_realm') IS NULL", &[])
                .map_err(storage_error)?
                .get::<_, bool>(0)
            {
                conn.batch_execute(SCHEMA).map_err(storage_error)?;
            }
            Database::Postgres {
                url: database_url.to_owned(),
                conn: Box::new(conn),
            }
        };
        let secret = db.transaction(true, |row| {
            let secret = key(data_dir, store_key, row.is_none())?;
            let next = if let Some(bytes) = row {
                unseal(&secret, &bytes)?;
                None
            } else {
                Some(seal(&secret, &json!({"version":1,"keys":[],"state":null}))?)
            };
            Ok((secret, next))
        })?;
        Ok(Self {
            db: Arc::new(Mutex::new(db)),
            secret: Arc::new(secret),
        })
    }
    fn run<T>(&self, write: bool, f: impl FnOnce(&mut V) -> Result<(T, bool)>) -> Result<T> {
        self.db
            .lock()
            .map_err(storage_error)?
            .transaction(write, |row| {
                let mut record = unseal(
                    &self.secret,
                    &row.ok_or_else(|| err(503, "Missing snapshot"))?,
                )?;
                let (out, changed) = f(&mut record)?;
                Ok((
                    out,
                    if changed {
                        Some(seal(&self.secret, &record)?)
                    } else {
                        None
                    },
                ))
            })
    }
    pub fn read(&self) -> Result<V> {
        self.run(false, |rec| Ok((rec["state"].take(), false)))
    }
    pub fn update<T>(&self, f: impl FnOnce(&mut V) -> Result<T>) -> Result<T> {
        self.run(true, |rec| {
            let out = f(&mut rec["state"])?;
            check(rec["state"].is_object(), 500, "Expected a JSON object")?;
            Ok((out, true))
        })
    }
    pub fn read_key(&self, name: &str) -> Result<V> {
        let key = self.read_key_with("zweb.ml-dsa-65/1", name, gen_jwk)?;
        signing_public_jwk(&key)?;
        Ok(key)
    }
    pub fn read_mac_key(&self, name: &str) -> Result<Secret> {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
        let invalid = || err(503, "Invalid MAC key.");
        let V::String(encoded) =
            self.read_key_with("zweb.hmac-sha256/1", name, || V::String(token(32)))?
        else {
            return Err(invalid());
        };
        let encoded = Zeroizing::new(encoded);
        let mut raw = Zeroizing::new([0u8; 32]);
        if encoded.len() != 43
            || URL_SAFE_NO_PAD
                .decode_slice(encoded.as_bytes(), raw.as_mut())
                .ok()
                != Some(32)
            || *raw == [0; 32]
        {
            return Err(invalid());
        }
        Ok(raw)
    }
    fn read_key_with(
        &self,
        namespace: &str,
        name: &str,
        generate: impl FnOnce() -> V,
    ) -> Result<V> {
        require(!name.is_empty() && name.len() <= 512, "Invalid key name")?;
        let name = format!("{namespace}/{name}");
        self.run(true, |rec| {
            if let Some(hit) = find(&rec["keys"], "name", &name) {
                return Ok((hit["key"].clone(), false));
            }
            let key = generate();
            push(&mut rec["keys"], json!({"name":name,"key":key}));
            Ok((key, true))
        })
    }
}

// Recovery deliberately bypasses Store::open. A missing source cannot be
// provisioned accidentally, and only a brand new target is acceptable.
fn read_source(data_dir: &Path, url: &str) -> Result<Vec<u8>> {
    if url.is_empty() {
        let path = data_dir.join("realm.sqlite");
        private(&path, false)?;
        let db = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(storage_error)?;
        db.query_row(SELECT, [], |r| r.get(0))
            .map_err(storage_error)
    } else {
        let mut client = pg_connect(url)?;
        let mut tx = client
            .build_transaction()
            .read_only(true)
            .start()
            .map_err(storage_error)?;
        let bytes = tx
            .query_one(SELECT, &[])
            .map_err(storage_error)?
            .try_get(0)
            .map_err(storage_error)?;
        tx.commit().map_err(storage_error)?;
        Ok(bytes)
    }
}
fn install(dir: &str, url: &str, bytes: &[u8]) -> Result<()> {
    require(dir.is_empty() != url.is_empty(), "Select one new target")?;
    if url.is_empty() {
        let dir = Path::new(dir);
        fs::DirBuilder::new()
            .mode(0o700)
            .create(dir)
            .map_err(storage_error)?;
        let path = dir.join("realm.sqlite");
        create_file(&path, &[])?;
        let mut db = Connection::open(path).map_err(storage_error)?;
        db.execute_batch("PRAGMA synchronous=FULL")
            .map_err(storage_error)?;
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage_error)?;
        tx.execute_batch(SCHEMA).map_err(storage_error)?;
        tx.execute("INSERT INTO web5_realm VALUES(1,?)", [bytes])
            .map_err(storage_error)?;
        let saved: Vec<u8> = tx
            .query_row(SELECT, [], |r| r.get(0))
            .map_err(storage_error)?;
        require(saved == bytes, "Restore readback failed")?;
        tx.commit().map_err(storage_error)?;
        sync_dir(dir)
    } else {
        let mut client = pg_connect(url)?;
        let mut tx = client.transaction().map_err(storage_error)?;
        tx.batch_execute(
            "CREATE TABLE public.web5_realm(slot INTEGER PRIMARY KEY CHECK(slot=1),snapshot BYTEA)",
        )
        .map_err(storage_error)?;
        tx.execute("INSERT INTO public.web5_realm VALUES (1,$1)", &[&bytes])
            .map_err(storage_error)?;
        let saved: Vec<u8> = tx
            .query_one("SELECT snapshot FROM public.web5_realm WHERE slot=1", &[])
            .map_err(storage_error)?
            .try_get(0)
            .map_err(storage_error)?;
        require(saved == bytes, "Restore readback failed")?;
        tx.commit().map_err(storage_error)
    }
}
fn uncertainty(state: &V) -> Vec<&'static str> {
    let mut reasons = vec![];
    if state["journalPending"]
        .as_object()
        .is_some_and(|m| !m.is_empty())
    {
        reasons.push("journal commit")
    }
    if arr(&state["dcx"]["orders"]).iter().any(|r| {
        matches!(
            text(&r["order"]["status"]),
            "pending" | "uncertain" | "paid"
        )
    }) {
        reasons.push("payment")
    }
    if arr(&state["federation"])
        .iter()
        .any(|w| find(&w["outbox"], "status", "queued").is_some())
    {
        reasons.push("federation delivery")
    }
    for book in arr(&state["organizations"]) {
        let s = &book["state"];
        if arr(&s["work"]["missions"]).iter().any(|m| {
            arr(&m["tasks"])
                .iter()
                .any(|t| matches!(text(&t["status"]), "running" | "uncertain"))
        }) && !reasons.contains(&"worker lease")
        {
            reasons.push("worker lease")
        }
        if find(&s["resources"]["orders"], "status", "sent").is_some()
            && !reasons.contains(&"treasury dispatch")
        {
            reasons.push("treasury dispatch")
        }
        if arr(&s["cases"]["items"]).iter().any(|c| {
            arr(&c["effects"])
                .iter()
                .any(|e| !matches!(text(&e["status"]), "cancelled" | "confirmed"))
        }) && !reasons.contains(&"case delivery")
        {
            reasons.push("case delivery")
        }
    }
    reasons
}
pub fn recover(
    action: &str,
    file: &Path,
    data_dir: &Path,
    database_url: &str,
    store_key: &str,
) -> Result<V> {
    recover_with(action, file, data_dir, database_url, store_key, |k| {
        std::env::var(k).unwrap_or_default()
    })
}
fn recover_with(
    action: &str,
    file: &Path,
    data_dir: &Path,
    database_url: &str,
    store_key: &str,
    env: impl Fn(&str) -> String,
) -> Result<V> {
    require(
        matches!(action, "backup" | "inspect" | "restore"),
        "Expected backup, inspect or restore",
    )?;
    let secret = key(data_dir, store_key, false)?;
    let bytes = if action == "backup" {
        read_source(data_dir, database_url)?
    } else {
        private(file, false)?;
        fs::read(file).map_err(storage_error)?
    };
    let mut record = unseal(&secret, &bytes)?;
    let state = &mut record["state"];
    require(
        state["profile"] == "zweb.wallet/1",
        "Wrong deployment profile",
    )?;
    let digest = format!("sha256:{}", hex::encode(sha256(&bytes)));
    let mut blockers = uncertainty(state);
    if action != "backup" && env("WEB5_CURRENT_SNAPSHOT") != digest {
        blockers.push("no matching independent current snapshot digest")
    }
    let count = arr(&state["organizations"]).len();
    for book in arr(&state["organizations"]) {
        if crate::kernel::verify(book, &hash(&book["publicKey"]), "").is_err() {
            blockers.push("journal integrity");
            continue;
        }
        if env("WEB5_WITNESS_PIN").is_empty()
            || !matches!(crate::witness::inspect_prior(book), Ok(true))
        {
            blockers.push("latest witness unavailable or mismatched")
        }
    }
    if action == "backup" {
        create_file(file, &bytes)?
    }
    if action == "restore" && blockers.is_empty() {
        require(
            env("WEB5_WRITER_FENCED") == "yes",
            "Fence writers and reconcile external state",
        )?;
        if state["auth"].is_object() {
            for k in ["sessions", "requests", "approvals", "limits"] {
                state["auth"][k] = json!([])
            }
        }
        install(
            &env("WEB5_RESTORE_DIR"),
            &env("WEB5_RESTORE_DATABASE_URL"),
            &seal(&secret, &record)?,
        )?;
    }
    let status = if !blockers.is_empty() {
        "quarantined"
    } else {
        match action {
            "backup" => "captured",
            "restore" => "installed",
            _ => "verified",
        }
    };
    Ok(json!({"action":action,"digest":digest,"realms":count,"status":status,"blockers":blockers}))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> tempfile::TempDir {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        fs::set_permissions(d.path(), fs::Permissions::from_mode(0o700)).unwrap();
        d
    }
    #[test]
    fn linked_sqlite_includes_wal_page_size_fix() {
        // RUSTSEC-2026-0459. Check the actual library linked into the backend.
        assert!(
            rusqlite::version_number() >= 3_054_000,
            "SQLite {}",
            rusqlite::version()
        );
    }
    #[test]
    fn opens_existing_v1_ciphertext() {
        // Created by the previous AES-GCM JavaScript writer with a fixture key.
        let bytes=hex::decode("82824425ec5f07adeeed29f2147c713386f9322b47bea0f5d03eda506d0e1a05ff2c9a0937f68e492f2795ac64b72b775f5fe5a9fc1311f3c4207f9b509e01c41683833acdb8c0697fb4b5198121a7b75e8b23a0d2b80a412a76f343ff955ff62c79cc494439d04610d36fdd20fab502cdfc71544047389fa175c1").unwrap();
        let dir = fixture();
        let d = dir.path().join("old");
        install(d.to_str().unwrap(), "", &bytes).unwrap();
        let db = Store::open(&d, "", &"44".repeat(32)).unwrap();
        assert_eq!(db.read().unwrap()["auth"]["users"][0]["name"], "Alice");
        assert_eq!(read_source(&d, "").unwrap(), bytes);
        assert!(Store::open(&d, "", "invalid").is_err());
        assert!(Store::open(&d, "", &"23".repeat(32)).is_err());
        let mut corrupt = bytes;
        corrupt[20] ^= 1;
        assert!(unseal(&db.secret, &corrupt).is_err());
    }
    #[test]
    fn key_namespaces_isolate_purposes_and_corruption_fails_closed() -> Result<()> {
        let dir = fixture();
        let store = Store::open(dir.path(), "", "")?;
        let prior = json!({"name":"issuer","key":{"kty":"EC"}});
        store.run(true, |snapshot| {
            snapshot["keys"] = json!([prior]);
            Ok(((), true))
        })?;
        let issuer = store.read_key("issuer")?;
        assert!(valid_ml_dsa(&public_jwk(&issuer)));
        let _ = store.read_mac_key("issuer")?;
        store.run(true, |snapshot| {
            let keys = &mut snapshot["keys"];
            assert_eq!(keys[0], prior);
            assert_eq!(keys[1]["name"], "zweb.ml-dsa-65/1/issuer");
            assert_eq!(keys[2]["name"], "zweb.hmac-sha256/1/issuer");
            keys[1]["key"]["priv"] = json!(token(32));
            keys[2]["key"] = json!(token(31));
            Ok(((), true))
        })?;
        assert!(store.read_key("issuer").is_err());
        assert!(store.read_mac_key("issuer").is_err());
        assert!(store.read_key("").is_err());
        Ok(())
    }
    #[test]
    fn serialized_updates_rollback_and_keyring() {
        let d = fixture();
        let store = Store::open(d.path(), "", "").unwrap();
        let key = store.read_key("journal").unwrap();
        assert!(valid_ml_dsa(&public_jwk(&key)));
        assert_ne!(store.read_key("other").unwrap()["priv"], key["priv"]);
        let mac = store.read_mac_key("journal").unwrap();
        assert_ne!(b64(mac.as_ref()), text(&key["priv"]));
        assert!(store.read().unwrap().is_null());
        store
            .update(|s| {
                *s = json!({"n":0,"marker":"private-marker"});
                Ok(())
            })
            .unwrap();
        let second = Store::open(d.path(), "", "").unwrap();
        std::thread::scope(|scope| {
            for i in 0..12 {
                let db = if i % 2 == 0 { &store } else { &second };
                scope.spawn(move || {
                    db.update(|s| {
                        s["n"] = json!(num(&s["n"]) + 1);
                        Ok(())
                    })
                    .unwrap()
                });
            }
        });
        assert!(store
            .update::<()>(|s| {
                s["n"] = json!(99);
                Err(err(409, "abort"))
            })
            .is_err());
        assert_eq!(second.read().unwrap()["n"], 12);
        drop(store);
        drop(second);
        let bytes = fs::read(d.path().join("realm.sqlite")).unwrap();
        let data = String::from_utf8_lossy(&bytes);
        assert!(!data.contains("private-marker") && !data.contains(text(&key["priv"])));
        assert!(!data.contains(&b64(mac.as_ref())));
        assert_eq!(
            Store::open(d.path(), "", "")
                .unwrap()
                .read_mac_key("journal")
                .unwrap(),
            mac
        );
        assert_eq!(
            Store::open(d.path(), "", "")
                .unwrap()
                .read_key("journal")
                .unwrap(),
            key
        );
        fs::remove_file(d.path().join("master.key")).unwrap();
        assert!(Store::open(d.path(), "", "").is_err());
        assert!(!d.path().join("master.key").exists());
    }
    #[test]
    fn snapshot_requires_pin_and_fence_and_invalidates_sessions() {
        let d = fixture();
        let file = d.path().join("snapshot");
        let target = d.path().join("target");
        let k = "ff".repeat(32);
        let source = Store::open(d.path(), "", &k).unwrap();
        source.update(|s|{*s=json!({"profile":"zweb.wallet/1","auth":{"sessions":["secret"],"approvals":["approval"],"users":[{"id":"person"}]}}); Ok(())}).unwrap();
        let run = |action: &str, pin: &str, fence: &str| {
            recover_with(action, &file, d.path(), "", &k, |key| match key {
                "WEB5_RESTORE_DIR" => target.to_str().unwrap().into(),
                "WEB5_CURRENT_SNAPSHOT" => pin.into(),
                "WEB5_WRITER_FENCED" => fence.into(),
                _ => String::new(),
            })
        };
        let backup = run("backup", "", "").unwrap();
        assert!(run("backup", "", "").is_err());
        assert_eq!(run("restore", "", "yes").unwrap()["status"], "quarantined");
        let pin = text(&backup["digest"]);
        assert!(run("restore", pin, "").is_err());
        assert_eq!(run("restore", pin, "yes").unwrap()["status"], "installed");
        assert!(run("restore", pin, "yes").is_err());
        let copy = Store::open(&target, "", &k).unwrap().read().unwrap();
        assert_eq!(
            copy["auth"],
            json!({"sessions":[],"requests":[],"limits":[],"approvals":[],"users":[{"id":"person"}]})
        );
        assert_eq!(
            uncertainty(&json!({"dcx":{"orders":[{"order":{"status":"pending"}}]}})),
            vec!["payment"]
        );
    }
}

#[cfg(test)]
#[path = "ha.rs"]
mod ha;
