//! The authenticated realm is the manifest. With external DWN objects the
//! wire format is MAGIC || frame(realm) || frame(object)..., in ascending
//! reference order. A frame is a u32 big-endian length and sealed bytes.
//! No filenames, account IDs, references or receipts appear in the clear.
use super::*;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    io::{Read, Seek, SeekFrom},
};
use tempfile::NamedTempFile;

const MAGIC: &[u8; 16] = b"zweb:snapshot:2\0";
// Both engines limit a single BLOB/bytea to at most 1 GiB. The archive as
// a whole has no such bound. Reject implausible lengths before allocating.
const MAX_REALM: usize = 1 << 30;

fn references(record: &V) -> Result<BTreeSet<&str>> {
    let state = &record["state"];
    require(
        state["profile"] == "zweb.wallet/1",
        "Wrong deployment profile",
    )?;
    let mut refs = BTreeSet::new();
    let tenants = &state["dwn"];
    require(
        tenants.is_null() || tenants.is_object(),
        "Invalid DWN inventory",
    )?;
    // Uploads are staging data. Only committed rows survive recovery.
    for tenant in tenants.as_object().into_iter().flat_map(|m| m.values()) {
        let rows = &tenant["records"];
        require(
            tenant.is_object() && (rows.is_null() || rows.is_array()),
            "Invalid DWN records",
        )?;
        // Device approvals are independent objects shared by rows from the
        // same transfer part. Null slots denote reclaimed write proofs.
        for proof in tenant["transferProofs"]
            .as_object()
            .into_iter()
            .flat_map(|m| m.values())
        {
            for reference in arr(&proof["partRefs"]).iter().filter(|v| !v.is_null()) {
                require(
                    text(reference).len() == 43 && refs.insert(text(reference)),
                    "Invalid or repeated transfer proof reference",
                )?;
            }
        }
        for row in arr(rows) {
            let deleted = row["deleted"] == true;
            let blob = row.get("blobRef");
            let receipt = row.get("receiptRef");
            if receipt.is_none() && blob.is_none() {
                require(
                    deleted || !text(&row["ciphertext"]).is_empty(),
                    "Missing DWN record contents",
                )?;
                continue;
            }
            // Streamed tombstones keep their signed deletion receipt only.
            require(
                receipt.is_some() && blob.is_none() == deleted && row.get("ciphertext").is_none(),
                "Invalid DWN record references",
            )?;
            for reference in [blob, receipt].into_iter().flatten() {
                require(
                    text(reference).len() == 43 && refs.insert(text(reference)),
                    "Invalid or repeated DWN reference",
                )?;
            }
        }
    }
    Ok(refs)
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

fn digest(hash: Sha256) -> String {
    format!("sha256:{}", hex::encode(hash.finalize()))
}

fn read_frame(file: &mut File, hash: &mut Sha256, max: usize) -> Result<Vec<u8>> {
    let mut header = [0; 4];
    file.read_exact(&mut header).map_err(storage_error)?;
    hash.update(header);
    let size = u32::from_be_bytes(header) as usize;
    require((28..=max).contains(&size), "Invalid encrypted frame size")?;
    let mut bytes = vec![0; size];
    file.read_exact(&mut bytes).map_err(storage_error)?;
    hash.update(&bytes);
    Ok(bytes)
}

pub(super) struct Archive {
    pub(super) record: V,
    pub(super) digest: String,
    frames: Option<Frames>,
}

// Keep the authenticated realm and its hash. On installation replay only
// the object stream from the same file descriptor, rechecking the full pin
// before the database transaction may commit.
struct Frames {
    file: File,
    start: u64,
    header: Sha256,
}

impl Frames {
    fn scan(
        &mut self,
        secret: &Secret,
        record: &V,
        mut table: Option<&mut dyn blobs::Table>,
    ) -> Result<String> {
        let refs = references(record)?;
        require(!refs.is_empty(), "Unexpected DWN archive")?;
        self.file
            .seek(SeekFrom::Start(self.start))
            .map_err(storage_error)?;
        let mut hash = self.header.clone();
        for reference in refs {
            let payload = read_frame(&mut self.file, &mut hash, blobs::MAX_SEALED)?;
            blobs::open(secret, reference, &payload)?;
            if let Some(dest) = table.as_deref_mut() {
                dest.insert(reference, &payload)?;
                require(
                    dest.fetch(reference)? == payload,
                    "DWN restore readback failed",
                )?;
            }
        }
        require(
            self.file.read(&mut [0]).map_err(storage_error)? == 0,
            "Trailing archive data",
        )?;
        Ok(digest(hash))
    }
}

impl Archive {
    // Bypass Store::open so backup cannot provision a missing source.
    pub(super) fn capture(path: &Path, dir: &Path, url: &str, secret: &Secret) -> Result<Self> {
        require(
            !path.try_exists().map_err(storage_error)?,
            "Backup already exists",
        )?;
        let mut db = if url.is_empty() {
            let source = dir.join("realm.sqlite");
            private(&source, false)?;
            Database::SQLite(
                Connection::open_with_flags(source, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                    .map_err(storage_error)?,
            )
        } else {
            Database::Postgres {
                url: url.into(),
                conn: Box::new(pg_connect(url)?),
            }
        };
        let mut file = NamedTempFile::new_in(parent(path)).map_err(storage_error)?;
        // The realm and every referenced object must have the same read view.
        let archive = db.transaction(false, |row, table| {
            let realm = row.ok_or_else(|| err(503, "Missing snapshot"))?;
            let record = unseal(secret, &realm)?;
            let refs = references(&record)?;
            let mut hash = Sha256::new();
            let mut emit = |bytes: &[u8]| -> Result<()> {
                file.write_all(bytes).map_err(storage_error)?;
                hash.update(bytes);
                Ok(())
            };
            if !refs.is_empty() {
                emit(MAGIC)?;
                emit(
                    &u32::try_from(realm.len())
                        .map_err(storage_error)?
                        .to_be_bytes(),
                )?;
            }
            emit(&realm)?;
            drop(realm);
            for reference in refs {
                let payload = table.fetch(reference)?;
                blobs::open(secret, reference, &payload)?;
                emit(&(payload.len() as u32).to_be_bytes())?;
                emit(&payload)?;
            }
            Ok((
                Self {
                    record,
                    digest: digest(hash),
                    frames: None,
                },
                None,
            ))
        })?;
        file.as_file().sync_all().map_err(storage_error)?;
        file.persist_noclobber(path).map_err(storage_error)?;
        sync_dir(parent(path))?;
        Ok(archive)
    }

    pub(super) fn inspect(path: &Path, secret: &Secret) -> Result<Self> {
        private(path, false)?;
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(storage_error)?;
        let size = file.metadata().map_err(storage_error)?.len();
        let mut prefix = [0; MAGIC.len()];
        file.read_exact(&mut prefix).map_err(storage_error)?;
        let mut hash = Sha256::new();
        if &prefix != MAGIC {
            // Keep unframed backups and their original external pins intact.
            require(size <= MAX_REALM as u64, "Invalid realm size")?;
            file.rewind().map_err(storage_error)?;
            let mut realm = vec![0; size as usize];
            file.read_exact(&mut realm).map_err(storage_error)?;
            require(
                file.read(&mut [0]).map_err(storage_error)? == 0,
                "Trailing archive data",
            )?;
            let record = unseal(secret, &realm)?;
            require(references(&record)?.is_empty(), "Missing DWN archive")?;
            hash.update(&realm);
            return Ok(Self {
                record,
                digest: digest(hash),
                frames: None,
            });
        }
        hash.update(prefix);
        let max = (MAX_REALM as u64).min(size.saturating_sub(MAGIC.len() as u64 + 4));
        let realm = read_frame(&mut file, &mut hash, max as usize)?;
        let record = unseal(secret, &realm)?;
        drop(realm);
        let start = file.stream_position().map_err(storage_error)?;
        let mut frames = Frames {
            file,
            start,
            header: hash,
        };
        let digest = frames.scan(secret, &record, None)?;
        Ok(Self {
            record,
            digest,
            frames: Some(frames),
        })
    }

    fn install_objects(&mut self, secret: &Secret, table: &mut dyn blobs::Table) -> Result<()> {
        if let Some(frames) = &mut self.frames {
            require(
                frames.scan(secret, &self.record, Some(table))? == self.digest,
                "Archive changed during restore",
            )
        } else {
            require(references(&self.record)?.is_empty(), "Missing DWN archive")
        }
    }

    pub(super) fn install(&mut self, dir: &str, url: &str, secret: &Secret) -> Result<()> {
        require(dir.is_empty() != url.is_empty(), "Select one new target")?;
        let state = &mut self.record["state"];
        if state["auth"].is_object() {
            // Pairing requires the original live sessions. A recovery archive
            // must never reactivate a partly completed device enrollment.
            state["auth"].as_object_mut().unwrap().remove("links");
            for k in ["sessions", "requests", "approvals", "limits"] {
                state["auth"][k] = json!([])
            }
        }
        if let Some(tenants) = state["dwn"].as_object_mut() {
            for tenant in tenants.values_mut() {
                for field in ["uploads", "grants"] {
                    if let Some(rows) = tenant.get_mut(field) {
                        *rows = json!([]);
                    }
                }
            }
        }
        let bytes = seal(secret, &self.record)?;
        if url.is_empty() {
            let dir = Path::new(dir);
            require(
                !dir.try_exists().map_err(storage_error)?,
                "Restore target already exists",
            )?;
            let staged = NamedTempFile::new_in(parent(dir)).map_err(storage_error)?;
            let mut db = Connection::open(staged.path()).map_err(storage_error)?;
            db.execute_batch("PRAGMA synchronous=FULL")
                .map_err(storage_error)?;
            let mut tx = db
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(storage_error)?;
            tx.execute_batch(SCHEMA).map_err(storage_error)?;
            self.install_objects(secret, &mut tx)?;
            tx.execute("INSERT INTO web5_realm VALUES(1,?)", [&bytes])
                .map_err(storage_error)?;
            let saved: Vec<u8> = tx
                .query_row(SELECT, [], |r| r.get(0))
                .map_err(storage_error)?;
            require(saved == bytes, "Restore readback failed")?;
            tx.commit().map_err(storage_error)?;
            drop(db);
            fs::DirBuilder::new()
                .mode(0o700)
                .create(dir)
                .map_err(storage_error)?;
            staged
                .persist_noclobber(dir.join("realm.sqlite"))
                .map_err(storage_error)?;
            sync_dir(dir)?;
            sync_dir(parent(dir))
        } else {
            let mut client = pg_connect(url)?;
            let mut tx = client.transaction().map_err(storage_error)?;
            tx.batch_execute("SET LOCAL search_path TO public, pg_temp")
                .map_err(storage_error)?;
            // Require fresh tables at creation time, even if another writer
            // provisions an empty table concurrently. The DDL rolls back too.
            tx.batch_execute(&SCHEMA.replace("CREATE TABLE IF NOT EXISTS", "CREATE TABLE"))
                .map_err(storage_error)?;
            self.install_objects(secret, &mut tx)?;
            tx.execute("INSERT INTO public.web5_realm VALUES (1,$1)", &[&bytes])
                .map_err(storage_error)?;
            let saved: Vec<u8> = tx
                .query_one("SELECT snapshot FROM public.web5_realm WHERE slot=1", &[])
                .and_then(|row| row.try_get(0))
                .map_err(storage_error)?;
            require(saved == bytes, "Restore readback failed")?;
            tx.commit().map_err(storage_error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restore_recovers_committed_rows_and_rejects_incomplete_or_reordered_frames() -> Result<()> {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let path = dir.join("snapshot.enc");
        let target = dir.join("restored");
        let k = "fa".repeat(32);
        let source = Store::open(&dir.join("source"), "", &k)?;
        let (mut first, left) = ha::recovery_row(&source, 41, 1, false);
        let (mut second, right) = ha::recovery_row(&source, 42, 2, false);
        let (mut retired, deletion) = ha::recovery_row(&source, 43, 3, true);
        let part_proof = json!({"body":{"write":[[first["id"],first["bytes"]],[second["id"],second["bytes"]]]},"proof":{"signature":token(3309)}});
        let (pending, pending_receipt) = source.dwn_tx(true, |state, objects| {
            for (row, value) in [
                (&mut first, &left),
                (&mut second, &right),
                (&mut retired, &deletion),
            ] {
                if row["deleted"] != true {
                    row["blobRef"] =
                        json!(objects.put(&json!({"ciphertext": value["ciphertext"]}))?);
                }
                row["receiptRef"] = json!(objects.put(&json!({"receipt":value["receipt"]}))?);
            }
            let pending = objects.put(&json!({"ciphertext": right["ciphertext"]}))?;
            let pending_receipt = objects.put(&json!({"receipt":right["receipt"]}))?;
            let part = objects.put(&part_proof)?;
            *state = json!({
                "profile":"zweb.wallet/1",
                "dwn":{"owner":{
                    "grants":[{"session":"old"}],
                    "transferProofs":{"selection":{"partRefs":[null,part]}},
                    "uploads":[{"rows":[{"blobRef":pending,"receiptRef":pending_receipt}]}],
                    "head":3, "records":[first, second, retired]
                }}
            });
            Ok((pending, pending_receipt))
        })?;
        let run = |action: &str, pin: &str| {
            recover_with(
                action,
                &path,
                &dir.join("source"),
                "",
                &k,
                |key| match key {
                    "WEB5_RESTORE_DIR" => target.to_str().unwrap().into(),
                    "WEB5_CURRENT_SNAPSHOT" => pin.into(),
                    "WEB5_WRITER_FENCED" => "yes".into(),
                    _ => String::new(),
                },
            )
        };
        let backup = run("backup", "")?;
        let pin = text(&backup["digest"]);
        let data = fs::read(&path).unwrap();
        assert!(data.starts_with(MAGIC));
        assert_eq!(pin, format!("sha256:{}", hex::encode(sha256(&data))));
        assert!(
            !data
                .windows(43)
                .any(|s| s == text(&first["blobRef"]).as_bytes())
        );
        assert_eq!(run("inspect", pin)?["status"], "verified");
        assert_eq!(run("restore", "stale")?["status"], "quarantined");

        // A valid realm alone, missing, oversized, duplicated or transposed
        // frames and modified object bytes must fail even with matching pins.
        let next =
            |at: usize| at + 4 + u32::from_be_bytes(data[at..at + 4].try_into().unwrap()) as usize;
        let start = next(MAGIC.len());
        let middle = next(start);
        let after_pair = next(middle);
        assert_eq!(next(next(next(next(after_pair)))), data.len());
        let reject = |bytes: &[u8]| {
            fs::write(&path, bytes).unwrap();
            let forged = format!("sha256:{}", hex::encode(sha256(bytes)));
            assert!(run("restore", &forged).is_err());
            assert!(!target.exists());
        };
        reject(&data[MAGIC.len() + 4..start]);
        reject(&data[..middle]);
        reject(&[&data[..start], &u32::MAX.to_be_bytes()].concat());
        reject(&[&data[..middle], &data[start..middle], &data[after_pair..]].concat());
        reject(
            &[
                &data[..start],
                &data[middle..after_pair],
                &data[start..middle],
                &data[after_pair..],
            ]
            .concat(),
        );
        reject(&[&data[..], &[0]].concat());

        // A mutation after inspection must abort the installing transaction
        // after one good object, before making a target visible.
        fs::write(&path, &data).unwrap();
        let mut inspected = Archive::inspect(&path, &source.secret)?;
        let mut corrupt = data.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        reject(&corrupt);
        assert!(
            inspected
                .install(target.to_str().unwrap(), "", &source.secret)
                .is_err()
        );
        assert!(!target.exists());

        // The archived copy remains sufficient after deleting source objects.
        let db = Connection::open(dir.join("source/realm.sqlite")).unwrap();
        db.execute("DELETE FROM web5_dwn_object", []).unwrap();
        let missing = dir.join("missing.enc");
        assert!(Archive::capture(&missing, &dir.join("source"), "", &source.secret).is_err());
        assert!(!missing.exists());
        fs::write(&path, data).unwrap();
        assert_eq!(run("restore", pin)?["status"], "installed");
        let restored = Store::open(&target, "", &k)?;
        restored.dwn_tx(false, |state, objects| {
            let owner = &state["dwn"]["owner"];
            assert_eq!(owner["records"], json!([first, second, retired]));
            for (row, value) in [(&first, &left), (&second, &right)] {
                let item =
                    crate::dwn::read_stored(state, "owner", &json!({"id":row["id"]}), objects)?;
                assert!(item["ciphertext"] == value["ciphertext"]);
                assert!(item["receipt"] == value["receipt"]);
            }
            assert!(objects.get(text(&retired["receiptRef"]))?["receipt"] == deletion["receipt"]);
            let refs = &owner["transferProofs"]["selection"]["partRefs"];
            assert!(refs[0].is_null());
            assert_eq!(objects.get(text(&refs[1]))?, part_proof);
            assert_eq!(owner["uploads"], json!([]));
            assert_eq!(owner["grants"], json!([]));
            assert!(objects.get(&pending).is_err());
            assert!(objects.get(&pending_receipt).is_err());
            Ok(())
        })
    }
}
