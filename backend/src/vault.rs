//! Encrypted evidence, with a separately durable key-share and retention ledger.
//! All key files and stored payloads retain the original vault/1 encoding.
use crate::{common::*, governance, witness};
use aes_gcm::{
    aead::{Aead, Payload},
    Aes256Gcm, KeyInit, Nonce,
};
use rand::RngCore;
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
};
use zeroize::Zeroizing;

fn invalid() -> Error {
    err(422, "Invalid evidence request.")
}
fn unavailable() -> Error {
    err(404, "Evidence unavailable.")
}
fn io_error(_: std::io::Error) -> Error {
    err(503, "Vault storage unavailable.")
}
fn directory(data_dir: &Path) -> Result<PathBuf> {
    let dir = std::env::var_os("WEB5_VAULT_DIR")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| data_dir.join("vaultkeys"));
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .map_err(io_error)?;
    let st = fs::symlink_metadata(&dir).map_err(io_error)?;
    check(
        st.is_dir() && st.mode() & 0o077 == 0,
        503,
        "Vault directory must be private.",
    )?;
    Ok(dir)
}
fn filename(dir: &Path, row: &V) -> Result<PathBuf> {
    let id = text(&row["id"]);
    require(
        id.len() == 36
            && id
                .bytes()
                .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f' | b'-')),
        "Invalid artifact identifier.",
    )?;
    Ok(dir.join(format!("{id}.key")))
}
fn persist(dir: &Path, row: &V, entry: &V) -> Result<()> {
    let path = filename(dir, row)?;
    let mut tmp = tempfile::Builder::new()
        .suffix(".tmp")
        .tempfile_in(dir)
        .map_err(io_error)?;
    tmp.write_all(entry.to_string().as_bytes())
        .map_err(io_error)?;
    tmp.as_file().sync_all().map_err(io_error)?;
    tmp.persist(path).map_err(|e| io_error(e.error))?;
    File::open(dir).and_then(|f| f.sync_all()).map_err(io_error)
}
fn binding(row: &V) -> String {
    hash(&json!([
        "vault/1",
        row["id"],
        row["realm"],
        row["roles"],
        row["expiresAt"],
        row["custodian"],
        row["createdAt"]
    ]))
}
fn record(dir: &Path, row: &V) -> Result<V> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(filename(dir, row)?)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(json!({"status":"missing"}))
        }
        Err(_) => return Ok(json!({"status":"corrupt"})),
    };
    let r: V = serde_json::from_reader(file).unwrap_or(V::Null);
    if r["binding"] != binding(row)
        || !r["version"].is_i64()
        || num(&r["version"]) < num(&row["version"])
        || (r["version"] == row["version"] && r["held"] != row["held"])
        || !r["held"].is_boolean()
    {
        return Ok(json!({"status":"corrupt"}));
    }
    Ok(r)
}
fn encrypt(value: &[u8], key: &[u8], aad: &str) -> Result<String> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| invalid())?;
    let iv = rand::random::<[u8; 12]>();
    let mut out = iv.to_vec();
    out.extend(
        cipher
            .encrypt(
                &Nonce::from(iv),
                Payload {
                    msg: value,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| invalid())?,
    );
    Ok(b64(&out))
}
fn decrypt(data: &V, key: &[u8], aad: &str) -> Result<Vec<u8>> {
    let bytes = unb64(text(data))?;
    let iv: [u8; 12] = bytes
        .get(..12)
        .ok_or_else(invalid)?
        .try_into()
        .map_err(|_| invalid())?;
    Aes256Gcm::new_from_slice(key)
        .map_err(|_| invalid())?
        .decrypt(
            &Nonce::from(iv),
            Payload {
                msg: &bytes[12..],
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| invalid())
}
fn xor(a: &[u8], b: &[u8]) -> Result<Vec<u8>> {
    if a.len() != 32 || b.len() != 32 {
        return Err(invalid());
    }
    Ok(a.iter().zip(b).map(|(x, y)| x ^ y).collect())
}
fn new_key() -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(&mut key[..]);
    key
}
fn wrap(row: &V, key: &[u8]) -> Result<V> {
    let kek = new_key();
    let part = xor(&kek[..], &unb64(text(&row["mask"]))?)?;
    Ok(json!({"part":b64(&part),"wrapped":encrypt(key,&kek[..],&binding(row))?}))
}
fn unwrap_key(row: &V, r: &V) -> Result<Zeroizing<Vec<u8>>> {
    let kek = Zeroizing::new(xor(&unb64(text(&r["part"]))?, &unb64(text(&row["mask"]))?)?);
    decrypt(&r["wrapped"], &kek, &binding(row)).map(Zeroizing::new)
}
fn payload(row: &V, r: &V) -> Result<V> {
    let key = unwrap_key(row, r)?;
    let bytes = Zeroizing::new(decrypt(&row["ciphertext"], &key, &binding(row))?);
    let data: V = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    if data["commitment"] != hash(&json!([data["salt"], data["content"]])) {
        return Err(invalid());
    }
    Ok(data)
}
fn log(audit: &mut V, row: &V, action: &str, actor: &V, at: &str, proof: &V) {
    let previous = arr(audit).last().map(|a| &a["digest"]);
    let mut entry = json!({"realm":row["realm"],"id":row["id"],"version":row["version"],"action":action,"actor":actor,"at":at,"previous":previous});
    if !proof.is_null() {
        entry["proof"] = proof.clone()
    }
    entry["digest"] = json!(hash(&entry));
    push(audit, entry);
}
// The durable tombstone must precede removal from the restorable snapshot.
fn suppress(audit: &mut V, dir: &Path, row: &mut V, r: &V, at: &str) -> Result<()> {
    let mut tomb = r.clone();
    if r["deletedAt"].is_null() {
        tomb = json!({"binding":binding(row),"version":num(&r["version"])+1,"held":false,"deletedAt":at});
        persist(dir, row, &tomb)?;
    }
    row["held"] = json!(false);
    row["version"] = tomb["version"].clone();
    row["deletedAt"] = tomb["deletedAt"].clone();
    *row = omit(row, &["mask", "ciphertext"]);
    log(audit, row, "suppressed", &V::Null, at, &V::Null);
    Ok(())
}
fn inspect(audit: &mut V, dir: &Path, row: &mut V, at: &str) -> Result<V> {
    if !row["deletedAt"].is_null() {
        return Ok(json!({"status":"expired"}));
    }
    let r = record(dir, row)?;
    if !r["status"].is_null() {
        return Ok(r);
    }
    if !r["deletedAt"].is_null() || (r["held"] != true && text(&row["expiresAt"]) <= at) {
        suppress(audit, dir, row, &r, at)?;
        return Ok(json!({"status":"expired"}));
    }
    row["held"] = r["held"].clone();
    row["version"] = r["version"].clone();
    Ok(r)
}
pub fn sweep(store: &Store, data_dir: &Path) -> Result<()> {
    if arr(&store.read()?["vault"]["rows"]).is_empty() {
        return Ok(());
    }
    let dir = directory(data_dir)?;
    store.update(|db| {
        let at = now();
        let vault = &mut db["vault"];
        let mut audit = vault["audit"].take();
        for row in vault["rows"].as_array_mut().ok_or_else(invalid)? {
            inspect(&mut audit, &dir, row, &at)?;
        }
        vault["audit"] = audit;
        Ok(())
    })
}
fn describe(row: &V, status: &str, data: &V) -> V {
    let mut item = json!({"status":status});
    for field in [
        "id",
        "realm",
        "custodian",
        "roles",
        "version",
        "held",
        "expiresAt",
        "createdAt",
    ] {
        item[field] = row[field].clone()
    }
    if !data.is_null() {
        for field in ["title", "purpose", "commitment"] {
            item[field] = data[field].clone()
        }
    }
    item
}
fn admit(
    vault: &mut V,
    dir: &Path,
    input: &V,
    actor: &V,
    at: &str,
    roles: &V,
    proof: &V,
) -> Result<V> {
    for (name, max) in [("title", 160), ("purpose", 200), ("content", 100000)] {
        let s = text(&input[name]);
        if s.trim().is_empty() || s.encode_utf16().count() > max {
            return Err(invalid());
        }
    }
    let expiry = parse_time(&input["expiresAt"]);
    if !input["expiresAt"].is_string()
        || text(&input["content"]).len() > 100000
        || expiry <= parse_time(&json!(at))
    {
        return Err(invalid());
    }
    let selected = arr(&input["roles"]);
    require(
        !selected.is_empty()
            && selected
                .iter()
                .enumerate()
                .all(|(i, a)| has(roles, text(a)) && !selected[..i].contains(a))
            && selected.iter().any(|a| has(&actor["roles"], text(a))),
        "Include a current role of your own.",
    )?;
    let mut row = json!({"id":uuid(),"realm":input["realm"],"roles":selected,"custodian":actor["id"],"expiresAt":iso(expiry),"held":false,"createdAt":at,"version":1,"mask":token(32)});
    let salt = token(32);
    let data = json!({"title":input["title"],"purpose":input["purpose"],"content":input["content"],"salt":salt,"commitment":hash(&json!([salt,input["content"]])),"proof":proof});
    let key = new_key();
    row["ciphertext"] = json!(encrypt(
        Zeroizing::new(data.to_string()).as_bytes(),
        &key[..],
        &binding(&row)
    )?);
    let entry = merge(
        &json!({"version":1,"held":false,"binding":binding(&row)}),
        &wrap(&row, &key[..])?,
    );
    persist(dir, &row, &entry)?;
    log(&mut vault["audit"], &row, "put", &actor["id"], at, &V::Null);
    let result = describe(&row, "available", &data);
    push(&mut vault["rows"], row);
    Ok(result)
}
fn change(dir: &Path, audit: &mut V, row: &mut V, r: &mut V, op: &str, at: &str) -> Result<()> {
    if op == "erase" {
        check(r["held"] != true, 409, "Release the hold before erasure.")?;
        return suppress(audit, dir, row, r, at);
    }
    if op == "rotate" {
        *r = merge(r, &wrap(row, &unwrap_key(row, r)?)?);
    } else {
        let hold = op == "hold";
        check(r["held"] != hold, 409, "Hold already in this state.")?;
        r["held"] = json!(hold);
    }
    r["version"] = json!(num(&r["version"]) + 1);
    if r["held"] != true && text(&row["expiresAt"]) <= at {
        return suppress(audit, dir, row, r, at);
    }
    persist(dir, row, r)?;
    row["held"] = r["held"].clone();
    row["version"] = r["version"].clone();
    Ok(())
}
fn operate(
    vault: &mut V,
    dir: &Path,
    input: &V,
    actor: &V,
    actors: &V,
    op: &str,
    at: &str,
    proof: &V,
) -> Result<V> {
    let manager = has(&actor["roles"], "owner") || has(&actor["roles"], "steward");
    let mut roles = json!([]);
    for person in arr(actors).iter().filter(|a| a["kind"] == "person") {
        for role in arr(&person["roles"]) {
            if !has(&roles, text(role)) {
                push(&mut roles, role.clone())
            }
        }
    }
    if op == "put" {
        return admit(vault, dir, input, actor, at, &roles, proof);
    }
    let query = if input["query"].is_null() {
        ""
    } else {
        input["query"].as_str().ok_or_else(invalid)?
    };
    if query.encode_utf16().count() > 256 {
        return Err(invalid());
    }
    let term = query.trim().to_lowercase();
    let mut audit = vault["audit"].take();
    let mut result = V::Null;
    let mut items = Vec::new();
    for row in vault["rows"].as_array_mut().ok_or_else(invalid)? {
        if row["realm"] != input["realm"]
            || (op != "search" && row["id"] != input["id"])
            || !arr(&row["roles"])
                .iter()
                .any(|v| has(&actor["roles"], text(v)))
        {
            continue;
        }
        let mut record = inspect(&mut audit, dir, row, at)?;
        let data = if record["status"].is_null() {
            payload(row, &record).unwrap_or_else(|_| {
                record["status"] = json!("corrupt");
                V::Null
            })
        } else {
            V::Null
        };
        if data.is_null() {
            if manager && term.is_empty() && op == "search" {
                items.push(describe(row, text(&record["status"]), &V::Null))
            }
            continue;
        }
        match op {
            "search" => {
                if ["title", "purpose", "content"]
                    .iter()
                    .any(|k| text(&data[*k]).to_lowercase().contains(&term))
                {
                    items.push(describe(row, "available", &data));
                    log(&mut audit, row, "search", &actor["id"], at, &V::Null);
                }
            }
            "read" => {
                if input["purpose"] != data["purpose"] {
                    return Err(unavailable());
                }
                result = merge(
                    &describe(row, "available", &data),
                    &json!({"content":data["content"],"salt":data["salt"]}),
                );
                log(&mut audit, row, "read", &actor["id"], at, &V::Null);
            }
            _ => {
                check(
                    input["version"] == row["version"],
                    409,
                    "Refresh before continuing.",
                )?;
                change(dir, &mut audit, row, &mut record, op, at)?;
                log(&mut audit, row, op, &actor["id"], at, proof);
                result = if row["deletedAt"].is_null() {
                    describe(row, "available", &data)
                } else {
                    describe(row, "expired", &V::Null)
                };
            }
        }
    }
    vault["audit"] = audit;
    if op == "search" {
        items.reverse();
        return Ok(json!({"items":items,"roles":roles,"canManage":manager}));
    }
    Ok(result)
}

pub fn handle(req: &mut Request) -> Result<V> {
    let op = req
        .path
        .strip_prefix("/api/vault/")
        .ok_or_else(unavailable)?;
    let fields: &[&str] = match op {
        "search" => &["realm", "query"],
        "read" => &["realm", "id", "purpose"],
        "put" => &["realm", "roles", "title", "purpose", "expiresAt", "content"],
        "rotate" | "hold" | "release" | "erase" => &["realm", "id", "version"],
        _ => return Err(err(404, "Unknown operation.")),
    };
    let input = &req.input;
    if !input
        .as_object()
        .is_some_and(|o| o.keys().all(|k| fields.contains(&k.as_str())))
    {
        return Err(invalid());
    }
    let dir = directory(&req.data_dir)?;
    let realm = text(&input["realm"]);
    let user = text(&req.user["id"]);
    let snapshot = req.store.read()?;
    let before = find(&snapshot["organizations"], "realm", realm).ok_or_else(unavailable)?;
    if user.is_empty()
        || req.check_user(&snapshot)?["id"] != user
        || !arr(&before["state"]["governance"]["actors"])
            .iter()
            .any(|a| a["kind"] == "person" && a["id"] == user)
    {
        return Err(unavailable());
    }
    if witness::enabled() || !before["witness"].is_null() {
        witness::inspect_prior(before)?;
    }
    let result = req.store.update(|db| {
        let at = now();
        check(req.check_user(db)?["id"] == user, 401, "Sign in again.")?;
        let book = find(&db["organizations"], "realm", realm).ok_or_else(unavailable)?;
        check(
            book["head"] == before["head"],
            409,
            "Membership changed. Refresh before continuing.",
        )?;
        let actors = governance::actors_at(&book["state"]["governance"], &at);
        let actor = find(&actors, "id", user)
            .filter(|a| a["kind"] == "person")
            .ok_or_else(unavailable)?;
        let proof = if matches!(op, "read" | "search") {
            V::Null
        } else {
            check(
                has(&actor["roles"], "owner") || has(&actor["roles"], "steward"),
                403,
                "Custodian required.",
            )?;
            let p = req.authorize(db)?;
            check(p["userId"] == user, 403, "Passkey approval required.")?;
            p
        };
        if db["vault"].is_null() {
            db["vault"] = json!({"rows":[],"audit":[]})
        }
        operate(
            &mut db["vault"],
            &dir,
            input,
            actor,
            &actors,
            op,
            &at,
            &proof,
        )
    })?;
    if result.is_null() {
        return Err(unavailable());
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    const T0: &str = "2026-01-01T00:00:00.000Z";
    const T1: &str = "2026-01-02T00:00:00.000Z";
    const T2: &str = "2026-01-03T00:00:00.000Z";

    fn store_one(dir: &Path) -> V {
        let mut vault = json!({"rows":[],"audit":[]});
        let input = json!({"realm":"team","content":"secret report","title":"private title","purpose":"audit","roles":["owner","reviewer"],"expiresAt":T1});
        let actor = json!({"id":"alice","roles":["owner"]});
        admit(
            &mut vault,
            dir,
            &input,
            &actor,
            T0,
            &input["roles"],
            &json!({"digest":"sealed digest"}),
        )
        .unwrap();
        vault
    }
    fn exec(dir: &Path, v: &mut V, op: &str, role: &str, at: &str) -> Result<V> {
        let actor = json!({"id":"member","kind":"person","roles":[role]});
        let row = &v["rows"][0];
        let input =
            json!({"id":row["id"],"realm":"team","purpose":"audit","version":row["version"]});
        operate(v, dir, &input, &actor, &json!([actor]), op, at, &V::Null)
    }
    #[test]
    fn legacy_aes256_gcm_artifact() {
        // Node crypto fixture. KEK = [1;32], DEK = [2;32].
        let row = json!({"id":"12345678-1234-1234-1234-123456789abc","realm":"team","roles":["reader"],"expiresAt":"2030-12-01T00:00:00.000Z","createdAt":"2020-12-01T00:00:00.000Z","custodian":"alice","mask":b64(&[0;32]),
    "ciphertext":"AgICAgICAgICAgICE-Yd5P6ZWWWWMVHZFvM9-v22FMaLjOFYJuqxAH3Zr0WeoTWZTGky5p6cnRTA55s5WQcbcLfFqBA__EKL-CT8Mx86NnKFnS9LqOv69IgaIonWVxXgmgDRPxLFnJktliTwz7aZoMEs4P8Y31nDYtxt-8pWAFUvDZW6YpraABOkvb0sbpElS4BBUok7XQHNb7ttsq-vJzIKkQyjo8ueZ4ypbHz7hQ5apelklkt1"});
        let r = json!({"part":b64(&[1;32]),"wrapped":"AQEBAQEBAQEBAQEBsHu4mGv1B_Hopw2frD5Mqx82bAZT_Vlgjw-OfKrwpy48d6twecz3ptRM7xS8Ug8x"});
        assert_eq!(
            binding(&row),
            "sha256:bc0ca421e9a02d92de3aa77b4f64a0432164e7c3bec18046b0a48463ec84826a"
        );
        assert_eq!(payload(&row, &r).unwrap()["content"], "example");
    }
    #[test]
    fn retention_ledger_survives_snapshot_restore() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let mut v = store_one(d);
        let before = v.clone();
        let old = record(d, &v["rows"][0]).unwrap();
        exec(d, &mut v, "rotate", "owner", T0).unwrap();
        assert_ne!(record(d, &v["rows"][0]).unwrap()["wrapped"], old["wrapped"]);
        exec(d, &mut v, "hold", "owner", T0).unwrap();
        v = before.clone();
        let held = exec(d, &mut v, "read", "reviewer", T2).unwrap();
        assert_eq!(held["held"], true);
        assert_eq!(held["version"], 3);
        assert_eq!(held["content"], "secret report");
        let mut attempt = v.clone();
        assert_eq!(
            exec(d, &mut attempt, "erase", "owner", T2)
                .unwrap_err()
                .status,
            409
        );
        let expired = exec(d, &mut v, "release", "owner", T2).unwrap();
        assert_eq!(expired["status"], "expired");
        v = before;
        assert!(exec(d, &mut v, "read", "reviewer", T0).unwrap().is_null());
        assert!(v["rows"][0]["ciphertext"].is_null() && v["rows"][0]["mask"].is_null());
        assert!(record(d, &v["rows"][0]).unwrap()["wrapped"].is_null());
    }
    #[test]
    fn role_filters_and_integrity() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let mut v = store_one(d);
        for hidden in ["secret report", "private title", "sealed digest"] {
            assert!(!v.to_string().contains(hidden))
        }
        assert_eq!(
            exec(d, &mut v, "search", "steward", T0).unwrap()["items"],
            json!([])
        );
        assert!(exec(d, &mut v, "read", "steward", T0).unwrap().is_null());
        assert_eq!(
            exec(d, &mut v, "search", "reviewer", T0).unwrap()["items"][0]["title"],
            "private title"
        );
        v["rows"][0]["ciphertext"] = json!("tamper");
        assert_eq!(
            exec(d, &mut v, "search", "owner", T0).unwrap()["items"][0]["status"],
            "corrupt"
        );
        assert_eq!(
            exec(d, &mut v, "search", "reviewer", T0).unwrap()["items"],
            json!([])
        );
        fs::remove_file(filename(d, &v["rows"][0]).unwrap()).unwrap();
        assert_eq!(
            exec(d, &mut v, "search", "owner", T0).unwrap()["items"][0]["status"],
            "missing"
        );
    }
    #[test]
    fn expiry_and_erasure() {
        for (op, at) in [("erase", T0), ("search", T1)] {
            let dir = tempfile::tempdir().unwrap();
            let d = dir.path();
            let mut v = store_one(d);
            exec(d, &mut v, op, "owner", at).unwrap();
            assert!(v["rows"][0]["ciphertext"].is_null());
            assert!(exec(d, &mut v, "read", "owner", T2).unwrap().is_null());
        }
    }
}
