//! Independent, append-only organization checkpoints. The IPC service verifies
//! the full sealed journal in memory but persists only digests and signatures.
use crate::common::*;
use rand::{RngCore, rngs::OsRng};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::{
    env, fs,
    io::{BufRead, BufReader, Read, Write},
    os::unix::{
        fs::{DirBuilderExt, FileTypeExt, OpenOptionsExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    time::Duration,
};
use subtle::ConstantTimeEq;

const LIMIT: usize = 64 * 1024 * 1024;
const STALE: &str = "Journal differs from witness. Restore the current history before writing.";
const FORK: &str = "Conflicting signed histories. This realm is frozen.";
fn down<T>(_: T) -> Error {
    err(503, "Required witness unavailable. Writes paused.")
}
fn nonce() -> String {
    let mut bytes = [0; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}
fn setting(name: &str) -> String {
    env::var(name).unwrap_or_default()
}
pub fn enabled() -> bool {
    !setting("WEB5_WITNESS_SOCKET").is_empty()
}
fn socket() -> Result<PathBuf> {
    check(enabled(), 503, "Missing witness socket")?;
    Ok(PathBuf::from(setting("WEB5_WITNESS_SOCKET")))
}
fn client_path(path: &Path) -> PathBuf {
    let mut out = path.as_os_str().to_os_string();
    out.push(".client");
    out.into()
}
fn config(path: &Path) -> Result<V> {
    let v: V = serde_json::from_slice(&fs::read(client_path(path)).map_err(down)?).map_err(down)?;
    let expected = setting("WEB5_WITNESS_PIN");
    check(
        text(&v["token"]).len() == 64
            && text(&v["token"]).bytes().all(|c| c.is_ascii_hexdigit())
            && text(&v["pin"])
                .strip_prefix("sha256:")
                .is_some_and(|id| id.len() == 64 && id.bytes().all(|c| c.is_ascii_hexdigit()))
            && (expected.is_empty() || v["pin"] == expected),
        503,
        "Unexpected witness pin",
    )?;
    Ok(v)
}
fn tree(h: &[Vec<u8>]) -> Vec<u8> {
    match h.len() {
        0 => sha256(&[]),
        1 => h[0].clone(),
        n => {
            let mid = n.next_power_of_two() / 2;
            let mut data = vec![1];
            data.extend(tree(&h[..mid]));
            data.extend(tree(&h[mid..]));
            sha256(&data)
        }
    }
}
fn root(realm: &V, events: &[V]) -> String {
    let leaves = events
        .iter()
        .enumerate()
        .map(|(index, e)| {
            let mut bytes = vec![0];
            bytes.extend(
                canonical(&json!({"realm":realm,"index":index,"digest":e["digest"]})).as_bytes(),
            );
            sha256(&bytes)
        })
        .collect::<Vec<_>>();
    format!("sha256:{}", hex::encode(tree(&leaves)))
}
fn signer(e: &V, authority: &str) -> String {
    e["body"]["signingKid"]
        .as_str()
        .unwrap_or(authority)
        .to_owned()
}
fn verify_sig(v: &V, pin: &str) -> Result<()> {
    let k = &v["publicKey"];
    check(
        v.as_object().is_some_and(|fields| fields.len() == 3)
            && k == &public_jwk(k)
            && valid_ml_dsa(k)
            && hash(k) == pin,
        409,
        "Unexpected witness public key",
    )?;
    check(
        verify_ml_dsa(k, canonical(&v["body"]).as_bytes(), text(&v["signature"])),
        409,
        "Invalid witness signature",
    )
}
fn check_receipt(book: &V, receipt: &V, pin: &str, expected_head: &str) -> Result<()> {
    verify_sig(receipt, pin)?;
    let b = &receipt["body"];
    let events = arr(&book["events"]);
    let last = events.last().ok_or_else(|| err(409, STALE))?;
    let authority = hash(&book["publicKey"]);
    check(
        b["type"] == "web5.witness.v1"
            && b["realm"] == book["realm"]
            && b["count"] == events.len()
            && b["head"] == book["head"]
            && b["head"] == last["digest"]
            && b["root"] == root(&book["realm"], events)
            && b["authority"] == authority
            && b["signer"] == signer(last, &authority)
            && (expected_head.is_empty() || b["head"] == expected_head),
        409,
        STALE,
    )
}
pub fn verify_witness(book: &V, pin: &str, expected_head: &str) -> Result<()> {
    check_receipt(book, &book["witness"], pin, expected_head)
}

struct Identity {
    key: V,
    public: V,
    pin: String,
    token: String,
}
impl Identity {
    fn sign(&self, b: V) -> Result<V> {
        let signature = sign_ml_dsa(&self.key, canonical(&b).as_bytes())?;
        Ok(json!({"body":b,"signature":signature,"publicKey":self.public}))
    }
}
struct Recorder {
    db: Connection,
    id: Identity,
}
fn protect(path: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(path)
        .map_err(down)?;
    let md = fs::symlink_metadata(path).map_err(down)?;
    check(
        md.is_dir() && md.permissions().mode() & 0o077 == 0,
        503,
        "Witness directories require mode 0700",
    )
}
impl Recorder {
    fn open(dir: &Path, sock: &Path) -> Result<Self> {
        let ipc = sock.parent().ok_or_else(|| down(()))?;
        check(
            !dir.as_os_str().is_empty() && dir != ipc,
            503,
            "Provide separate witness and IPC directories",
        )?;
        protect(dir)?;
        protect(ipc)?;
        let file = dir.join("checkpoints.sqlite");
        let client = client_path(sock);
        check(
            file.exists() || !client.exists(),
            503,
            "Witness database missing. Restore backup.",
        )?;
        let db = Connection::open(file).map_err(down)?;
        db.execute_batch("PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=3000;
    CREATE TABLE IF NOT EXISTS identity (id INTEGER PRIMARY KEY, privateKey TEXT, token TEXT);
    CREATE TABLE IF NOT EXISTS checkpoints (realm TEXT, seq INTEGER, receipt TEXT, PRIMARY KEY(realm,seq));
    CREATE TABLE IF NOT EXISTS incidents (realm TEXT PRIMARY KEY, prior TEXT, conflicting TEXT);").map_err(down)?;
        let row: Option<(String, String)> = db
            .query_row(
                "SELECT privateKey,token FROM identity WHERE id=1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(down)?;
        let (key, token) = if let Some((j, t)) = row {
            let k: V = serde_json::from_str(&j).map_err(down)?;
            (k, t)
        } else {
            let empty: bool = db
                .query_row("SELECT NOT EXISTS(SELECT 1 FROM checkpoints)", [], |r| {
                    r.get(0)
                })
                .map_err(down)?;
            check(!client.exists() && empty, 503, "Witness identity missing")?;
            let k = gen_jwk();
            let t = nonce();
            db.execute(
                "INSERT INTO identity VALUES (1,?,?)",
                params![k.to_string(), t],
            )
            .map_err(down)?;
            (k, t)
        };
        // Never repurpose another algorithm's secret seed or publish an
        // unverified pin when reopening a witness with a missing IPC volume.
        let public = signing_public_jwk(&key)?;
        check(
            key.as_object().is_some_and(|v| v.len() == 4),
            503,
            "Invalid witness identity",
        )?;
        let pin = hash(&public);
        if !client.exists() {
            let mut f = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o400)
                .open(client)
                .map_err(down)?;
            f.write_all(canonical(&json!({"token":token,"pin":pin})).as_bytes())
                .map_err(down)?;
            f.sync_all().map_err(down)?;
        }
        let c = config(sock)?;
        check(
            c["pin"] == pin && c["token"] == token,
            503,
            "Witness key changed",
        )?;
        Ok(Self {
            db,
            id: Identity {
                key,
                public,
                pin,
                token,
            },
        })
    }
    fn record(&mut self, op: &str, book: &V) -> Result<V> {
        let realm = text(&book["realm"]);
        let events = arr(&book["events"]);
        let count = events.len();
        check(!realm.is_empty() && count > 0, 409, STALE)?;
        let authority = hash(&book["publicKey"]);
        crate::kernel::verify(book, &authority, "")?;
        let id = &self.id;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(down)?;
        let frozen: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM incidents WHERE realm=?)",
                [realm],
                |r| r.get(0),
            )
            .map_err(down)?;
        check(!frozen, 409, FORK)?;
        let last: Option<(i64, String)> = tx
            .query_row(
                "SELECT seq,receipt FROM checkpoints WHERE realm=? ORDER BY seq DESC LIMIT 1",
                [realm],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(down)?;
        let mut prior = 0;
        let mut previous = V::Null;
        let make = |size: usize, previous: &V| json!({"type":"web5.witness.v1","realm":realm,"count":size,"root":root(&book["realm"],&events[..size]),"head":events[size-1]["digest"],"signer":signer(&events[size-1],&authority),"authority":authority,"previous":previous,"at":now()});
        if let Some((n, data)) = last {
            let n = usize::try_from(n).map_err(down)?;
            let receipt: V = serde_json::from_str(&data).map_err(down)?;
            verify_sig(&receipt, &id.pin)?;
            check(
                n > 0 && receipt["body"]["count"] == n && receipt["body"]["realm"] == realm,
                503,
                "Damaged checkpoint",
            )?;
            prior = n;
            previous = V::String(hash(&receipt));
            let size = n.min(count);
            let common = if size == n {
                receipt.clone()
            } else {
                let data: String = tx
                    .query_row(
                        "SELECT receipt FROM checkpoints WHERE realm=? AND seq=?",
                        params![realm, i64::try_from(size).map_err(down)?],
                        |r| r.get(0),
                    )
                    .map_err(down)?;
                let prior: V = serde_json::from_str(&data).map_err(down)?;
                verify_sig(&prior, &id.pin)?;
                prior
            };
            let body = &common["body"];
            if body["authority"] != authority
                || body["head"] != events[size - 1]["digest"]
                || body["root"] != root(&book["realm"], &events[..size])
            {
                if op == "inspect" {
                    return Err(err(409, STALE));
                }
                let mut conflict = make(count, &previous);
                conflict["type"] = json!("web5.witness.conflict.v1");
                tx.execute(
                    "INSERT INTO incidents VALUES(?,?,?)",
                    params![realm, data, id.sign(conflict)?.to_string()],
                )
                .map_err(down)?;
                tx.commit().map_err(down)?;
                return Err(err(409, FORK));
            }
            if n == count {
                check_receipt(book, &receipt, &id.pin, "")?;
                tx.commit().map_err(down)?;
                return Ok(receipt);
            }
        }
        check(
            (op == "bootstrap" && prior == 0) || (op == "next" && count == prior + 1),
            409,
            STALE,
        )?;
        let mut result = V::Null;
        for size in prior + 1..=count {
            let mut b = make(size, &previous);
            if op == "bootstrap" {
                b["imported"] = V::Bool(true)
            }
            result = id.sign(b)?;
            tx.execute(
                "INSERT INTO checkpoints VALUES(?,?,?)",
                params![
                    realm,
                    i64::try_from(size).map_err(down)?,
                    result.to_string()
                ],
            )
            .map_err(down)?;
            previous = V::String(hash(&result));
        }
        tx.commit().map_err(down)?;
        Ok(result)
    }
}
fn call(path: &Path, op: &str, book: &V) -> Result<V> {
    let c = config(path)?;
    let challenge = nonce();
    let payload =
        serde_json::to_vec(&json!({"nonce":challenge,"op":op,"book":book})).map_err(down)?;
    check(payload.len() <= LIMIT, 503, "Journal exceeds witness limit")?;
    let client = reqwest::blocking::Client::builder()
        .no_proxy()
        .unix_socket(path.to_owned())
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(down)?;
    let response = client
        .post("http://localhost/")
        .bearer_auth(text(&c["token"]))
        .body(payload)
        .send()
        .map_err(down)?;
    let status = response.status().as_u16();
    let mut buf = Vec::new();
    response.take(32769).read_to_end(&mut buf).map_err(down)?;
    check(buf.len() <= 32768, 503, "Witness response exceeds limit")?;
    let msg: V = serde_json::from_slice(&buf).map_err(down)?;
    if status != 200 {
        return Err(err(
            if status == 409 { 409 } else { 503 },
            text(&msg["error"]),
        ));
    }
    let pin = text(&c["pin"]);
    verify_sig(&msg, pin)?;
    let body = &msg["body"];
    check(
        body["op"] == op && body["nonce"] == challenge,
        503,
        "Unexpected witness challenge",
    )?;
    let receipt = &body["receipt"];
    if !book.is_null() {
        check_receipt(book, receipt, pin, "")?
    }
    Ok(receipt.clone())
}
fn exchange(op: &str, book: &V) -> Result<V> {
    if !enabled() {
        check(
            book["witness"].is_null() && setting("WEB5_WITNESS_PIN").is_empty(),
            503,
            "Required witness not configured",
        )?;
        return Ok(V::Null);
    }
    call(&socket()?, op, book)
}
pub fn health() -> Result<()> {
    call(&socket()?, "check", &V::Null).map(|_| ())
}
pub fn pin() -> Result<String> {
    health()?;
    Ok(text(&config(&socket()?)?["pin"]).to_owned())
}
pub fn inspect_prior(book: &V) -> Result<bool> {
    Ok(!exchange("inspect", book)?.is_null())
}
pub fn assert_prior(book: &V) -> Result<V> {
    exchange("prior", book)
}
pub fn witness_next(book: &V) -> Result<V> {
    exchange("next", book)
}
pub fn bootstrap(book: &V, authority: &str, expected_head: &str) -> Result<V> {
    check(
        book["witness"].is_null() && !expected_head.is_empty() && !authority.is_empty(),
        409,
        "Expected unwitnessed journal with independent trust pins",
    )?;
    crate::kernel::verify(book, authority, expected_head)?;
    Recorder::open(Path::new(&setting("WEB5_WITNESS_DIR")), &socket()?)?.record("bootstrap", book)
}

// A private, single-request HTTP endpoint. Only fixed-length authenticated
// requests are accepted. The IPC listener is never exposed on a TCP port.
fn receive(rec: &mut Recorder, stream: &mut UnixStream) -> Result<V> {
    let mut input = BufReader::new(stream);
    let mut headers = Vec::new();
    let mut size = None;
    let mut auth = false;
    loop {
        let start = headers.len();
        let n = input
            .by_ref()
            .take((16384 - start) as u64)
            .read_until(b'\n', &mut headers)
            .map_err(down)?;
        check(n > 0 && headers.len() < 16384, 400, "Invalid HTTP header")?;
        let line = std::str::from_utf8(&headers[start..])
            .map_err(down)?
            .trim_end();
        if start == 0 {
            check(line == "POST / HTTP/1.1", 403, "Invalid endpoint")?;
            continue;
        }
        if line.is_empty() {
            break;
        }
        let (key, value) = line
            .split_once(':')
            .ok_or_else(|| err(400, "Invalid HTTP header"))?;
        let value = value.trim();
        match key.to_ascii_lowercase().as_str() {
            "content-length" => {
                check(size.is_none(), 400, "Duplicate content length")?;
                size = Some(value.parse::<usize>().map_err(down)?);
            }
            "transfer-encoding" => return Err(err(400, "Unsupported encoding")),
            "authorization" => {
                auth = bool::from(
                    value
                        .as_bytes()
                        .ct_eq(format!("Bearer {}", rec.id.token).as_bytes()),
                )
            }
            _ => {}
        }
    }
    check(auth, 403, "Unauthorized")?;
    let len = size.ok_or_else(|| err(400, "Missing content length"))?;
    check(len <= LIMIT, 413, "Journal exceeds witness limit")?;
    let mut data = vec![0; len];
    input.read_exact(&mut data).map_err(down)?;
    let request: V = serde_json::from_slice(&data).map_err(down)?;
    let challenge = text(&request["nonce"]);
    let op = text(&request["op"]);
    check(
        challenge.len() == 64
            && challenge.bytes().all(|v| v.is_ascii_hexdigit())
            && matches!(op, "inspect" | "prior" | "check" | "next"),
        400,
        "Invalid request",
    )?;
    let receipt = if op == "check" {
        V::Null
    } else {
        rec.record(op, &request["book"])?
    };
    rec.id
        .sign(json!({"op":op,"nonce":challenge,"receipt":receipt}))
}
fn handle_stream(rec: &mut Recorder, mut stream: UnixStream) -> Result<()> {
    let timeout = Some(Duration::from_secs(15));
    stream.set_read_timeout(timeout).map_err(down)?;
    stream.set_write_timeout(timeout).map_err(down)?;
    let (status, body) = match receive(rec, &mut stream) {
        Ok(v) => (200, v),
        Err(e) => {
            let code = if e.message == FORK {
                "witnessFork"
            } else if e.message == STALE {
                "witnessStale"
            } else if e.status == 409 {
                "invalidJournal"
            } else {
                "witnessUnavailable"
            };
            (e.status, json!({"error":e.message,"code":code}))
        }
    };
    let data = body.to_string();
    let reason = if status == 200 { "OK" } else { "Error" };
    write!(stream,"HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{data}",data.len()).map_err(down)
}
pub fn serve() -> Result<()> {
    let path = socket()?;
    let mut rec = Recorder::open(Path::new(&setting("WEB5_WITNESS_DIR")), &path)?;
    if let Ok(md) = fs::symlink_metadata(&path) {
        check(md.file_type().is_socket(), 503, "Invalid witness socket")?;
        match UnixStream::connect(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                fs::remove_file(&path).map_err(down)?
            }
            _ => return Err(err(503, "Witness socket is already in use")),
        }
    }
    let listener = UnixListener::bind(&path).map_err(down)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).map_err(down)?;
    eprintln!("Witness pin {}", rec.id.pin);
    for stream in listener.incoming() {
        let _ = handle_stream(&mut rec, stream.map_err(down)?);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn journal(key: &V, prior: Option<&V>, labels: &[&str]) -> V {
        let mut head = prior.map(|b| b["head"].clone()).unwrap_or(V::Null);
        let state = json!({"note":"é".repeat(50_000)});
        let actor = b64(&sha256(b"person"));
        let mut events = prior
            .map(|b| arr(&b["events"]).to_vec())
            .unwrap_or_default();
        for label in labels {
            let (id, command, request) = if events.is_empty() {
                (
                    "genesis",
                    json!({"type":"org.create","name":label}),
                    json!(["web5.command.v1","/api/org/create",{"name":label}]),
                )
            } else {
                (
                    *label,
                    json!({"type":"example"}),
                    json!(["web5.command.v1","/api/org/command",{"id":label,"head":head,"realm":"realm","cmd":{"type":"example"}}]),
                )
            };
            let proof = crate::auth::tests::signed_approval(&actor, &hash(&request));
            let body = json!({"seq":events.len()+1,"id":id,"realm":"realm","actor":actor,"time":"2026-12-01T00:00:00.000Z","command":command,"proof":proof,"stateDigest":hash(&state),"previous":head});
            head = json!(hash(&body));
            events.push(json!({"body":body,"digest":head,"signature":sign_ml_dsa(key,canonical(&body).as_bytes()).unwrap()}));
        }
        let summary =
            json!({"profile":"web5-local/1","realm":"realm","head":head,"count":events.len()});
        let mut out = summary.clone();
        out.as_object_mut().unwrap().remove("count");
        out["publicKey"] = public_jwk(key);
        out["seal"] = json!(sign_ml_dsa(key, canonical(&summary).as_bytes()).unwrap());
        out["state"] = state;
        out["events"] = V::Array(events);
        out
    }
    #[test]
    fn stable_tree_matches_node() {
        let v = json!([{"digest":"a"},{"digest":"b"},{"digest":"c"}]);
        assert_eq!(
            root(&json!("r"), arr(&v)),
            "sha256:7f5dc8151898d0f7e0bbaa67b71d4e6c97aeb7850f042ef8b5c3a47daa4d8f9b"
        );
    }
    #[test]
    fn signed_restart_rollback_and_fork() {
        let tmp = tempfile::tempdir().unwrap();
        let ipc = tmp.path().join("ipc/s");
        let dir = tmp.path().join("db");
        let key = gen_jwk();
        let first = journal(&key, None, &["one"]);
        let second = journal(&key, Some(&first), &["two"]);
        let other = journal(&key, Some(&first), &["fork"]);
        let mut rec = Recorder::open(&dir, &ipc).unwrap();
        assert!(rec.record("next", &second).is_err());
        let a = rec.record("next", &first).unwrap();
        let b = rec.record("next", &second).unwrap();
        assert_eq!(b["body"]["previous"], hash(&a));
        drop(rec);
        let mut rec = Recorder::open(&dir, &ipc).unwrap();
        check_receipt(&second, &b, &rec.id.pin, "").unwrap();
        assert_eq!(rec.record("next", &second).unwrap(), b);
        assert!(rec.record("prior", &first).is_err());
        assert!(rec.record("inspect", &other).is_err());
        assert_eq!(rec.record("inspect", &second).unwrap(), b);
        assert!(rec.record("next", &other).is_err());
        drop(rec);
        let mut rec = Recorder::open(&dir, &ipc).unwrap();
        assert_eq!(rec.record("prior", &second).unwrap_err().message, FORK);
    }
    #[test]
    fn socket_auth_and_large_body() {
        let tmp = tempfile::Builder::new()
            .prefix("ww")
            .tempdir_in("/tmp")
            .unwrap();
        let ipc = tmp.path().join("ipc/s");
        let mut rec = Recorder::open(&tmp.path().join("db"), &ipc).unwrap();
        let listen = UnixListener::bind(&ipc).unwrap();
        let worker = std::thread::spawn(move || {
            let (stream, _) = listen.accept().unwrap();
            handle_stream(&mut rec, stream).unwrap();
        });
        let first = journal(&gen_jwk(), None, &["one"]);
        let signed = call(&ipc, "next", &first).unwrap();
        assert_eq!(signed["body"]["head"], first["head"]);
        worker.join().unwrap()
    }

    #[test]
    fn reject_classical_witness_even_with_matching_pin() {
        let vector = json!({
           "body":{"count":1,"head":"sha256:a","realm":"legacy"},
           "signature":"hUBB_lfrucN0UmPpTHZsy91ytwJDMg3h9iQtVmRvGlWO2zPId7XJI3aa6gYHXuJ4IZH2mQp-wVJikz1k-AVVAw",
           "publicKey":{"crv":"Ed25519","x":"dPrLEURMq0o9brWmEP-bgtP6tvLvzZiQCePXENqXu2U","kty":"OKP"}
        });
        assert!(verify_sig(&vector, &hash(&vector["publicKey"])).is_err());
    }
    #[test]
    fn witness_checks_profile_pin_and_payload() -> Result<()> {
        let tmp = tempfile::tempdir().unwrap();
        let rec = Recorder::open(&tmp.path().join("db"), &tmp.path().join("ipc/s"))?;
        let mut receipt = rec
            .id
            .sign(json!({"count":1,"head":"sha256:a","realm":"test"}))?;
        let pin = &rec.id.pin;
        assert_eq!(receipt["publicKey"]["alg"], "ML-DSA-65");
        assert_eq!(unb64(text(&receipt["publicKey"]["pub"]))?.len(), 1952);
        assert_eq!(unb64(text(&receipt["signature"]))?.len(), 3309);
        verify_sig(&receipt, pin)?;
        assert!(verify_sig(&receipt, "untrusted").is_err());
        let mut unexpected = receipt.clone();
        unexpected["extra"] = json!("unsigned");
        assert!(verify_sig(&unexpected, pin).is_err());
        let mut altered = receipt.clone();
        altered["publicKey"]["priv"] = json!(token(32));
        assert!(verify_sig(&altered, &hash(&altered["publicKey"])).is_err());
        receipt["body"]["count"] = json!(2);
        assert!(verify_sig(&receipt, pin).is_err());
        Ok(())
    }
    #[test]
    fn mismatched_key_on_disk_never_replaces_pin() -> Result<()> {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("db");
        let path = tmp.path().join("ipc/s");
        let rec = Recorder::open(&dir, &path)?;
        let trusted = config(&path)?;
        let mut wrong = rec.id.key.clone();
        wrong["priv"] = json!(token(32));
        rec.db
            .execute(
                "UPDATE identity SET privateKey=? WHERE id=1",
                [wrong.to_string()],
            )
            .unwrap();
        drop(rec);
        assert!(Recorder::open(&dir, &path).is_err());
        assert_eq!(config(&path)?, trusted);
        Ok(())
    }
    #[test]
    fn explicit_import_is_visible_and_cannot_roll_back() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("ipc/s");
        let mut rec = Recorder::open(&tmp.path().join("db"), &path).unwrap();
        let key = gen_jwk();
        let two = journal(&key, None, &["one", "two"]);
        let receipt = rec.record("bootstrap", &two).unwrap();
        assert_eq!(receipt["body"]["imported"], true);
        assert_eq!(rec.record("inspect", &two).unwrap(), receipt);
        let third = rec
            .record("next", &journal(&key, Some(&two), &["three"]))
            .unwrap();
        assert_eq!(third["body"]["previous"], hash(&receipt));
        assert!(rec.record("bootstrap", &two).is_err());
    }
}
