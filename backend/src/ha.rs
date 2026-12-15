//! Explicitly invoked by scripts/ha.ts. Only disposable, randomly named databases.
use super::*;
use crate::{custody, journal, kernel, witness};
use std::{
    process::{Child, Command},
    thread::{self, sleep},
    time::Instant,
};

fn docker(args: &[&str]) -> String {
    let output = Command::new("docker").args(args).output().unwrap();
    assert!(output.status.success(), "docker {} failed", args[0]);
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}
struct Network(String);
impl Network {
    fn new() -> Self {
        Self(docker(&[
            "network",
            "create",
            &format!("web5-ha-{}", uuid()),
        ]))
    }
}
impl Drop for Network {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["network", "rm", &self.0])
            .output();
    }
}
struct Db {
    id: String,
    url: String,
}
impl Drop for Db {
    fn drop(&mut self) {
        let _ = Command::new("docker").args(["unpause", &self.id]).output();
        let _ = Command::new("docker")
            .args(["stop", "-t", "2", &self.id])
            .output();
    }
}
fn eventually(mut f: impl FnMut() -> bool) {
    let now = Instant::now();
    while !f() {
        assert!(now.elapsed().as_secs() < 40, "readiness timeout");
        sleep(Duration::from_millis(100));
    }
}
impl Db {
    fn new(net: &Network, password: &str, alias: &str, source: Option<&str>) -> Self {
        let pw = format!("POSTGRES_PASSWORD={password}");
        let auth = format!("PGPASSWORD={password}");
        let mut args = vec![
            "run",
            "--rm",
            "-d",
            "--network",
            &net.0,
            "--network-alias",
            alias,
            "--tmpfs",
            "/var/lib/postgresql/data",
            "-p",
            "127.0.0.1::5432",
            "-e",
            &pw,
            "-e",
            &auth,
            "postgres:17-alpine",
        ];
        let script;
        if let Some(source) = source {
            script = format!(
                r#"
 chown postgres:postgres "$PGDATA"
 chmod 0700 "$PGDATA"
 gosu postgres pg_basebackup -d "host={source} user=postgres application_name=ha_replica" -c fast -D "$PGDATA" -X stream -R
 exec gosu postgres postgres -D "$PGDATA""#
            );
            args.extend(["sh", "-ec", &script]);
        }
        let id = docker(&args);
        assert!(id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()));
        let mut db = Self {
            id,
            url: String::new(),
        };
        let port = docker(&["port", &db.id, "5432/tcp"]);
        let port = port
            .strip_prefix("127.0.0.1:")
            .unwrap()
            .parse::<u16>()
            .unwrap();
        db.url =
            format!("postgresql://postgres:{password}@127.0.0.1:{port}/postgres?connect_timeout=2");
        eventually(|| Client::connect(&db.url, NoTls).is_ok());
        db
    }
    fn client(&self) -> Client {
        Client::connect(&self.url, NoTls).unwrap()
    }
    fn store(&self, dir: &Path, k: &str) -> Store {
        Store::open(dir, &self.url, k).unwrap()
    }
    fn allow_followers(&self) {
        docker(&[
            "exec",
            &self.id,
            "sh",
            "-ec",
            r#"echo "host replication postgres all scram-sha-256" >> "$PGDATA/pg_hba.conf""#,
        ]);
        self.client()
            .query_one("SELECT pg_reload_conf()", &[])
            .unwrap();
    }
    fn sync(&self) {
        let mut c = self.client();
        for sql in [
            "ALTER SYSTEM SET synchronous_standby_names='FIRST 1 (ha_replica)'",
            "ALTER SYSTEM SET synchronous_commit='remote_apply'",
            "SELECT pg_reload_conf()",
        ] {
            c.batch_execute(sql).unwrap();
        }
        eventually(|| {
            !c.query(
                "SELECT pid FROM pg_stat_replication WHERE state='streaming' AND sync_state='sync'",
                &[],
            )
            .unwrap()
            .is_empty()
        });
        assert_eq!(
            self.client()
                .query_one("SHOW synchronous_commit", &[])
                .unwrap()
                .get::<_, String>(0),
            "remote_apply"
        );
    }
    fn raw(&self) -> Vec<u8> {
        self.client().query_one(SELECT, &[]).unwrap().get(0)
    }
    fn read_book(&self, key: &Secret) -> V {
        unseal(key, &self.raw()).unwrap()["state"]["organizations"][0].clone()
    }
}
struct Service(Child);
impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
#[test]
#[ignore = "private child services for the HA drill"]
fn service() {
    match std::env::var("HA_DRILL_CHILD").unwrap().as_str() {
        "signer" => custody::serve().unwrap(),
        "witness" => witness::serve().unwrap(),
        _ => panic!(),
    }
}
fn launch(name: &str) -> Service {
    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "storage::ha::service",
            "--nocapture",
        ])
        .env("HA_DRILL_CHILD", name)
        .spawn()
        .unwrap();
    let mut proc = Service(child);
    eventually(|| {
        assert!(proc.0.try_wait().unwrap().is_none());
        if name == "signer" {
            custody::health().is_ok()
        } else {
            witness::health().is_ok()
        }
    });
    proc
}
fn secret() -> String {
    hex::encode(rand::random::<[u8; 32]>())
}
// A full-size record and its signed object, shared with SQLite recovery tests.
pub(super) fn recovery_row(store: &Store, byte: u8, seq: u64, deleted: bool) -> (V, V) {
    let raw = vec![byte; 512 * 1024];
    let key = store.read_key(crate::dwn::PURPOSE).unwrap();
    let at = now();
    let mut row = json!({
        "id":format!("sha256:{}", hex::encode(sha256(&raw))),
        "bytes":raw.len(),"seq":seq,"createdAt":at,"deleted":deleted
    });
    let body = merge(
        &row,
        &json!({"profile":"zweb.storage/1","origin":"https://example.test","account":"owner","at":at}),
    );
    let signature = sign_ml_dsa(&key, canonical(&body).as_bytes()).unwrap();
    let receipt = json!({"body":body,"publicKeyJwk":public_jwk(&key),"signature":signature});
    let mut object = json!({"receipt":receipt});
    if !deleted {
        row["prefix"] = json!(b64(&raw[..8]));
        object["ciphertext"] = json!(b64(&raw));
    }
    (row, object)
}
#[test]
#[ignore = "runs only with a disposable Docker PostgreSQL container"]
fn recovery() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let k = secret();
    let net = Network::new();
    let db = Db::new(&net, &secret(), "primary", None);
    db.client().batch_execute("CREATE DATABASE target").unwrap();
    let target = db.url.replace("/postgres?", "/target?");
    let store = db.store(dir, &k);
    let (mut row, object) = recovery_row(&store, 1, 1, false);
    let (mut tombstone, deletion) = recovery_row(&store, 2, 2, true);
    let (mut pending, staged) = recovery_row(&store, 3, 3, false);
    let ciphertext = json!({"ciphertext":object["ciphertext"]});
    let receipt = json!({"receipt":object["receipt"]});
    store
        .dwn_tx(true, |s, objects| {
            row["blobRef"] = json!(objects.put(&ciphertext)?);
            row["receiptRef"] = json!(objects.put(&receipt)?);
            tombstone["receiptRef"] = json!(objects.put(&deletion)?);
            pending["blobRef"] = json!(objects.put(&json!({"ciphertext":staged["ciphertext"]}))?);
            pending["receiptRef"] = json!(objects.put(&json!({"receipt":staged["receipt"]}))?);
            *s = json!({
                "profile":"zweb.wallet/1",
                "auth":{"sessions":["old"],"approvals":["stale"],"requests":["request"],"links":[{"channel":"obsolete"}]},
                "dwn":{"owner":{
                    "head":2,"records":[row,tombstone],"grants":[{"session":"old","id":"obsolete"}],
                    "uploads":[{"session":"old","rows":[pending]}]
                }}
            });
            Ok(())
        })
        .unwrap();
    drop(store);
    let file = dir.join("copy.enc");
    let backup = recover_with("backup", &file, dir, &db.url, &k, |_| String::new()).unwrap();
    let restore_to = |digest: &str, destination: &str| {
        recover_with("restore", &file, dir, &db.url, &k, |key| match key {
            "WEB5_CURRENT_SNAPSHOT" => digest.to_owned(),
            "WEB5_WRITER_FENCED" => "yes".into(),
            "WEB5_RESTORE_DATABASE_URL" => destination.into(),
            _ => String::new(),
        })
    };
    let restore = |digest: &str| restore_to(digest, &target);
    assert_eq!(restore("wrong").unwrap()["status"], "quarantined");
    let archive = fs::read(&file).unwrap();
    let pin = text(&backup["digest"]);
    assert_eq!(pin, format!("sha256:{}", hex::encode(sha256(&archive))));
    // Even a matching external digest cannot authenticate damaged or extra frames.
    let reject = |bytes: &[u8]| {
        fs::write(&file, bytes).unwrap();
        let digest = format!("sha256:{}", hex::encode(sha256(bytes)));
        assert!(restore(&digest).is_err());
    };
    let mut damaged = archive.clone();
    *damaged.last_mut().unwrap() ^= 1;
    reject(&damaged);
    damaged.copy_from_slice(&archive);
    damaged.push(0);
    reject(&damaged);
    fs::write(&file, &archive).unwrap();
    // Even an empty, pre-existing object table disqualifies the destination.
    db.client()
        .batch_execute("CREATE DATABASE occupied")
        .unwrap();
    let occupied = db.url.replace("/postgres?", "/occupied?");
    let mut existing = Client::connect(&occupied, NoTls).unwrap();
    existing
        .batch_execute(
            "CREATE TABLE public.web5_dwn_object(ref TEXT PRIMARY KEY, payload BYTEA NOT NULL)",
        )
        .unwrap();
    assert!(restore_to(pin, &occupied).is_err());
    assert!(existing
        .query_one("SELECT to_regclass('public.web5_realm') IS NULL AND NOT EXISTS (SELECT 1 FROM public.web5_dwn_object)", &[])
        .unwrap()
        .get::<_, bool>(0));
    assert_eq!(restore(pin).unwrap()["status"], "installed");
    let mut target_db = Client::connect(&target, NoTls).unwrap();
    let saved = target_db
        .query_one(SELECT, &[])
        .unwrap()
        .get::<_, Vec<u8>>(0);
    assert!(restore(pin).is_err());
    assert_eq!(
        target_db
            .query_one(SELECT, &[])
            .unwrap()
            .get::<_, Vec<u8>>(0),
        saved
    );
    let mut object_count = || {
        target_db
            .query_one("SELECT count(*) FROM web5_dwn_object", &[])
            .unwrap()
            .get::<_, i64>(0)
    };
    assert_eq!(object_count(), 3);
    let restored = Store::open(dir, &target, &k).unwrap();
    let copy = restored.read().unwrap();
    assert!(copy["auth"]["links"].is_null());
    for field in ["sessions", "approvals", "requests"] {
        assert_eq!(copy["auth"][field], json!([]));
    }
    for field in ["uploads", "grants"] {
        assert!(arr(&copy["dwn"]["owner"][field]).is_empty());
    }
    assert_eq!(copy["dwn"]["owner"]["records"], json!([row, tombstone]));
    // A separate writer deletes the active pair after the reader has loaded metadata.
    // The reader must still see the same committed bytes and signed receipt.
    let writer = Store::open(dir, &target, &k).unwrap();
    restored
        .dwn_tx(false, |state, objects| {
            let rows = &state["dwn"]["owner"]["records"];
            let blob_ref = text(&rows[0]["blobRef"]);
            let receipt_ref = text(&rows[0]["receiptRef"]);
            writer.dwn_tx(true, |s, blobs| {
                s["dwn"]["owner"]["records"] = json!([tombstone]);
                blobs.remove(blob_ref)?;
                blobs.remove(receipt_ref)
            })?;
            assert!(objects.get(blob_ref)? == ciphertext);
            assert!(objects.get(receipt_ref)? == receipt);
            assert!(objects.get(text(&rows[1]["receiptRef"]))? == deletion);
            Ok(())
        })
        .unwrap();
    assert_eq!(
        restored.read().unwrap()["dwn"]["owner"]["records"],
        json!([tombstone])
    );
    assert_eq!(object_count(), 1);
    println!("DRILL PASSED recovery");
}
fn submit(store: &Store, realm: &str) -> Result<V> {
    journal::update_store(store, realm, |_, book, key| {
        let cmd = json!({"type":"member.invite","roles":["reviewer"],"tokenHash":hash(&json!(uuid())),"expiresAt":iso(millis()+3600000)});
        let owner = b64(&sha256(b"owner"));
        let digest = hash(&json!(["web5.command.v1","/api/org/invite",
            {"realm":realm,"head":book["head"],"roles":cmd["roles"]}]));
        let proof = crate::auth::tests::signed_approval(&owner, &digest);
        kernel::execute(
            book,
            key,
            &json!({"user":{"id":owner,"name":"Organizer"},"cmd":cmd,"id":uuid(),"head":book["head"],"proof":proof}),
        )
    })
}
#[test]
#[ignore = "requires scripts/ha.ts to provide fresh custody and witness directories"]
fn replication() {
    let temp = tempfile::tempdir().unwrap();
    let k = secret();
    let encryption = key(temp.path(), &k, false).unwrap();
    for var in [
        "WEB5_CUSTODY_DIR",
        "WEB5_WITNESS_DIR",
        "WEB5_WITNESS_SOCKET",
        "WEB5_CUSTODY_SOCKET",
    ] {
        let path = std::env::var(var).unwrap();
        assert!(path.starts_with("/tmp/web5-drill-") && !Path::new(&path).exists());
    }
    let signer = launch("signer");
    let recorder = launch("witness");
    let pin = witness::pin().unwrap();
    let net = Network::new();
    let password = secret();
    let primary = Db::new(&net, &password, "primary", None);
    primary.allow_followers();
    let secondary = Db::new(&net, &password, "standby", Some("primary"));
    primary.sync();
    let a = primary.store(temp.path(), &k);
    let b = primary.store(temp.path(), &k);
    a.update(|db| {
        *db = json!({"profile":"zweb.wallet/1"});
        Ok(())
    })
    .unwrap();
    let realm = uuid();
    let mut head = journal::update_store(&a, &realm, |_, _, key| {
        let owner = b64(&sha256(b"owner"));
        let digest =
            hash(&json!(["web5.command.v1","/api/org/create",{"name":"Availability exercise"}]));
        kernel::create(
            key,
            &json!({
            "realm":realm,"name":"Availability exercise","user":{"id":owner,"name":"Organizer"},
            "proof":crate::auth::tests::signed_approval(&owner,&digest)
            }),
        )
    })
    .unwrap();
    let fingerprint = hash(&head["publicKey"]);
    let old = secondary.read_book(&encryption);
    assert_eq!(head, old);
    let plaintext = b"Availability exercise";
    assert!(
        !secondary
            .raw()
            .windows(plaintext.len())
            .any(|s| s == plaintext)
    );
    assert_eq!(
        secondary
            .client()
            .batch_execute("UPDATE web5_realm SET slot=1 WHERE slot=1")
            .unwrap_err()
            .code()
            .unwrap()
            .code(),
        "25006"
    );
    for i in 0..10 {
        let next = submit(if i % 2 == 0 { &a } else { &b }, &realm).unwrap();
        witness::verify_witness(&next, &pin, text(&next["head"])).unwrap();
        assert_eq!(secondary.read_book(&encryption), next);
        head = next;
    }
    drop(signer);
    assert!(submit(&a, &realm).is_err());
    let _new_signer = launch("signer");
    drop(recorder);
    assert!(submit(&b, &realm).is_err());
    let _new_recorder = launch("witness");
    assert!(
        journal::update_store(&a, &realm, |_, _, _| Err(err(503, "Policy unavailable"))).is_err()
    );
    assert_eq!(b.read().unwrap()["organizations"][0], head);
    docker(&["pause", &secondary.id]);
    let pending = thread::spawn({
        let client = a.clone();
        let realm = realm.clone();
        move || submit(&client, &realm)
    });
    eventually(|| {
        !primary
            .client()
            .query(
                "SELECT pid FROM pg_stat_activity WHERE wait_event='SyncRep'",
                &[],
            )
            .unwrap()
            .is_empty()
    });
    assert!(!pending.is_finished());
    docker(&["unpause", &secondary.id]);
    head = pending.join().unwrap().unwrap();
    witness::verify_witness(&head, &pin, text(&head["head"])).unwrap();
    assert_eq!(secondary.read_book(&encryption), head);
    drop((a, b));
    let previous = primary.id.clone();
    drop(primary);
    assert!(docker(&["ps", "-q", "--filter", &format!("id={previous}")]).is_empty());
    let recovered = secondary.read_book(&encryption);
    assert_eq!(recovered, head);
    assert!(witness::inspect_prior(&recovered).unwrap());
    assert!(witness::inspect_prior(&old).is_err());
    kernel::verify(&recovered, &fingerprint, text(&head["head"])).unwrap();
    kernel::replay(&recovered).unwrap();
    assert!(
        secondary
            .client()
            .query_one("SELECT pg_promote(true,20)", &[])
            .unwrap()
            .get::<_, bool>(0)
    );
    secondary.allow_followers();
    let replacement = Db::new(&net, &password, "replacement", Some("standby"));
    secondary.sync();
    let promoted = secondary.store(temp.path(), &k);
    journal::recover(&promoted).unwrap();
    let resumed = submit(&promoted, &realm).unwrap();
    assert_eq!(
        arr(&resumed["events"]).last().unwrap()["body"]["previous"],
        head["head"]
    );
    witness::verify_witness(&resumed, &pin, text(&resumed["head"])).unwrap();
    assert_eq!(replacement.read_book(&encryption), resumed);
    println!("DRILL PASSED replication");
}
