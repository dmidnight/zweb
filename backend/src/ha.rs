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
    store.update(|s|{*s=json!({"profile":"zweb.wallet/1","auth":{"sessions":["old"],"approvals":["stale"],"requests":["request"]}});Ok(())}).unwrap();
    drop(store);
    let file = dir.join("copy.enc");
    let backup = recover_with("backup", &file, dir, &db.url, &k, |_| String::new()).unwrap();
    let restore = |digest: &str| {
        recover_with("restore", &file, dir, &db.url, &k, |key| match key {
            "WEB5_CURRENT_SNAPSHOT" => digest.to_owned(),
            "WEB5_WRITER_FENCED" => "yes".into(),
            "WEB5_RESTORE_DATABASE_URL" => target.clone(),
            _ => String::new(),
        })
    };
    assert_eq!(restore("wrong").unwrap()["status"], "quarantined");
    assert_eq!(
        restore(text(&backup["digest"])).unwrap()["status"],
        "installed"
    );
    assert!(restore(text(&backup["digest"])).is_err());
    let copy = Store::open(dir, &target, &k).unwrap().read().unwrap();
    for field in ["sessions", "approvals", "requests"] {
        assert_eq!(copy["auth"][field], json!([]));
    }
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
