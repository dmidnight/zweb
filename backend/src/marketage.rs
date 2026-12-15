//! Isolate the optional CL verifier from the authority. Keep issuer secrets,
//! birth dates, wallet secrets and proof bytes out of durable market state.
use crate::{common::*, market};
use std::{
    env, fs,
    io::{Read, Write},
    os::unix::fs::PermissionsExt,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
const TABLE: &str = "marketAgeChallenges";
static WORKERS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
struct Config {
    bin: PathBuf,
    key: V,
    pin: String,
}
fn configured_file(name: &str) -> Option<(PathBuf, u32)> {
    let path = PathBuf::from(env::var_os(name)?);
    let meta = fs::symlink_metadata(&path).ok()?;
    let mode = meta.permissions().mode();
    (path.is_absolute() && meta.is_file() && mode & 0o022 == 0).then_some((path, mode))
}
fn config() -> Option<Config> {
    let (bin, mode) = configured_file("ZWEB_PROOF_BIN")?;
    if mode & 0o111 == 0 {
        return None;
    }
    let (path, _) = configured_file("ZWEB_AGE_ISSUER_FILE")?;
    let mut bytes = Vec::new();
    fs::File::open(path)
        .ok()?
        .take(16385)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > 16384 {
        return None;
    }
    let file: V = serde_json::from_slice(&bytes).ok()?;
    let key = &file["publicKey"];
    let pin = hash(key);
    if !key["p_key"]["n"].is_string() || file != json!({"publicKey":key,"pin":pin}) {
        return None;
    }
    Some(Config {
        bin,
        key: key.clone(),
        pin,
    })
}
pub fn pin() -> Option<String> {
    config().map(|c| c.pin)
}
fn unavailable() -> Error {
    err(503, "Age verifier unavailable.")
}
fn verify(cfg: &Config, policy: &V, presentation: &V) -> Result<()> {
    let _permit = WORKERS
        .try_acquire()
        .map_err(|_| err(429, "Age verifier busy."))?;
    let command = serde_json::to_vec(&json!({"op":"verify","publicKey":cfg.key,
 "presentation":presentation,"policy":policy,"now":millis()/1000}))
    .map_err(|_| unavailable())?;
    require(command.len() <= 96 * 1024, "Proof too large.")?;
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut process = Command::new(&cfg.bin)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| unavailable())?;
    // Kill even if the child cannot read its input. The verifier accepts only one
    // command per invocation and emits a tiny fixed result on success.
    let mut stdin = process.stdin.take().expect("piped verifier input");
    let writer = match std::thread::Builder::new().spawn(move || stdin.write_all(&command)) {
        Ok(task) => task,
        Err(_) => {
            let _ = process.kill();
            let _ = process.wait();
            return Err(unavailable());
        }
    };
    let exchange = (|| -> Result<()> {
        loop {
            if Instant::now() >= deadline {
                return Err(unavailable());
            }
            if let Some(status) = process.try_wait().map_err(|_| unavailable())? {
                require(status.success(), "Age proof rejected.")?;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let mut response = Vec::new();
        process
            .stdout
            .take()
            .ok_or_else(unavailable)?
            .take(128)
            .read_to_end(&mut response)
            .map_err(|_| unavailable())?;
        require(response == b"{\"valid\":true}\n", "Age proof rejected.")
    })();
    if exchange.is_err() {
        let _ = process.kill();
        let _ = process.wait();
    }
    writer
        .join()
        .map_err(|_| unavailable())?
        .map_err(|_| unavailable())?;
    exchange
}
fn context(r: &Request) -> Result<(&str, &str)> {
    let user = text(&r.user["id"]);
    let id = text(&r.input["applicationId"]);
    require(
        !user.is_empty() && !id.is_empty() && id.len() <= 128,
        "Expected application.",
    )?;
    Ok((user, id))
}
pub fn request(r: &Request) -> Result<V> {
    let cfg = config().ok_or_else(unavailable)?;
    let (user, id) = context(r)?;
    require(
        omit(&r.input, &["approvalId"]) == json!({"applicationId":id}),
        "Unexpected proof request.",
    )?;
    r.store.update(|db|{
 r.authorize(db)?;
 let (age,pin)=market::age_policy(db,user,id)?;
 check(pin==cfg.pin,409,"Offer issuer unavailable.")?;
 let t=millis()/1000;
 let expires=(t+300).min((t/86400+1)*86400);
 let policy=json!({"audience":r.origin,"nonce":hex::encode(rand::random::<[u8;32]>()),
 "purpose":format!("Marketplace eligibility for application {id}"),"age":age,"issuedAt":t,"expiresAt":expires});
 if let Some(rows)=db[TABLE].as_array_mut(){
 rows.retain(|c|num(&c["policy"]["expiresAt"])>t&&!(c["user"]==user&&c["applicationId"]==id));
 }
 check(arr(&db[TABLE]).len()<4096,429,"Too many outstanding challenges.")?;
 push(&mut db[TABLE],json!({"user":user,"applicationId":id,"pin":pin,"policy":policy}));
 Ok(json!({"pin":pin,"policy":policy,"publicKey":cfg.key}))
 })
}
fn pending(db: &V, user: &str, id: &str, origin: &str, cfg: &Config) -> Result<V> {
    let (age, pin) = market::age_policy(db, user, id)?;
    let t = millis() / 1000;
    arr(&db[TABLE])
        .iter()
        .find(|c| {
            c["user"] == user
                && c["applicationId"] == id
                && c["pin"] == pin
                && cfg.pin == pin
                && c["policy"]["audience"] == origin
                && c["policy"]["age"] == age
                && num(&c["policy"]["issuedAt"]) <= t
                && t < num(&c["policy"]["expiresAt"])
        })
        .map(|c| c["policy"].clone())
        .ok_or_else(|| err(409, "Request a fresh age proof."))
}
pub fn confirm(r: &Request) -> Result<V> {
    let cfg = config().ok_or_else(unavailable)?;
    let (user, id) = context(r)?;
    let proof = &r.input["presentation"];
    require(
        proof.is_object()
            && omit(&r.input, &["approvalId"]) == json!({"applicationId":id,"presentation":proof}),
        "Expected a proof presentation.",
    )?;
    let policy = r.store.update(|db| {
        r.authorize(db)?;
        pending(db, user, id, &r.origin, &cfg)
    })?;
    verify(&cfg, &policy, proof)?;
    r.store.update(|db|{
 r.check_user(db)?;
 let current=config().ok_or_else(unavailable)?;
 check(pending(db,user,id,&r.origin,&current)?==policy&&current.pin==cfg.pin,409,"Age challenge changed.")?;
 db[TABLE].as_array_mut().ok_or_else(unavailable)?.retain(|c|!(c["user"]==user&&c["applicationId"]==id));
 let evidence=json!({"method":"zweb.age.cl.v1","age":policy["age"],"issuerPin":cfg.pin,"verifiedAt":now()});
 market::age_verified(db,user,id,&evidence)
 })
}
