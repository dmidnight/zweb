//! Offline, single-writer payment consent journal. Never connects to a spending wallet.
#![forbid(unsafe_code)]
use serde::{de::DeserializeOwned, Serialize};
use serde_json::{json, Value};
use std::{
    env,
    fs::{self, File},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use zweb_authority::{canonical, decode, digest, payments::Ledger, Intent, Result, MAX_WIRE};
const IO: &str = "journal I/O failed, inspect original wallet and checkpoint before retry";
fn read(file: &Path) -> Result<Vec<u8>> {
    if !fs::symlink_metadata(file).is_ok_and(|m| m.is_file() && m.len() <= MAX_WIRE as u64) {
        return Err("expected a bounded regular file");
    }
    let mut bytes = Vec::new();
    File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(file)
        .map_err(|_| IO)?
        .take(MAX_WIRE as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| IO)?;
    Ok(bytes)
}
fn load<T: Serialize + DeserializeOwned>(path: &str) -> Result<T> {
    decode(&read(Path::new(path))?)
}
fn commit(dir: &Path, data: &[u8]) -> Result<()> {
    let mut tmp = tempfile::NamedTempFile::new_in(dir).map_err(|_| IO)?;
    tmp.write_all(data).map_err(|_| IO)?;
    tmp.as_file().sync_all().map_err(|_| IO)?;
    tmp.persist(dir.join("ledger.json")).map_err(|_| IO)?;
    File::open(dir).and_then(|d| d.sync_all()).map_err(|_| IO)
}
fn run(args: &[String]) -> Result<Value> {
    let usage="zweb-pay init DIR POLICY | prepare DIR HEAD PURPOSE PAYLOAD | apply DIR HEAD INTENT APPROVALS";
    let [action, folder, ..] = args else {
        return Err(usage);
    };
    let dir = Path::new(folder);
    if !dir.is_absolute() {
        return Err("expected absolute journal path");
    }
    let clock = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|t| t.as_secs())
            .map_err(|_| "clock")
    };
    let lock_path = dir.join("writer");
    if action == "init" && args.len() == 3 {
        let ledger = Ledger::new(load(&args[2])?, clock()?)?;
        let head = ledger.head()?;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(dir)
            .map_err(|_| "new private directory required")?;
        let lock = File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&lock_path)
            .map_err(|_| IO)?;
        lock.lock().map_err(|_| IO)?;
        commit(dir, &ledger.snapshot()?)?;
        File::open(dir.parent().ok_or(IO)?)
            .and_then(|d| d.sync_all())
            .map_err(|_| IO)?;
        return Ok(json!({"head":head}));
    }
    let [_, _, pin, arg, payload] = args else {
        return Err(usage);
    };
    if !fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir() && m.mode() & 0o077 == 0)
        || !fs::symlink_metadata(&lock_path)
            .is_ok_and(|m| m.is_file() && m.nlink() == 1 && m.mode() & 0o077 == 0)
    {
        return Err("expected private journal");
    }
    let lock = File::options()
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&lock_path)
        .map_err(|_| IO)?;
    lock.lock().map_err(|_| IO)?;
    let locked = lock.metadata().map_err(|_| IO)?;
    let named = fs::symlink_metadata(&lock_path).map_err(|_| IO)?;
    if locked.ino() != named.ino()
        || locked.dev() != named.dev()
        || locked.nlink() != 1
        || !locked.is_file()
        || locked.mode() & 0o077 != 0
    {
        return Err("journal lock replaced");
    }
    let path = dir.join("ledger.json");
    if !fs::symlink_metadata(&path)
        .is_ok_and(|m| m.is_file() && m.nlink() == 1 && m.mode() & 0o077 == 0)
    {
        return Err("expected private ledger");
    }
    let mut ledger = Ledger::restore(&read(&path)?, pin)?;
    match action.as_str() {
        "prepare" => Ok(json!(ledger.prepare(arg, load(payload)?, clock()?)?)),
        "apply" => {
            let i: Intent = load(arg)?;
            let approvals = load(payload)?;
            let event = digest(&i)?;
            let head = ledger.apply(&i, &approvals, clock()?, |previous, _, data| {
                if previous != pin {
                    return Err("stale pin");
                }
                i.validate(clock()?)?;
                commit(dir, data)
            })?;
            Ok(json!({"head":head,"event":event,"purpose":i.purpose,"payload":i.body["payload"]}))
        }
        _ => Err(usage),
    }
}
fn main() {
    let args = env::args().skip(1).collect::<Vec<_>>();
    if let Err(e) =
        run(&args).and_then(|v| std::io::stdout().write_all(&canonical(&v)?).map_err(|_| IO))
    {
        eprintln!("{e}");
        std::process::exit(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zweb_authority::{generate, public, sign};
    #[test]
    fn durable_consent_cas_and_restore() -> Result<()> {
        let home = tempfile::tempdir().unwrap();
        let arg = |file: &str| home.path().join(file).to_string_lossy().into_owned();
        let write = |name: &str, data: &Value| {
            fs::write(arg(name), canonical(data).unwrap()).unwrap();
            arg(name)
        };
        let keys: [_; 3] = std::array::from_fn(|_| generate().unwrap());
        let role = |n: usize| json!({"threshold":1,"keys":[public(&keys[n])]});
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let policy = write(
            "policy",
            &json!({"assurance":"HybridConsentOnly","network":"test","audience":"wallet","epoch":1,
            "approvers":role(0),"operators":role(1),"observers":role(2),"expires":now+600,"maxFee":"15000",
            "rule":{"type":"lease","provider":"https://node.invalid","plan":{"amount":"3000","bytes":50000,
            "days":1,"pool":"ironwood","confirmations":10},"cycles":2,"totalLimit":"36000"}}),
        );
        let init = ["init".into(), arg("account"), policy];
        let head = run(&init)?["head"].as_str().unwrap().to_string();
        assert!(run(&init).is_err());
        let prep = [
            "prepare".into(),
            arg("account"),
            head.clone(),
            "payments.revoke".into(),
            write("request", &json!({})),
        ];
        let i = run(&prep)?;
        let proof = sign(&keys[0], &serde_json::from_value(i.clone()).unwrap())?;
        let apply = [
            "apply".into(),
            arg("account"),
            head.clone(),
            write("intent", &i),
            write(
                "approvals",
                &json!({"approvers":[proof],"operators":[],"observers":[]}),
            ),
        ];
        let before = fs::read(arg("account/ledger.json")).unwrap();
        let next = run(&apply)?["head"].as_str().unwrap().to_string();
        assert_ne!(next, head);
        assert!(run(&apply).is_err());
        let data = fs::read(arg("account/ledger.json")).unwrap();
        Ledger::restore(&data, &next)?;
        assert!(Ledger::restore(&before, &next).is_err());
        Ok(())
    }
}
