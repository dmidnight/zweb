//! Online one-time age attestations, exchanged as canonical files. The operator
//! must keep the last accepted verifier head outside the state directory.
#![forbid(unsafe_code)]
use serde::{de::DeserializeOwned, Serialize};
use std::{
    fs::{self, File},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;
use zweb_authority::{
    canonical,
    credentials::{Authorization, Enrollment, Holder, Policy, Requirement, Verifier},
    decode, import, seeds, Intent, Proof, Result,
};

const USAGE: &str =
    "zweb-credential policy NETWORK EPOCH active|suspended ISSUER_QUORUM STATUS_QUORUM
  pin POLICY | init DIR POLICY PIN AUDIENCE | request DIR HEAD REQUEST_OUT
  enroll POLICY PIN AUDIENCE REQUEST NEW_SECRET
  issuance POLICY PIN ENROLLMENT | active-status POLICY PIN ENROLLMENT ISSUER_PROOF
  authorize ISSUER_PROOF STATUS_PROOF | proofs PROOF...
  present POLICY PIN AUDIENCE ENROLLMENT SECRET AUTHORIZATION
  verify DIR HEAD REQUEST PRESENTATION
  transition POLICY NEXT_POLICY | suspend DIR HEAD NEXT_POLICY TRANSITION STATUS_PROOF
  rotate DIR HEAD NEXT_POLICY TRANSITION OLD_AUTHORIZATION NEW_AUTHORIZATION";
const IO: &str = "credential file operation failed";
const MAX_FILE: u64 = 1 << 20;

fn open(p: &Path, private: bool) -> Result<File> {
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(p)
        .map_err(|_| IO)?;
    let m = file.metadata().map_err(|_| IO)?;
    if !m.is_file()
        || m.len() > MAX_FILE
        || (private && (m.nlink() != 1 || m.mode() & 0o7777 != 0o600))
    {
        return Err("invalid credential file or permissions");
    }
    Ok(file)
}
fn read(file: File) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    file.take(MAX_FILE + 1)
        .read_to_end(&mut data)
        .map_err(|_| IO)?;
    if data.len() as u64 > MAX_FILE {
        return Err(IO);
    }
    Ok(data)
}
fn load<T: Serialize + DeserializeOwned>(name: &str) -> Result<T> {
    decode(&read(open(Path::new(name), false)?)?)
}
fn new_file(p: &Path, bytes: &[u8]) -> Result<()> {
    let mut f = File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(p)
        .map_err(|_| IO)?;
    f.write_all(bytes)
        .and_then(|_| f.sync_all())
        .map_err(|_| IO)?;
    let parent = p
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    sync_dir(parent)
}
fn sync_dir(dir: &Path) -> Result<()> {
    File::open(dir).and_then(|f| f.sync_all()).map_err(|_| IO)
}
fn proofs(path: &str) -> Result<Vec<Proof>> {
    let data = read(open(Path::new(path), false)?)?;
    if data.first() == Some(&b'[') {
        let list: Vec<Proof> = decode(&data)?;
        if !(1..=16).contains(&list.len()) {
            return Err("invalid proof count");
        }
        Ok(list)
    } else {
        Ok(vec![decode(&data)?])
    }
}
fn policy(file: &str, pin: &str) -> Result<Policy> {
    let p: Policy = load(file)?;
    if p.pin()? != pin {
        return Err("incorrect policy pin");
    }
    Ok(p)
}

fn commit(dir: &Path, verifier: &Verifier, revision: u64) -> Result<Vec<u8>> {
    let (head, bytes) = verifier.snapshot(revision)?;
    if bytes.len() as u64 > MAX_FILE {
        return Err("verifier snapshot too large");
    }
    let mut tmp = tempfile::NamedTempFile::new_in(dir).map_err(|_| IO)?;
    tmp.write_all(&bytes)
        .and_then(|_| tmp.as_file().sync_all())
        .map_err(|_| IO)?;
    tmp.persist(dir.join("state.json")).map_err(|_| IO)?;
    sync_dir(dir)?;
    Ok(head.into_bytes())
}

fn journal(action: &str, args: &[String], clock: impl Fn() -> Result<u64>) -> Result<Vec<u8>> {
    let [folder, rest @ ..] = args else {
        return Err(USAGE);
    };
    let dir = Path::new(folder);
    if !dir.is_absolute() {
        return Err("absolute state directory required");
    }
    let writer = dir.join("writer");
    if action == "init" {
        let [file, pin, audience] = rest else {
            return Err(USAGE);
        };
        let verifier = Verifier::open(load(file)?, pin, audience)?;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(dir)
            .map_err(|_| "expected a new state directory")?;
        new_file(&writer, b"")?;
        let head = commit(dir, &verifier, 0)?;
        sync_dir(dir.parent().ok_or(IO)?)?;
        return Ok(head);
    }
    let [head, inputs @ ..] = rest else {
        return Err(USAGE);
    };
    if !fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir() && m.mode() & 0o077 == 0) {
        return Err("private state directory required");
    }
    let lock = open(&writer, true)?;
    lock.lock().map_err(|_| IO)?;
    let held = lock.metadata().map_err(|_| IO)?;
    let current = fs::symlink_metadata(&writer).map_err(|_| IO)?;
    if held.dev() != current.dev() || held.ino() != current.ino() || held.nlink() != 1 {
        return Err("lock replaced");
    }
    let data = read(open(&dir.join("state.json"), true)?)?;
    let (revision, mut verifier) = Verifier::restore(&data, head)?;
    match (action, inputs) {
        ("request", [output]) => {
            let challenge = verifier.request(Requirement::AttestedOver18, clock()?)?;
            new_file(Path::new(output), &canonical(&challenge)?)?;
        }
        ("verify", [request, presentation]) => {
            let request: Intent = load(request)?;
            let p = load(presentation)?;
            verifier.consume_request(&request, &p, clock()?)?;
            request.validate(clock()?)?;
        }
        ("rotate", [next, transition, previous, new]) => {
            let next = load(next)?;
            let intent: Intent = load(transition)?;
            if verifier.policy().transition(&next, intent.issued)? != intent {
                return Err("wrong rotation");
            }
            verifier.rotate(next, intent.issued, &load(previous)?, &load(new)?, clock()?)?;
            intent.validate(clock()?)?;
        }
        ("suspend", [next, transition, proof]) => {
            let next: Policy = load(next)?;
            let intent: Intent = load(transition)?;
            if verifier.policy().transition(&next, intent.issued)? != intent
                || verifier.suspend(intent.issued, &proofs(proof)?, clock()?)? != next.pin()?
            {
                return Err("wrong suspension");
            }
            intent.validate(clock()?)?;
        }
        _ => return Err(USAGE),
    }
    commit(
        dir,
        &verifier,
        revision.checked_add(1).ok_or("revision exhausted")?,
    )
}

fn run(args: &[String], clock: impl Fn() -> Result<u64>) -> Result<Vec<u8>> {
    let [cmd, a @ ..] = args else {
        return Err(USAGE);
    };
    match (cmd.as_str(), a) {
        ("policy", [network, epoch, state, issuer, status]) => {
            let p = Policy {
                network: network.clone(),
                epoch: epoch.parse().map_err(|_| "invalid epoch")?,
                active: match state.as_str() {
                    "active" => true,
                    "suspended" => false,
                    _ => return Err(USAGE),
                },
                issuer: load(issuer)?,
                status: load(status)?,
            };
            p.pin()?;
            canonical(&p)
        }
        ("pin", [p]) => Ok(load::<Policy>(p)?.pin()?.into_bytes()),
        ("proofs", paths) if (1..=16).contains(&paths.len()) => canonical(
            &paths
                .iter()
                .map(|p| load::<Proof>(p))
                .collect::<Result<Vec<_>>>()?,
        ),
        ("transition", [old, next]) => {
            canonical(&load::<Policy>(old)?.transition(&load(next)?, clock()?)?)
        }
        ("enroll", [file, pin, audience, request, secret]) => {
            let key = seeds()?;
            let (_, enrollment) = Holder::with_ephemeral_key(
                &load(request)?,
                &policy(file, pin)?,
                audience,
                clock()?,
                import(key.as_ref())?,
            )?;
            // Never unlink a long-lived authority key passed by mistake.
            let header = format!(
                "zweb.credential-holder/1:{}",
                zweb_authority::digest(&enrollment)?
            );
            let mut payload = Zeroizing::new(Vec::with_capacity(
                header.len() + zweb_authority::SEED_BYTES,
            ));
            payload.extend_from_slice(header.as_bytes());
            payload.extend_from_slice(key.as_ref());
            new_file(Path::new(secret), &payload)?;
            canonical(&enrollment)
        }
        ("issuance", [file, pin, enrollment]) => {
            canonical(&load::<Enrollment>(enrollment)?.issuance(&policy(file, pin)?, clock()?)?)
        }
        ("active-status", [file, pin, enrollment, issuance]) => {
            canonical(&load::<Enrollment>(enrollment)?.active_status(
                &policy(file, pin)?,
                &proofs(issuance)?,
                clock()?,
            )?)
        }
        ("authorize", [issuer, status]) => canonical(&Authorization {
            issuer: proofs(issuer)?,
            status: proofs(status)?,
        }),
        ("present", [file, pin, audience, enrollment, secret, authorization]) => {
            let enrollment: Enrollment = load(enrollment)?;
            let path = Path::new(secret);
            let mut file_key = open(path, true)?;
            file_key.lock().map_err(|_| IO)?;
            let meta = file_key.metadata().map_err(|_| IO)?;
            let header = format!(
                "zweb.credential-holder/1:{}",
                zweb_authority::digest(&enrollment)?
            );
            if meta.len() != (header.len() + zweb_authority::SEED_BYTES) as u64 || meta.nlink() != 1
            {
                return Err("missing one-time key");
            }
            let mut prefix = Zeroizing::new(vec![0u8; header.len()]);
            file_key.read_exact(&mut prefix).map_err(|_| IO)?;
            if prefix.as_slice() != header.as_bytes() {
                return Err("incorrect one-time key");
            }
            let mut seed = Zeroizing::new([0u8; zweb_authority::SEED_BYTES]);
            file_key.read_exact(seed.as_mut()).map_err(|_| IO)?;
            let (holder, expected) = Holder::with_ephemeral_key(
                &enrollment.request,
                &policy(file, pin)?,
                audience,
                clock()?,
                import(seed.as_ref())?,
            )?;
            if expected.control != enrollment.control {
                return Err("incorrect enrollment key");
            }
            let result = canonical(&holder.present(load(authorization)?, clock()?)?)?;
            let current = fs::symlink_metadata(path).map_err(|_| IO)?;
            if meta.dev() != current.dev() || meta.ino() != current.ino() || current.nlink() != 1 {
                return Err("key replaced");
            }
            fs::remove_file(path).map_err(|_| IO)?;
            sync_dir(
                path.parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or(Path::new(".")),
            )?;
            Ok(result)
        }
        ("init" | "request" | "verify" | "rotate" | "suspend", _) => journal(cmd, a, clock),
        _ => Err(USAGE),
    }
}
fn main() -> std::process::ExitCode {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let clock = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .map_err(|_| "invalid clock")
    };
    match run(&args, clock).and_then(|out| std::io::stdout().write_all(&out).map_err(|_| IO)) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zweb_authority::{generate, public, sign, Authority, Quorum};

    fn call(args: &[&str], now: u64) -> Result<Vec<u8>> {
        run(
            &args.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            || Ok(now),
        )
    }
    fn head(args: &[&str], now: u64) -> Result<String> {
        String::from_utf8(call(args, now)?).map_err(|_| "invalid checkpoint")
    }
    fn file(home: &Path, name: &str) -> String {
        home.join(name).to_str().unwrap().into()
    }
    fn write(home: &Path, name: &str, bytes: Vec<u8>) -> String {
        let path = file(home, name);
        fs::write(&path, bytes).unwrap();
        path
    }
    struct Keys {
        issuer: Authority,
        status: Authority,
        policy: String,
        pin: String,
    }
    impl Keys {
        fn new(dir: &Path, epoch: u64) -> Result<Self> {
            let issuer = generate()?;
            let status = generate()?;
            let q = |key: &Authority| Quorum {
                keys: vec![public(key)],
                threshold: 1,
            };
            let policy = write(
                dir,
                &format!("policy-{epoch}"),
                canonical(&Policy {
                    network: "test".into(),
                    epoch,
                    active: true,
                    issuer: q(&issuer),
                    status: q(&status),
                })?,
            );
            let pin = head(&["pin", &policy], 100)?;
            Ok(Self {
                issuer,
                status,
                policy,
                pin,
            })
        }

        fn issue(&self, dir: &Path, request: &str, now: u64) -> Result<String> {
            let key = file(dir, "temporary");
            let enroll = write(
                dir,
                "enroll",
                call(
                    &["enroll", &self.policy, &self.pin, "service", request, &key],
                    now,
                )?,
            );
            let intent = decode(&call(&["issuance", &self.policy, &self.pin, &enroll], now)?)?;
            let proof = write(dir, "issued", canonical(&sign(&self.issuer, &intent)?)?);
            let status = decode(&call(
                &["active-status", &self.policy, &self.pin, &enroll, &proof],
                now,
            )?)?;
            let good = write(dir, "status", canonical(&sign(&self.status, &status)?)?);
            let auth = write(dir, "authorized", call(&["authorize", &proof, &good], now)?);
            let args = [
                "present",
                &self.policy,
                &self.pin,
                "service",
                &enroll,
                &key,
                &auth,
            ];
            let presentation = write(dir, "presentation", call(&args, now)?);
            assert!(!Path::new(&key).exists());
            assert!(call(&args, now).is_err());
            Ok(presentation)
        }
    }

    #[test]
    fn persistent_single_use_and_rotation() -> Result<()> {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path();
        let db = file(dir, "journal");
        let req = file(dir, "request");
        let keys = Keys::new(dir, 1)?;
        let init = head(&["init", &db, &keys.policy, &keys.pin, "service"], 100)?;
        let pending = head(&["request", &db, &init, &req], 100)?;
        let presentation = keys.issue(dir, &req, 101)?;
        let old = fs::read(Path::new(&db).join("state.json")).unwrap();
        let args = ["verify", &db, &pending, &req, &presentation];
        let done = head(&args, 102)?;
        assert!(head(&args, 102).is_err());
        assert!(head(&["verify", &db, &done, &req, &presentation], 102).is_err());
        assert!(Verifier::restore(&old, &done).is_err());
        let policy: Policy = load(&keys.policy)?;
        let stopped = write(
            dir,
            "stopped",
            canonical(&Policy {
                epoch: 2,
                active: false,
                ..policy
            })?,
        );
        let stop = write(
            dir,
            "halt",
            call(&["transition", &keys.policy, &stopped], 103)?,
        );
        let stop_proof = write(
            dir,
            "halt-status",
            canonical(&sign(&keys.status, &load(&stop)?)?)?,
        );
        let halted = head(&["suspend", &db, &done, &stopped, &stop, &stop_proof], 104)?;
        let req2 = file(dir, "request2");
        assert!(call(&["request", &db, &halted, &req2], 105).is_err());
        let next = Keys::new(dir, 3)?;
        let transition = write(
            dir,
            "replacement",
            call(&["transition", &stopped, &next.policy], 106)?,
        );
        let change: Intent = load(&transition)?;
        let approvals = |k: &Keys| {
            canonical(&Authorization {
                issuer: vec![sign(&k.issuer, &change)?],
                status: vec![sign(&k.status, &change)?],
            })
        };
        let prior = write(dir, "prior", approvals(&keys)?);
        let successor = write(dir, "next", approvals(&next)?);
        let rotated = head(
            &[
                "rotate",
                &db,
                &halted,
                &next.policy,
                &transition,
                &prior,
                &successor,
            ],
            107,
        )?;
        let pending = head(&["request", &db, &rotated, &req2], 108)?;
        assert!(call(&["verify", &db, &pending, &req2, &presentation], 109).is_err());
        let fresh = next.issue(dir, &req2, 109)?;
        head(&["verify", &db, &pending, &req2, &fresh], 110)?;
        Ok(())
    }

    #[test]
    fn expiration_and_parallel_replay() -> Result<()> {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path();
        let keys = Keys::new(dir, 1)?;
        let db = file(dir, "state");
        let req = file(dir, "fresh");
        let init = head(&["init", &db, &keys.policy, &keys.pin, "service"], 100)?;
        let pending = head(&["request", &db, &init, &req], 100)?;
        let p = keys.issue(dir, &req, 100)?;
        let args = ["verify", &db, &pending, &req, &p];
        let accepted = std::thread::scope(|s| {
            let a = s.spawn(|| head(&args, 101));
            let b = s.spawn(|| head(&args, 101));
            [a.join().unwrap(), b.join().unwrap()]
        });
        assert_eq!(accepted.iter().filter(|v| v.is_ok()).count(), 1);
        let current = accepted.into_iter().find_map(Result::ok).unwrap();
        let expired = file(dir, "expired");
        let waiting = head(&["request", &db, &current, &expired], 105)?;
        let p = keys.issue(dir, &expired, 106)?;
        assert!(head(&["verify", &db, &waiting, &expired, &p], 225).is_err());
        Ok(())
    }
}
