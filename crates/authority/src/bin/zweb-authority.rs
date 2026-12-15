#![forbid(unsafe_code)]
//! Local, explicit file-based signing ceremony. Secrets never cross stdout.
use rand::{rngs::OsRng, RngCore};
use serde::{de::DeserializeOwned, Serialize};
use std::{
    fs::{self, File},
    io::{Read, Write},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use zweb_authority::{
    canonical, decode,
    identity::{self, Change, Checkpoint, Event, Policy, Resolved},
    public, sign, Authority, Intent, Proof, Quorum, Result,
};

const USAGE: &str = "zweb-authority keygen KEYFILE | public KEYFILE | quorum THRESHOLD PUBLIC...
  sign KEYFILE INTENT [DID HEAD HISTORY] | verify QUORUM INTENT PROOF...
  incept NETWORK CURRENT SUCCESSOR RECOVERY WITNESSES
  rotate|recover NETWORK DID HEAD HISTORY CURRENT SUCCESSOR RECOVERY WITNESSES
  retire NETWORK DID HEAD HISTORY
  checkpoint INTENT
  candidate PRIOR_HISTORY_OR_DASH INTENT PROOF...
  witness KEYFILE JOURNAL NETWORK DID CANDIDATE
  finalize NETWORK DID PRIOR_HEAD_OR_DASH CANDIDATE PROOF...
  history NETWORK DID HEAD HISTORY";

fn now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|n| n.as_secs())
        .map_err(|_| "bad clock")
}

#[cfg(unix)]
fn keygen(path: &str) -> Result<Vec<u8>> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let bytes = zweb_authority::seeds()?;
    let key = zweb_authority::import(bytes.as_ref())?;
    let directory = Path::new(path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = File::open(directory).map_err(|_| "key directory unavailable")?;
    let mut f = File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| "cannot create new key file")?;
    if f.metadata().map_err(|_| "key metadata unavailable")?.mode() & 0o7777 != 0o600 {
        return Err("cannot create 0600 key with current umask");
    }
    f.write_all(bytes.as_ref())
        .and_then(|_| f.sync_all())
        .and_then(|_| parent.sync_all())
        .map_err(|_| "key persistence failed")?;
    canonical(&public(&key))
}

#[cfg(unix)]
fn key(path: &str) -> Result<Authority> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::symlink_metadata(path).map_err(|_| "key unavailable")?;
    if !meta.is_file() {
        return Err("regular private key file required");
    }
    let mut file = File::open(path).map_err(|_| "cannot open key")?;
    let opened = file.metadata().map_err(|_| "key metadata unavailable")?;
    if opened.ino() != meta.ino()
        || opened.dev() != meta.dev()
        || opened.nlink() != 1
        || opened.mode() & 0o7777 != 0o600
        || opened.len() != zweb_authority::SEED_BYTES as u64
    {
        return Err("expected a private 0600 key file");
    }
    let mut bytes = zeroize::Zeroizing::new([0u8; zweb_authority::SEED_BYTES]);
    file.read_exact(bytes.as_mut())
        .map_err(|_| "key read failed")?;
    zweb_authority::import(bytes.as_ref())
}

#[cfg(not(unix))]
fn keygen(_: &str) -> Result<Vec<u8>> {
    Err("private key files require Unix permissions")
}
#[cfg(not(unix))]
fn key(_: &str) -> Result<Authority> {
    Err("private key files require Unix permissions")
}

fn bytes(path: &str, limit: usize) -> Result<Vec<u8>> {
    let file = File::open(path).map_err(|_| "input unavailable")?;
    let meta = file.metadata().map_err(|_| "input metadata unavailable")?;
    if !meta.is_file() || meta.len() > limit as u64 {
        return Err("expected bounded input file");
    }
    let mut out = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|_| "input read failed")?;
    if out.len() > limit {
        return Err("input too large");
    }
    Ok(out)
}

fn parse<T: DeserializeOwned + Serialize>(path: &str, limit: usize) -> Result<T> {
    decode(&bytes(path, limit)?)
}
fn history(path: &str) -> Result<Vec<Event>> {
    parse(path, identity::MAX_HISTORY_BYTES + identity::MAX_EVENTS + 1)
}
fn proofs(paths: &[String]) -> Result<Vec<Proof>> {
    if paths.is_empty() || paths.len() > 30 {
        return Err("expected one to thirty proofs");
    }
    let mut all = Vec::new();
    for path in paths {
        let input = bytes(path, if paths.len() == 1 { 512 * 1024 } else { 16384 })?;
        if paths.len() == 1 && input.first() == Some(&b'[') {
            all = decode(&input)?;
            if all.is_empty() || all.len() > 30 {
                return Err("bad proof count");
            }
        } else {
            all.push(decode(&input)?);
        }
    }
    Ok(all)
}

fn policy(paths: &[String]) -> Result<Policy> {
    let [current, successor, recovery, witnesses] = paths else {
        return Err(USAGE);
    };
    let quorum = |path: &str| parse::<Quorum>(path, 32768);
    Policy::enroll(
        quorum(current)?,
        &quorum(successor)?,
        quorum(recovery)?,
        quorum(witnesses)?,
    )
}

fn proposal(
    network: &str,
    purpose: &str,
    prior: Option<&Resolved>,
    policy: Option<Policy>,
) -> Result<Vec<u8>> {
    let issued = now()?;
    let mut random = [0u8; 64];
    OsRng
        .try_fill_bytes(&mut random)
        .map_err(|_| "entropy unavailable")?;
    let (audience, previous, epoch) = match prior {
        Some(state) => {
            let old = state.policy.as_ref().ok_or("retired identity")?;
            if state.checkpoint.epoch >= identity::MAX_EVENTS as u64 {
                return Err("identity history full");
            }
            if purpose == "rotate" {
                let new = policy.as_ref().ok_or("missing policy")?;
                if old.successor != identity::commitment(&new.current)?
                    || old.recovery != new.recovery
                {
                    return Err("wrong successor or changed recovery");
                }
            }
            (
                state.checkpoint.did.clone(),
                state.checkpoint.head.clone(),
                state.checkpoint.epoch + 1,
            )
        }
        None => (identity::INCEPTION.into(), String::new(), 1),
    };
    let intent = Intent {
        profile: zweb_authority::INTENT_PROFILE.into(),
        network: network.into(),
        audience,
        purpose: format!("identity.{purpose}"),
        epoch,
        operation: hex::encode(&random[..32]),
        challenge: hex::encode(&random[32..]),
        issued,
        expires: issued + 600,
        body: serde_json::to_value(Change { previous, policy })
            .map_err(|_| "invalid identity change")?,
    };
    intent.validate(issued)?;
    canonical(&intent)
}

fn checked(network: &str, did: &str, head: &str, path: &str) -> Result<Resolved> {
    let events = history(path)?;
    let pin = Checkpoint {
        did: did.into(),
        head: head.into(),
        epoch: events.len() as u64,
    };
    identity::verify(&events, did, network, Some(&pin), now()?)
}

// A witness must journal every prefix before attesting. Check the prior
// authority as well as the proposal, including rotations of witness keys.
fn check_identity_signer(i: &Intent, signer: &str, prior: &[String]) -> Result<()> {
    let change: Change =
        serde_json::from_value(i.body.clone()).map_err(|_| "invalid identity change")?;
    if i.body.get("policy").is_none() {
        return Err("missing policy field");
    }
    let member = |q: &Quorum| q.keys.iter().any(|k| k == signer);
    if let Some(next) = &change.policy {
        next.validate()?;
    }
    if i.purpose == "identity.incept" {
        let next = change.policy.ok_or("no inception policy")?;
        identity::did(i)?;
        if !prior.is_empty()
            || !change.previous.is_empty()
            || !(member(&next.current) || member(&next.recovery))
        {
            return Err("expected inception controller or recovery signer");
        }
        return Ok(());
    }
    let [did, head, log] = prior else {
        return Err("supply prior DID, head and history");
    };
    let state = checked(&i.network, did, head, log)?;
    let old = state.policy.ok_or("retired identity")?;
    if change.previous != *head
        || i.audience != *did
        || i.epoch != state.checkpoint.epoch + 1
        || member(&old.witnesses)
    {
        return Err("incorrect prior checkpoint or signer");
    }
    let authorized = match (i.purpose.as_str(), change.policy) {
        ("identity.retire", None) => member(&old.current) || member(&old.recovery),
        ("identity.rotate", Some(next)) => {
            old.successor == identity::commitment(&next.current)?
                && old.recovery == next.recovery
                && !member(&next.witnesses)
                && (member(&old.current) || member(&next.current))
        }
        ("identity.recover", Some(next)) => {
            !member(&next.witnesses)
                && (member(&old.recovery) || member(&next.current) || member(&next.recovery))
        }
        _ => false,
    };
    if !authorized {
        return Err("invalid change or signing role");
    }
    Ok(())
}

fn run(args: &[String]) -> Result<Vec<u8>> {
    let [cmd, a @ ..] = args else {
        return Err(USAGE);
    };
    match (cmd.as_str(), a) {
        ("keygen", [path]) => keygen(path),
        ("public", [path]) => canonical(&public(&key(path)?)),
        ("quorum", [n, paths @ ..]) if (1..=16).contains(&paths.len()) => {
            let q = Quorum {
                threshold: n.parse().map_err(|_| "bad threshold")?,
                keys: paths
                    .iter()
                    .map(|p| parse(p, 4096))
                    .collect::<Result<_>>()?,
            };
            q.validate()?;
            canonical(&q)
        }
        ("sign", [secret, path, prior @ ..]) => {
            let i: Intent = parse(path, 1 << 20)?;
            let key = key(secret)?;
            if matches!(
                i.purpose.as_str(),
                "identity.incept" | "identity.rotate" | "identity.recover" | "identity.retire"
            ) {
                check_identity_signer(&i, &public(&key), prior)?;
            } else if !prior.is_empty() {
                return Err(USAGE);
            }
            i.validate(now()?)?;
            canonical(&sign(&key, &i)?)
        }
        ("verify", [quorum, intent, paths @ ..]) => {
            let q: Quorum = parse(quorum, 65536)?;
            let i: Intent = parse(intent, 1 << 20)?;
            q.verify(&i, &proofs(paths)?, now()?)?;
            canonical(&true)
        }
        ("incept", [network, paths @ ..]) => proposal(network, cmd, None, Some(policy(paths)?)),
        ("rotate" | "recover", [network, did, head, path, paths @ ..]) => {
            let prior = checked(network, did, head, path)?;
            proposal(network, cmd, Some(&prior), Some(policy(paths)?))
        }
        ("retire", [network, did, head, path]) => proposal(
            network,
            cmd,
            Some(&checked(network, did, head, path)?),
            None,
        ),
        ("checkpoint", [path]) => {
            let i: Intent = parse(path, 1 << 20)?;
            i.validate(now()?)?;
            let did = if i.epoch == 1 {
                identity::did(&i)?
            } else if matches!(
                i.purpose.as_str(),
                "identity.rotate" | "identity.recover" | "identity.retire"
            ) {
                i.audience.clone()
            } else {
                return Err("not an identity transition");
            };
            canonical(&Checkpoint {
                did,
                epoch: i.epoch,
                head: identity::head(&i)?,
            })
        }
        ("candidate", [prior, path, paths @ ..]) => {
            let mut events = if prior == "-" {
                Vec::new()
            } else {
                history(prior)?
            };
            let intent: Intent = parse(path, 1 << 20)?;
            intent.validate(now()?)?;
            if intent.epoch != events.len() as u64 + 1 || events.len() >= identity::MAX_EVENTS {
                return Err("wrong identity sequence");
            }
            events.push(Event {
                intent,
                proofs: proofs(paths)?,
            });
            canonical(&events)
        }
        ("witness", [secret, journal, network, did, path]) => {
            let candidate = history(path)?;
            canonical(&identity::witness(
                Path::new(journal),
                &key(secret)?,
                &candidate,
                did,
                network,
                now()?,
            )?)
        }
        ("finalize", [network, did, head, path, paths @ ..]) => {
            let mut events = history(path)?;
            let prior = if head == "-" {
                None
            } else {
                Some(Checkpoint {
                    did: did.clone(),
                    epoch: events.len().checked_sub(1).ok_or("empty candidate")? as u64,
                    head: head.clone(),
                })
            };
            events
                .last_mut()
                .ok_or("empty candidate")?
                .proofs
                .extend(proofs(paths)?);
            identity::advance(&events, did, network, prior.as_ref(), now()?)?;
            canonical(&events)
        }
        ("history", [network, did, head, path]) => canonical(&checked(network, did, head, path)?),
        _ => Err(USAGE),
    }
}

fn main() -> std::process::ExitCode {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    match run(&args).and_then(|out| {
        std::io::stdout()
            .write_all(&out)
            .map_err(|_| "cannot write output")
    }) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            std::process::ExitCode::FAILURE
        }
    }
}
