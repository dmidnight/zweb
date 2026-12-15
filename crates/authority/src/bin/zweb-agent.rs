#![forbid(unsafe_code)]
//! Offline factory handoffs. The host owns the authenticated wallet, WebAuthn
//! ceremony, current checkpoint and challenge. See ../../agents.md.
#[cfg(not(unix))]
fn main() {
    eprintln!("zweb-agent requires Unix file permissions");
    std::process::exit(1)
}
#[cfg(unix)]
fn main() {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if let Err(message) = unix::run(&args).and_then(|bytes| {
        std::io::Write::write_all(&mut std::io::stdout().lock(), &bytes)
            .map_err(|_| "response lost, check the committed state")
    }) {
        eprintln!("{message}");
        std::process::exit(1)
    }
}

#[cfg(unix)]
mod unix {
    use rand::{rngs::OsRng, RngCore};
    use serde::{de::DeserializeOwned, Deserialize, Serialize};
    use std::{
        fs::File,
        io::{Read, Write},
        os::unix::fs::{MetadataExt, OpenOptionsExt},
        path::{Path, PathBuf},
        time::{SystemTime, UNIX_EPOCH},
    };
    use tempfile::NamedTempFile;
    use zeroize::Zeroizing;
    use zweb_authority::{
        agents::{artifact_pin, Assignment, Handoff, Policy, Ticket, Verification},
        canonical, decode, digest,
        identity::{self, Checkpoint, Event},
        import,
        storage::{Secret, MAX_PLAINTEXT},
        wallet::Wallet,
        Proof, Result, MAX_WIRE,
    };
    const USAGE: &str = "zweb-agent ticket [GRANT] | digest DOCUMENT | artifact FILE
 propose POLICY TICKET | issue POLICY TICKET PROOF... | id GRANT
 revoke-intent GRANT ACTION | seal GRANT TRUSTED_ID ACTION CERT WORKER_KEY ARTIFACT NEW_HANDOFF
 receive TRUST STORE HISTORY WALLET GRANT CERT KEM_SEED HANDOFF
 revoke TRUST STORE HISTORY WALLET GRANT PROOF...
 wallet TRUST STORE NEW_WALLET | recover TRUST STORE CERT KEM_SEED NEW_ARTIFACT";
    const IO: &str = "agent file unavailable";
    const SMALL: usize = 512 * 1024;
    const MAX_WALLET: usize = 4 * 1024 * 1024;

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Grant {
        policy: Policy,
        ticket: Ticket,
        approvals: Vec<Proof>,
    }
    impl Grant {
        fn verify(&self, time: u64) -> Result<Assignment> {
            self.policy
                .issue(self.ticket.clone(), self.approvals.clone(), time)
        }
    }

    // Only the wallet host provisions these values, independently of the broker
    // and any imported wallet, assignment, identity history or ciphertext.
    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Pins {
        profile: String,
        identity: Checkpoint,
        wallet: String,
        grant: String,
        action: Ticket,
        artifact: Option<String>,
    }
    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Record {
        policy: Policy,
        assignment: String,
        wallet: String,
        result: Option<Handoff>,
    }
    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Commit {
        prior: String,
        record: String,
        assignment: String,
        wallet: String,
    }

    fn now() -> Result<u64> {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|t| t.as_secs())
            .map_err(|_| "bad clock")
    }
    fn read(path: impl AsRef<Path>, limit: usize, private: bool) -> Result<Zeroizing<Vec<u8>>> {
        let f = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|_| IO)?;
        let info = f.metadata().map_err(|_| IO)?;
        if !info.is_file()
            || info.len() > limit as u64
            || (private && (info.mode() & 0o7777 != 0o600 || info.nlink() != 1))
        {
            return Err("expected bounded regular input and private single-link 0600 secrets");
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(info.len() as usize + 1));
        f.take(info.len() + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| IO)?;
        if bytes.len() as u64 != info.len() {
            return Err("input changed");
        }
        Ok(bytes)
    }
    fn parse<T: DeserializeOwned + Serialize>(path: &str, cap: usize) -> Result<T> {
        decode(&read(path, cap, false)?)
    }
    fn secret(path: &str) -> Result<Secret> {
        let seed = read(path, zweb_authority::storage::SEED_BYTES, true)?;
        Secret::from_seed(Zeroizing::new(
            seed.as_slice().try_into().map_err(|_| "invalid KEM seed")?,
        ))
    }
    fn write_new(path: impl AsRef<Path>, bytes: &[u8]) -> Result<()> {
        let path = path.as_ref();
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut file = NamedTempFile::new_in(parent).map_err(|_| IO)?;
        if file.as_file().metadata().map_err(|_| IO)?.mode() & 0o7777 != 0o600 {
            return Err("private output required");
        }
        file.write_all(bytes)
            .and_then(|_| file.as_file().sync_all())
            .map_err(|_| IO)?;
        file.persist_noclobber(path)
            .map_err(|_| "cannot install new file")?;
        File::open(parent)
            .and_then(|f| f.sync_all())
            .map_err(|_| IO)
    }
    fn proofs(paths: &[String]) -> Result<Vec<Proof>> {
        if !(1..=16).contains(&paths.len()) {
            return Err("expected 1-16 proofs");
        }
        paths.iter().map(|p| parse(p, 16384)).collect()
    }

    struct Journal {
        _lock: File,
        trust: PathBuf,
        store: PathBuf,
        pins: Pins,
    }
    fn directory(path: &str) -> Result<File> {
        let dir = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
            .open(path)
            .map_err(|_| IO)?;
        if dir.metadata().map_err(|_| IO)?.mode() & 0o7777 != 0o700 {
            return Err("expected private directory");
        }
        Ok(dir)
    }
    fn pin(s: &str) -> bool {
        s.len() == 96
            && s.bytes()
                .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
    }
    impl Journal {
        fn open(trust: &str, store: &str) -> Result<Self> {
            let lock = directory(trust)?;
            let a = lock.metadata().map_err(|_| IO)?;
            let b = directory(store)?.metadata().map_err(|_| IO)?;
            if a.dev() == b.dev() && a.ino() == b.ino() {
                return Err("separate trusted checkpoint directory required");
            }
            lock.lock().map_err(|_| "cannot lock wallet checkpoint")?;
            let trust = PathBuf::from(trust);
            let pins: Pins = decode(&read(trust.join("current.json"), 8192, true)?)?;
            if pins.profile != "zweb.agent-pins/1"
                || !pin(&pins.wallet)
                || !pin(&pins.grant)
                || pins.artifact.as_ref().is_some_and(|p| !pin(p))
            {
                return Err("invalid wallet checkpoint");
            }
            Ok(Self {
                _lock: lock,
                trust,
                store: store.into(),
                pins,
            })
        }
        fn marker(&self) -> PathBuf {
            self.trust.join(format!("{}.commit", self.pins.wallet))
        }
        fn blob(&self, id: &str) -> PathBuf {
            self.store.join(format!("{id}.json"))
        }

        // The only commit point is the no-clobber marker on a previously unspent
        // wallet head. Orphaned content from an interrupted attempt is inert.
        fn commit(
            &self,
            assignment: &Assignment,
            wallet: &Wallet,
            policy: Policy,
            result: Option<Handoff>,
        ) -> Result<Vec<u8>> {
            let wallet_bytes = wallet.snapshot()?;
            if wallet_bytes.len() > MAX_WALLET {
                return Err("wallet state too large");
            }
            let record = Record {
                policy,
                assignment: String::from_utf8(assignment.snapshot()?).map_err(|_| IO)?,
                wallet: String::from_utf8(wallet_bytes).map_err(|_| IO)?,
                result,
            };
            let commit = Commit {
                prior: digest(&self.pins)?,
                record: digest(&record)?,
                assignment: assignment.checkpoint()?,
                wallet: wallet.pin()?,
            };
            let blob = self.blob(&commit.record);
            let data = canonical(&record)?;
            if blob.try_exists().map_err(|_| IO)? {
                if *read(&blob, MAX_WIRE, true)? != data {
                    return Err("existing agent record mismatch");
                }
                File::open(&self.store)
                    .and_then(|d| d.sync_all())
                    .map_err(|_| IO)?;
            } else {
                write_new(blob, &data)?;
            }
            let bytes = canonical(&commit)?;
            write_new(self.marker(), &bytes)?;
            Ok(bytes)
        }
        fn committed(&self) -> Result<(Commit, Record, Assignment)> {
            let marker: Commit = decode(&read(self.marker(), 4096, true)?)?;
            if marker.prior != digest(&self.pins)? || !pin(&marker.record) {
                return Err("wrong prior checkpoint");
            }
            let record: Record = decode(&read(self.blob(&marker.record), MAX_WIRE, true)?)?;
            if marker.record != digest(&record)? {
                return Err("wrong agent record");
            }
            let assignment = Assignment::restore(
                &record.policy,
                &marker.assignment,
                record.assignment.as_bytes(),
            )?;
            if assignment.grant_id()? != self.pins.grant {
                return Err("committed grant mismatch");
            }
            Wallet::restore(record.wallet.as_bytes(), &marker.wallet)?;
            Ok((marker, record, assignment))
        }
    }

    fn decide(cmd: &str, args: &[String]) -> Result<Vec<u8>> {
        let [trust, store, history, wallet_file, grant_file, extra @ ..] = args else {
            return Err(USAGE);
        };
        let journal = Journal::open(trust, store)?;
        let pins = &journal.pins;
        if journal.marker().try_exists().map_err(|_| IO)? {
            return Err("wallet head already consumed");
        }
        let grant: Grant = parse(grant_file, SMALL)?;
        let events: Vec<Event> = parse(
            history,
            identity::MAX_HISTORY_BYTES + identity::MAX_EVENTS + 1,
        )?;
        let owner = identity::verify(
            &events,
            &pins.identity.did,
            &grant.policy.network,
            Some(&pins.identity),
            now()?,
        )?;
        if owner.checkpoint != pins.identity {
            return Err("identity checkpoint mismatch");
        }
        let mut wallet = Wallet::restore(&read(wallet_file, MAX_WALLET, true)?, &pins.wallet)?;
        let mut assignment = grant.verify(now()?)?;
        if assignment.grant_id()? != pins.grant {
            return Err("unapproved assignment");
        }
        let handoff = match (cmd, extra) {
            ("receive", [cert, key, packet]) => {
                let handoff = Handoff::decode(
                    &read(packet, 2 * MAX_PLAINTEXT + 32768, false)?,
                    &grant.policy,
                )?;
                assignment.receive(
                    &grant.policy,
                    pins.action.clone(),
                    &handoff,
                    Verification {
                        identity: &owner,
                        secret: &secret(key)?,
                        recipient: &parse(cert, 16384)?,
                        expected_artifact: pins
                            .artifact
                            .as_deref()
                            .ok_or("missing independent artifact pin")?,
                    },
                    &mut wallet,
                    now()?,
                )?;
                Some(handoff)
            }
            ("revoke", approvals) => {
                assignment.revoke(
                    &grant.policy,
                    pins.action.clone(),
                    proofs(approvals)?,
                    &mut wallet,
                    &owner,
                    now()?,
                )?;
                None
            }
            _ => return Err(USAGE),
        };
        journal.commit(&assignment, &wallet, grant.policy, handoff)
    }

    pub(super) fn run(args: &[String]) -> Result<Vec<u8>> {
        let [cmd, paths @ ..] = args else {
            return Err(USAGE);
        };
        match (cmd.as_str(), paths) {
            ("ticket", [] | [_]) => {
                let issued = now()?;
                let expires = if let [path] = paths {
                    let g: Grant = parse(path, SMALL)?;
                    g.verify(issued)?;
                    g.ticket.expires
                } else {
                    issued + 600
                };
                let mut random = [0u8; 64];
                OsRng
                    .try_fill_bytes(&mut random)
                    .map_err(|_| "entropy unavailable")?;
                canonical(&Ticket {
                    issued,
                    expires,
                    operation: hex::encode(&random[..32]),
                    challenge: hex::encode(&random[32..]),
                })
            }
            ("digest", [path]) => canonical(&digest(&parse::<serde_json::Value>(path, MAX_WIRE)?)?),
            ("artifact", [path]) => canonical(&artifact_pin(&read(path, MAX_PLAINTEXT, false)?)),
            ("propose", [policy, ticket]) => {
                canonical(&parse::<Policy>(policy, SMALL)?.grant_intent(&parse(ticket, 4096)?)?)
            }
            ("issue", [policy, ticket, approvals @ ..]) => {
                let g = Grant {
                    policy: parse(policy, SMALL)?,
                    ticket: parse(ticket, 4096)?,
                    approvals: proofs(approvals)?,
                };
                g.verify(now()?)?;
                canonical(&g)
            }
            ("id", [grant]) => {
                canonical(&parse::<Grant>(grant, SMALL)?.verify(now()?)?.grant_id()?)
            }
            ("revoke-intent", [grant, ticket]) => canonical(
                &parse::<Grant>(grant, SMALL)?
                    .verify(now()?)?
                    .revocation_intent(&parse(ticket, 4096)?)?,
            ),
            ("seal", [grant, id, ticket, cert, key, artifact, out]) => {
                let grant: Grant = parse(grant, SMALL)?;
                let a = grant.verify(now()?)?;
                if a.grant_id()? != parse::<String>(id, 128)? {
                    return Err("worker assignment pin mismatch");
                }
                let data = read(artifact, MAX_PLAINTEXT, false)?;
                let packet = a.seal(
                    &grant.policy,
                    &parse(ticket, 4096)?,
                    &import(&read(key, zweb_authority::SEED_BYTES, true)?)?,
                    &parse(cert, 16384)?,
                    &data,
                    now()?,
                )?;
                write_new(out, &canonical(&packet)?)?;
                Ok(Vec::new())
            }
            ("receive" | "revoke", _) => decide(cmd, paths),
            ("wallet", [trust, store, out]) => {
                let journal = Journal::open(trust, store)?;
                let (commit, record, _) = journal.committed()?;
                write_new(out, record.wallet.as_bytes())?;
                canonical(&commit)
            }
            ("recover", [trust, store, cert, key, out]) => {
                let journal = Journal::open(trust, store)?;
                let (commit, record, assignment) = journal.committed()?;
                let data = assignment.recover(
                    record.result.as_ref().ok_or("revoked assignment")?,
                    &secret(key)?,
                    &parse(cert, 16384)?,
                    journal
                        .pins
                        .artifact
                        .as_deref()
                        .ok_or("missing independent artifact pin")?,
                )?;
                write_new(out, &data)?;
                canonical(&commit)
            }
            _ => Err(USAGE),
        }
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        use std::{fs, os::unix::fs::PermissionsExt};
        use zweb_authority::{
            agents::Stage,
            generate, public, seeds, sign,
            wallet::{Approvals, Command, Device, Fresh},
            Authority, Intent, Quorum,
        };

        const RECEIVE: &[&str] = &[
            "receive", "pins", "records", "history", "wallet", "grant", "cert", "kem", "sealed",
        ];
        const DATA: &[u8] = b"independent private build output";

        struct Factory(tempfile::TempDir);
        impl Factory {
            fn file(&self, path: &str) -> PathBuf {
                self.0.path().join(path)
            }
            fn call(&self, cmd: &[&str]) -> Result<Vec<u8>> {
                let mut args = vec![cmd[0].to_string()];
                args.extend(
                    cmd[1..]
                        .iter()
                        .map(|name| self.file(name).to_str().unwrap().to_owned()),
                );
                run(&args)
            }
            fn save(&self, path: &str, bytes: &[u8]) -> Result<()> {
                write_new(self.file(path), bytes)
            }
            fn new() -> Result<Self> {
                let f = Factory(tempfile::tempdir().unwrap());
                for dir in ["pins", "records"] {
                    fs::create_dir(f.file(dir)).unwrap();
                    fs::set_permissions(f.file(dir), fs::Permissions::from_mode(0o700)).unwrap();
                }
                let keys = (0..9).map(|_| generate()).collect::<Result<Vec<_>>>()?;
                let owner = &keys[0];
                let quorum = |keys: &[Authority], threshold| Quorum {
                    keys: keys.iter().map(public).collect(),
                    threshold,
                };
                let policy = identity::Policy::enroll(
                    quorum(&keys[..1], 1),
                    &quorum(&keys[1..2], 1),
                    quorum(&keys[2..5], 2),
                    quorum(&keys[5..9], 3),
                )?;
                let start = now()?;
                let inception = Intent {
                    profile: zweb_authority::INTENT_PROFILE.into(),
                    network: "test".into(),
                    audience: identity::INCEPTION.into(),
                    purpose: "identity.incept".into(),
                    epoch: 1,
                    operation: "77".repeat(32),
                    challenge: "88".repeat(32),
                    issued: start,
                    expires: start + 600,
                    body: serde_json::json!({"previous":"","policy":policy}),
                };
                let proofs = [0, 2, 3, 5, 6, 7]
                    .into_iter()
                    .map(|i| sign(&keys[i], &inception))
                    .collect::<Result<_>>()?;
                let did = identity::did(&inception)?;
                let history = [Event {
                    intent: inception,
                    proofs,
                }];
                let id = identity::verify(&history, &did, "test", None, start)?;
                f.save("history", &canonical(&history)?)?;
                let worker = seeds()?;
                f.save("worker", &worker[..])?;
                let receiver = generate()?;
                let mut seed = Zeroizing::new([0u8; zweb_authority::storage::SEED_BYTES]);
                OsRng.fill_bytes(&mut *seed);
                f.save("kem", &seed[..])?;
                let cert = Secret::from_seed(seed)?.recipient(&receiver, "test", 1)?;
                f.save("cert", &canonical(&cert)?)?;
                let scope = Policy {
                    network: "test".into(),
                    audience: "factory".into(),
                    epoch: 1,
                    controller_checkpoint: digest(&id.checkpoint)?,
                    issuer: policy.current,
                    realm: "pilot".into(),
                    case_id: "build-37".into(),
                    revision: 7,
                    fence: 2,
                    stage: Stage::Implement,
                    source: digest(&"source")?,
                    inputs: digest(&"inputs")?,
                    runtime: digest(&"runtime")?,
                    worker: public(&import(worker.as_ref())?),
                    receiver: public(&receiver),
                    recipient_certificate: digest(&cert)?,
                    max_bytes: 1024,
                };
                f.save("policy", &canonical(&scope)?)?;
                f.save("ticket", &f.call(&["ticket"])?)?;
                let intent: Intent = decode(&f.call(&["propose", "policy", "ticket"])?)?;
                f.save("proof", &canonical(&sign(owner, &intent)?)?)?;
                f.save("grant", &f.call(&["issue", "policy", "ticket", "proof"])?)?;
                let grant = digest(&intent)?;
                assert_eq!(decode::<String>(&f.call(&["id", "grant"])?)?, grant);
                f.save("id", &canonical(&grant)?)?;
                let action: Ticket = decode(&f.call(&["ticket", "grant"])?)?;
                f.save("action", &canonical(&action)?)?;
                let revoke: Intent = decode(&f.call(&["revoke-intent", "grant", "action"])?)?;
                f.save("stop", &canonical(&sign(owner, &revoke)?)?)?;

                // Test host supplies a signed command-specific attestation in place of
                // a physical RP. No test credential or override is compiled into the CLI.
                let mut wallet = Wallet::new(&id, "factory")?;
                let device = generate()?;
                let rp = generate()?;
                let credential = digest(&public(&rp))?;
                let session = digest(&"session")?;
                let commands = [
                    Command::Enroll {
                        device: Device {
                            credential: credential.clone(),
                            key: public(&device),
                            label: "device".into(),
                        },
                        sponsor: None,
                    },
                    Command::Unlock {
                        credential: credential.clone(),
                        session: session.clone(),
                        until: start + 600,
                    },
                    Command::Grant {
                        grant: grant.clone(),
                        session,
                        until: start + 600,
                    },
                ];
                for (i, cmd) in commands.iter().enumerate() {
                    let fresh = Fresh {
                        issued: start,
                        expires: start + 600,
                        challenge: format!("{:064x}", 100 + i),
                        operation: format!("{:064x}", 200 + i),
                    };
                    let intent = wallet.prepare(&id, cmd, &fresh)?;
                    let signed = [sign(&device, &intent)?];
                    let approvals = Approvals {
                        controller: &[sign(owner, &intent)?],
                        device: if i > 0 { &signed } else { &[] },
                        applicant: if i == 0 { &signed } else { &[] },
                    };
                    let attestation = sign(&rp, &intent)?;
                    wallet.apply(&id, cmd, &fresh, approvals, start, |c, t| {
                        if c != credential {
                            return Err("wrong credential");
                        }
                        quorum(std::slice::from_ref(&rp), 1).verify(
                            t,
                            std::slice::from_ref(&attestation),
                            start,
                        )
                    })?;
                }
                let pins = Pins {
                    profile: "zweb.agent-pins/1".into(),
                    identity: id.checkpoint,
                    wallet: wallet.pin()?,
                    grant,
                    action,
                    artifact: Some(artifact_pin(DATA)),
                };
                f.save("pins/current.json", &canonical(&pins)?)?;
                f.save("wallet", &wallet.snapshot()?)?;
                f.save("artifact", DATA)?;
                f.call(&[
                    "seal", "grant", "id", "action", "cert", "worker", "artifact", "sealed",
                ])?;
                Ok(f)
            }
        }

        #[test]
        fn factory_handoff_race_restart_and_recovery() -> Result<()> {
            let f = Factory::new()?;
            let mut swapped = RECEIVE.to_vec();
            swapped[7] = "worker";
            assert!(f.call(&swapped).is_err());
            assert!(f
                .call(&["seal", "grant", "id", "action", "cert", "kem", "artifact", "invalid"])
                .is_err());
            assert!(!f.file("invalid").exists());
            let mut bad = RECEIVE.to_vec();
            bad[4] = "artifact";
            assert!(f.call(&bad).is_err());
            assert!(f.call(&["wallet", "pins", "records", "wallet2"]).is_err());
            let mut results = std::thread::scope(|s| {
                let a = s.spawn(|| f.call(RECEIVE));
                let b = s.spawn(|| f.call(RECEIVE));
                [a.join().unwrap(), b.join().unwrap()]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>()
            });
            assert_eq!(results.len(), 1);
            let commit = results.pop().unwrap();
            let marker: Commit = decode(&commit)?;
            let blob = f.file(&format!("records/{}.json", marker.record));
            let record = fs::read(&blob).unwrap();
            assert!(!std::str::from_utf8(&record)
                .unwrap()
                .contains(std::str::from_utf8(DATA).unwrap()));
            // Lose the original files and the command's response.
            for path in ["wallet", "grant", "sealed", "history", "artifact", "worker"] {
                fs::remove_file(f.file(path)).unwrap();
            }
            assert_eq!(f.call(&["wallet", "pins", "records", "wallet2"])?, commit);
            Wallet::restore(&fs::read(f.file("wallet2")).unwrap(), &marker.wallet)?;
            let recover = ["recover", "pins", "records", "cert", "kem", "restored"];
            assert_eq!(f.call(&recover)?, commit);
            assert_eq!(fs::read(f.file("restored")).unwrap(), DATA);
            assert!(f.call(&recover).is_err());
            fs::write(blob, b"{}").unwrap();
            assert!(f.call(&["wallet", "pins", "records", "wallet3"]).is_err());
            assert!(f.call(RECEIVE).is_err());
            Ok(())
        }
        #[test]
        fn controller_revocation_prevents_recovery_or_replay() -> Result<()> {
            let f = Factory::new()?;
            let mut revoke = [
                "revoke", "pins", "records", "history", "wallet", "grant", "proof",
            ];
            assert!(f.call(&revoke).is_err());
            revoke[6] = "stop";
            let marker = f.call(&revoke)?;
            assert!(f.call(RECEIVE).is_err());
            assert!(f.call(&revoke).is_err());
            assert_eq!(f.call(&["wallet", "pins", "records", "next"])?, marker);
            assert!(f
                .call(&["recover", "pins", "records", "cert", "kem", "never"])
                .is_err());
            assert!(!f.file("never").exists());
            Ok(())
        }
    }
}
