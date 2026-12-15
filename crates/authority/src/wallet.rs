//! Wallet authorization over an independently resolved identity. This module
//! holds public keys only. WebAuthn UV is checked by the relying party. Neither
//! a credential ID nor an active session grants access to a signing operation.
//!
//! Persist each accepted state and its externally retained pin atomically with
//! the authorized effect. Always resolve the latest witnessed identity before
//! preparing or accepting an intent. An old pin and an old database together
//! cannot detect rollback.

use crate::{
    digest,
    identity::{self, Checkpoint, Event, Resolved},
    Intent, Proof, Quorum, Result,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha384};
use std::collections::{BTreeMap, BTreeSet};

/// Additional controller proof for a relying party's *own* expected command.
/// The relying party sets the audience, binds the complete command and consumes
/// the challenge once. Never construct expected from the untrusted proof.
pub fn verify_request(
    identity: &Resolved,
    expected: &Intent,
    proofs: &[Proof],
    now: u64,
) -> Result<()> {
    let pin = &identity.checkpoint;
    if expected.purpose != "wallet.request"
        || expected.epoch != pin.epoch
        || expected.network != identity.network
        || expected.body["did"] != pin.did
        || expected.body["head"] != pin.head
    {
        return Err("wallet request outside identity");
    }
    identity
        .policy
        .as_ref()
        .ok_or("retired identity")?
        .current
        .verify(expected, proofs, now)
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Device {
    /// Digest of the trusted RP, credential ID and credential public key.
    pub credential: String,
    pub label: String,
    /// Separate hybrid device key, never derived from the passkey.
    pub key: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "action", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Command {
    /// Only inception or witnessed recovery permits an absent sponsor.
    Enroll {
        device: Device,
        sponsor: Option<String>,
    },
    Unlock {
        credential: String,
        session: String,
        until: u64,
    },
    /// Digest of the exact domain intent the caller will commit.
    Authorize {
        session: String,
        request: String,
    },
    /// Digest of the independently authorized agent grant.
    Grant {
        session: String,
        grant: String,
        until: u64,
    },
    RevokeGrant {
        session: String,
        grant: String,
    },
    Lock {
        session: String,
    },
    Remove {
        session: String,
        credential: String,
    },
}

#[derive(Clone, Debug)]
pub struct Fresh {
    pub operation: String,
    pub challenge: String,
    pub issued: u64,
    pub expires: u64,
}

#[derive(Default)]
pub struct Approvals<'a> {
    pub controller: &'a [Proof],
    pub device: &'a [Proof],
    pub applicant: &'a [Proof],
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Lease {
    owner: String,
    since: u64,
    until: u64,
}

impl Lease {
    fn live(&self, now: u64) -> bool {
        self.since <= now && now < self.until
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    identity: Checkpoint,
    policy_digest: String,
    network: String,
    audience: String,
    revision: u64,
    devices: BTreeMap<String, Device>,
    // Permanently burn credentials, both device halves, session and grant IDs.
    retired: BTreeSet<String>,
    sessions: BTreeMap<String, Lease>,
    grants: BTreeMap<String, Lease>,
}

pub struct Wallet(State);

fn id(value: &str) -> bool {
    value.len() == 96
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}
fn only(key: &str) -> Quorum {
    Quorum {
        threshold: 1,
        keys: vec![key.to_owned()],
    }
}

fn parts(key: &str) -> Result<(&str, &str)> {
    key.split_at_checked(64).ok_or("invalid device key")
}

fn fingerprints(device: &Device) -> Result<[String; 3]> {
    let (classical, lattice) = parts(&device.key)?;
    Ok([
        device.credential.clone(),
        digest(&classical)?,
        digest(&lattice)?,
    ])
}

impl Wallet {
    /// Only for a *new* account. Resolve the DID using an independent trust
    /// policy first. Re-open an existing account through restore.
    pub fn new(identity: &Resolved, audience: &str) -> Result<Self> {
        if identity.checkpoint.epoch != 1 || identity.policy.is_none() || audience.is_empty() {
            return Err("expected active inception");
        }
        Ok(Self(State {
            identity: identity.checkpoint.clone(),
            policy_digest: digest(&identity.policy)?,
            network: identity.network.clone(),
            audience: audience.to_owned(),
            revision: 0,
            devices: BTreeMap::new(),
            retired: BTreeSet::new(),
            sessions: BTreeMap::new(),
            grants: BTreeMap::new(),
        }))
    }

    /// The snapshot uses this version's deterministic field and BTree order.
    /// Do not rely on the hash of an untrusted file as an external pin.
    pub fn pin(&self) -> Result<String> {
        Self::snapshot_pin(&self.snapshot()?)
    }
    fn snapshot_pin(bytes: &[u8]) -> Result<String> {
        digest(&("zweb.wallet-state/1", hex::encode(Sha384::digest(bytes))))
    }
    pub fn snapshot(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(&self.0).map_err(|_| "cannot serialize wallet")
    }
    pub fn restore(bytes: &[u8], trusted_pin: &str) -> Result<Self> {
        if Self::snapshot_pin(bytes)? != trusted_pin {
            return Err("wallet pin mismatch");
        }
        Ok(Self(
            serde_json::from_slice(bytes).map_err(|_| "invalid wallet")?,
        ))
    }

    /// Only public device records, for inventory before and after replacement.
    pub fn inventory(&self) -> impl Iterator<Item = &Device> {
        self.0.devices.values()
    }

    /// Apply the exact next authenticated identity event. A lost device must
    /// never participate in its own replacement. No wallet passkey, session or
    /// operator privilege can substitute for the precommitted recovery quorum.
    pub fn advance(&mut self, history: &[Event], now: u64) -> Result<()> {
        let s = &mut self.0;
        let next = identity::advance(history, &s.identity.did, &s.network, Some(&s.identity), now)?;
        self.transition(history, next)
    }

    /// Catch up an offline wallet through a separately authenticated, current
    /// checkpoint. Verify each historical witness decision at its signing time.
    pub fn synchronize(&mut self, history: &[Event], trusted: &Checkpoint, now: u64) -> Result<()> {
        let s = &self.0;
        let next = identity::verify(history, &s.identity.did, &s.network, Some(&s.identity), now)?;
        if &next.checkpoint != trusted || next.checkpoint.epoch <= s.identity.epoch {
            return Err("unexpected catch-up checkpoint");
        }
        self.transition(history, next)
    }

    fn transition(&mut self, history: &[Event], next: Resolved) -> Result<()> {
        let policy_digest = digest(&next.policy)?;
        let s = &mut self.0;
        let recovery = history
            .iter()
            .skip(s.identity.epoch as usize)
            .any(|e| e.intent.purpose == "identity.recover");
        let revision = s.revision.checked_add(1).ok_or("revision limit")?;
        if recovery || next.policy.is_none() {
            let retired = s
                .devices
                .values()
                .map(fingerprints)
                .collect::<Result<Vec<_>>>()?;
            s.retired.extend(retired.into_iter().flatten());
            s.devices.clear();
        }
        s.grants.clear();
        s.sessions.clear();
        s.policy_digest = policy_digest;
        s.identity = next.checkpoint;
        s.revision = revision;
        Ok(())
    }

    fn current(&self, identity: &Resolved) -> Result<()> {
        if self.0.identity != identity.checkpoint
            || self.0.network != identity.network
            || identity.policy.is_none()
            || self.0.policy_digest != digest(&identity.policy)?
        {
            return Err("stale or retired wallet");
        }
        Ok(())
    }

    /// The caller must also enforce the agent's own proof and scope policy.
    pub fn grant_live(&self, identity: &Resolved, grant: &str, now: u64) -> bool {
        self.current(identity).is_ok()
            && self.0.grants.get(grant).is_some_and(|g| {
                g.live(now) && self.0.sessions.get(&g.owner).is_some_and(|s| s.live(now))
            })
    }

    /// Call after validating every agent proof and before releasing an effect.
    /// Persist the updated pin with the agent state in the same transaction.
    pub(crate) fn consume_grant(
        &mut self,
        identity: &Resolved,
        grant: &str,
        now: u64,
    ) -> Result<()> {
        if !self.grant_live(identity, grant, now) {
            return Err("inactive wallet grant");
        }
        let revision = self.0.revision.checked_add(1).ok_or("revision limit")?;
        self.0.grants.remove(grant);
        self.0.revision = revision;
        Ok(())
    }

    pub fn prepare(&self, identity: &Resolved, command: &Command, fresh: &Fresh) -> Result<Intent> {
        self.current(identity)?;
        Ok(Intent {
            profile: "zweb.intent/1".into(),
            network: self.0.network.clone(),
            audience: self.0.audience.clone(),
            purpose: match command {
                Command::Enroll { .. } => "wallet.enroll",
                Command::Unlock { .. } => "wallet.unlock",
                Command::Authorize { .. } => "wallet.authorize",
                Command::Grant { .. } => "wallet.grant",
                Command::RevokeGrant { .. } => "wallet.revoke-grant",
                Command::Lock { .. } => "wallet.lock",
                Command::Remove { .. } => "wallet.remove",
            }
            .into(),
            epoch: identity.checkpoint.epoch,
            operation: fresh.operation.clone(),
            challenge: fresh.challenge.clone(),
            issued: fresh.issued,
            expires: fresh.expires,
            body: json!({"did":self.0.identity.did,"head":self.0.identity.head,"wallet":self.pin()?,"command":command}),
        })
    }

    fn check_device(&self, identity: &Resolved, device: &Device, new: bool) -> Result<()> {
        let policy = identity.policy.as_ref().ok_or("retired identity")?;
        let (a, b) = parts(&device.key)?;
        for key in policy
            .current
            .keys
            .iter()
            .chain(&policy.witnesses.keys)
            .chain(&policy.recovery.keys)
        {
            let (other_a, other_b) = parts(key)?;
            if a == other_a || b == other_b {
                return Err("device shares identity key");
            }
        }
        if new {
            if self.0.devices.len() >= 32
                || device.label.trim().is_empty()
                || device.label.len() > 80
                || !device
                    .label
                    .bytes()
                    .all(|c| c.is_ascii_graphic() || c == b' ')
                || !id(&device.credential)
            {
                return Err("invalid device");
            }
            let parts = fingerprints(device)?;
            if parts.iter().any(|p| self.0.retired.contains(p)) {
                return Err("retired device");
            }
            for entry in self.0.devices.values() {
                if entry.label == device.label
                    || fingerprints(entry)?.iter().any(|p| parts.contains(p))
                {
                    return Err("device already enrolled");
                }
            }
        }
        Ok(())
    }

    /// verify_uv independently checks the fresh origin-bound WebAuthn ceremony
    /// for that credential against this exact intent. For enrollment it must
    /// confirm registration and possession of the new passkey, and also check
    /// the sponsor's UV if one exists. No raw user-presence flags are accepted.
    pub fn apply(
        &mut self,
        identity: &Resolved,
        command: &Command,
        fresh: &Fresh,
        proofs: Approvals<'_>,
        now: u64,
        mut verify_uv: impl FnMut(&str, &Intent) -> Result<()>,
    ) -> Result<()> {
        let expected = self.prepare(identity, command, fresh)?;
        let s = &self.0;
        let revision = s.revision.checked_add(1).ok_or("revision limit")?;
        identity
            .policy
            .as_ref()
            .ok_or("retired identity")?
            .current
            .verify(&expected, proofs.controller, now)?;
        let session_owner = |id: &str| -> Result<&str> {
            let session = s
                .sessions
                .get(id)
                .filter(|l| l.live(now))
                .ok_or("invalid session")?;
            Ok(&session.owner)
        };
        let credential = match command {
            Command::Enroll { sponsor, .. } if s.devices.is_empty() && sponsor.is_none() => None,
            Command::Enroll { sponsor, .. } => {
                Some(session_owner(sponsor.as_deref().ok_or("missing sponsor")?)?)
            }
            Command::Unlock { credential, .. } => Some(credential.as_str()),
            Command::Grant { session, .. }
            | Command::RevokeGrant { session, .. }
            | Command::Lock { session }
            | Command::Remove { session, .. }
            | Command::Authorize { session, .. } => Some(session_owner(session)?),
        };
        if let Some(credential) = credential {
            let device = s.devices.get(credential).ok_or("unknown device")?;
            self.check_device(identity, device, false)?;
            only(&device.key).verify(&expected, proofs.device, now)?;
        } else if !proofs.device.is_empty() {
            return Err("unexpected device proof");
        }
        if let Command::Enroll { device, .. } = command {
            self.check_device(identity, device, true)?;
            only(&device.key).verify(&expected, proofs.applicant, now)?;
        } else if !proofs.applicant.is_empty() {
            return Err("unexpected applicant proof");
        }
        if let Some(credential) = credential {
            verify_uv(credential, &expected)?;
        }
        let s = &mut self.0;
        match command {
            Command::Enroll { device, .. } => {
                verify_uv(&device.credential, &expected)?;
                s.devices.insert(device.credential.clone(), device.clone());
            }
            Command::Unlock {
                credential,
                session,
                until,
            } => {
                if !id(session)
                    || *until <= now
                    || *until - now > 86400
                    || s.retired.contains(session)
                    || s.sessions.values().filter(|l| l.until > now).count() >= 128
                {
                    return Err("invalid session lease");
                }
                s.retired.insert(session.clone());
                s.sessions.insert(
                    session.clone(),
                    Lease {
                        owner: credential.clone(),
                        since: now,
                        until: *until,
                    },
                );
            }
            Command::Grant {
                session,
                grant,
                until,
            } => {
                if !id(grant)
                    || *until <= now
                    || *until > s.sessions[session].until
                    || s.retired.contains(grant)
                    || s.grants.values().filter(|l| l.until > now).count() >= 1024
                {
                    return Err("invalid grant lease");
                }
                s.retired.insert(grant.clone());
                s.grants.insert(
                    grant.clone(),
                    Lease {
                        owner: session.clone(),
                        since: now,
                        until: *until,
                    },
                );
            }
            Command::Authorize { request, .. } => {
                if !id(request) {
                    return Err("invalid command digest");
                }
            }
            Command::RevokeGrant { grant, .. } => {
                s.grants.remove(grant).ok_or("unknown grant")?;
            }
            Command::Lock { session } => {
                s.sessions.remove(session);
            }
            Command::Remove { credential, .. } => {
                if s.devices.len() <= 1 {
                    return Err("use witnessed recovery to replace last device");
                }
                let entry = s.devices.get(credential).ok_or("unknown device")?;
                s.retired.extend(fingerprints(entry)?);
                s.devices.remove(credential);
                s.sessions.retain(|_, lease| &lease.owner != credential);
            }
        }
        s.sessions.retain(|_, lease| now < lease.until);
        s.grants
            .retain(|_, lease| now < lease.until && s.sessions.contains_key(&lease.owner));
        s.revision = revision;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{generate, public, sample, sign, Authority};

    fn fresh(n: u64) -> Fresh {
        Fresh {
            operation: format!("{n:064x}"),
            challenge: format!("{:064x}", 1000 + n),
            issued: 120,
            expires: 190,
        }
    }
    fn device(label: &str, key: &Authority) -> Device {
        Device {
            credential: digest(&label).unwrap(),
            label: label.into(),
            key: public(key),
        }
    }
    fn enroll(device: &Device) -> Command {
        Command::Enroll {
            device: device.clone(),
            sponsor: None,
        }
    }
    fn unlock(device: &Device) -> Command {
        Command::Unlock {
            credential: device.credential.clone(),
            session: digest(&("session", &device.label)).unwrap(),
            until: 300,
        }
    }
    fn approved(
        wallet: &mut Wallet,
        identity: &Resolved,
        cmd: &Command,
        controller: &Authority,
        signer: Option<&Authority>,
        applicant: Option<&Authority>,
    ) -> Result<()> {
        let f = fresh(wallet.0.revision + 1);
        let expected = wallet.prepare(identity, cmd, &f)?;
        let current = sign(controller, &expected)?;
        let device = signer.map(|k| sign(k, &expected)).transpose()?;
        let applicant = applicant.map(|k| sign(k, &expected)).transpose()?;
        wallet.apply(
            identity,
            cmd,
            &f,
            Approvals {
                controller: &[current],
                device: device.as_slice(),
                applicant: applicant.as_slice(),
            },
            125,
            |_, intent| {
                assert_eq!(*intent, expected);
                Ok(())
            },
        )
    }
    #[test]
    fn server_request_uses_expected_payload_and_current_head() {
        let (_, id, current) = identity::fixture();
        let expected = sample(
            "wallet.request",
            json!({
                "did":id.checkpoint.did,"head":id.checkpoint.head,"route":"grant","amount":10
            }),
        );
        let proof = sign(&current, &expected).unwrap();
        let verify =
            |req: &Intent, p: &Proof, t| verify_request(&id, req, std::slice::from_ref(p), t);
        verify(&expected, &proof, 125).unwrap();
        assert!(verify_request(&id, &expected, &[], 125).is_err());
        assert!(verify(&expected, &proof, 201).is_err());
        for half in [0, 128] {
            let mut broken = proof.clone();
            let flip = if broken.signature.as_bytes()[half] == b'0' {
                "1"
            } else {
                "0"
            };
            broken.signature.replace_range(half..half + 1, flip);
            assert!(verify(&expected, &broken, 125).is_err());
        }
        let mut substituted = expected.clone();
        substituted.body["amount"] = json!(11);
        assert!(verify(&substituted, &proof, 125).is_err());
        for field in ["did", "head"] {
            let mut bad = expected.clone();
            bad.body[field] = json!("foreign");
            assert!(verify(&bad, &sign(&current, &bad).unwrap(), 125).is_err());
        }
        let mut bad = expected.clone();
        bad.epoch += 1;
        assert!(verify(&bad, &sign(&current, &bad).unwrap(), 125).is_err());
        bad = expected.clone();
        bad.purpose = "wallet.unlock".into();
        assert!(verify(&bad, &sign(&current, &bad).unwrap(), 125).is_err());
        bad.profile = "zweb.intent/2".into();
        assert!(verify(&bad, &proof, 125).is_err());
        let mut retired = id.clone();
        retired.policy = None;
        assert!(verify_request(&retired, &expected, &[proof], 125).is_err());
    }

    #[test]
    fn neither_session_nor_controller_substitutes_for_present_device() {
        let (_, id, current) = identity::fixture();
        let key = generate().unwrap();
        let phone = device("Phone", &key);
        let mut w = Wallet::new(&id, "service").unwrap();
        assert!(approved(&mut w, &id, &enroll(&phone), &current, None, None).is_err());
        assert!(approved(
            &mut w,
            &id,
            &enroll(&device("Shared", &current)),
            &current,
            None,
            Some(&current)
        )
        .is_err());
        approved(&mut w, &id, &enroll(&phone), &current, None, Some(&key)).unwrap();
        approved(&mut w, &id, &unlock(&phone), &current, Some(&key), None).unwrap();
        let session = digest(&("session", "Phone")).unwrap();
        let cmd = Command::Authorize {
            session: session.clone(),
            request: digest(&"signed-transaction").unwrap(),
        };
        let mut forged = id.clone();
        forged.policy.as_mut().unwrap().current = only(&public(&generate().unwrap()));
        assert!(w.prepare(&forged, &cmd, &fresh(3)).is_err());
        let f = fresh(3);
        let expected = w.prepare(&id, &cmd, &f).unwrap();
        let controller = [sign(&current, &expected).unwrap()];
        let device_sig = [sign(&key, &expected).unwrap()];
        let both = || Approvals {
            controller: &controller,
            device: &device_sig,
            applicant: &[],
        };
        let pin = w.pin().unwrap();
        assert!(w
            .apply(&id, &cmd, &f, Approvals::default(), 125, |_, _| Ok(()))
            .is_err());
        assert!(w
            .apply(
                &id,
                &cmd,
                &f,
                Approvals {
                    device: &[],
                    ..both()
                },
                125,
                |_, _| Ok(())
            )
            .is_err());
        assert!(w
            .apply(
                &id,
                &cmd,
                &f,
                Approvals {
                    controller: &[],
                    ..both()
                },
                125,
                |_, _| Ok(())
            )
            .is_err());
        assert!(w
            .apply(&id, &cmd, &f, both(), 125, |_, _| Err("no UV"))
            .is_err());
        let other = Command::Authorize {
            session: session.clone(),
            request: digest(&"changed-transaction").unwrap(),
        };
        assert!(w
            .apply(&id, &other, &f, both(), 125, |_, _| Ok(()))
            .is_err());
        assert_eq!(w.pin().unwrap(), pin);
        w.apply(&id, &cmd, &f, both(), 125, |credential, intent| {
            assert_eq!(credential, phone.credential);
            assert_eq!(intent, &expected);
            Ok(())
        })
        .unwrap();
        assert!(w.apply(&id, &cmd, &f, both(), 125, |_, _| Ok(())).is_err());
        let key2 = generate().unwrap();
        let replacement = device("Laptop", &key2);
        assert!(approved(
            &mut w,
            &id,
            &enroll(&replacement),
            &current,
            None,
            Some(&key2)
        )
        .is_err());
        let sponsored = Command::Enroll {
            device: replacement.clone(),
            sponsor: Some(session.clone()),
        };
        assert!(approved(&mut w, &id, &sponsored, &current, None, Some(&key2)).is_err());
        approved(&mut w, &id, &sponsored, &current, Some(&key), Some(&key2)).unwrap();
        let grant = digest(&"grant").unwrap();
        let delegate = Command::Grant {
            session: session.clone(),
            grant: grant.clone(),
            until: 220,
        };
        approved(&mut w, &id, &delegate, &current, Some(&key), None).unwrap();
        assert!(w.grant_live(&id, &grant, 126));
        assert!(!w.grant_live(&id, &grant, 220));
        assert!(!w.grant_live(&id, &grant, 124));
        let state = w.snapshot().unwrap();
        let pin = w.pin().unwrap();
        let mut worker = Wallet::restore(&state, &pin).unwrap();
        assert!(worker.consume_grant(&id, &grant, 220).is_err());
        assert_eq!(worker.pin().unwrap(), pin);
        worker.consume_grant(&id, &grant, 126).unwrap();
        assert!(worker.consume_grant(&id, &grant, 126).is_err());
        assert!(Wallet::restore(&state, &worker.pin().unwrap()).is_err());
        approved(
            &mut w,
            &id,
            &Command::RevokeGrant {
                session: session.clone(),
                grant: grant.clone(),
            },
            &current,
            Some(&key),
            None,
        )
        .unwrap();
        assert!(!w.grant_live(&id, &grant, 126));
        assert!(approved(&mut w, &id, &delegate, &current, Some(&key), None).is_err());
        let revoke = Command::Remove {
            session,
            credential: phone.credential.clone(),
        };
        approved(&mut w, &id, &revoke, &current, Some(&key), None).unwrap();
        assert!(approved(&mut w, &id, &cmd, &current, Some(&key), None).is_err());
        assert_eq!(w.inventory().collect::<Vec<_>>(), vec![&replacement]);
    }

    #[test]
    fn lost_device_recovery_revokes_all_grants_sessions_and_credentials() {
        let (history, recovered, current, new_current) = identity::recovered_fixture();
        let id =
            identity::verify(&history[..1], &recovered.checkpoint.did, "test", None, 110).unwrap();
        let lost = generate().unwrap();
        let phone = device("Lost", &lost);
        let mut w = Wallet::new(&id, "service").unwrap();
        approved(&mut w, &id, &enroll(&phone), &current, None, Some(&lost)).unwrap();
        approved(&mut w, &id, &unlock(&phone), &current, Some(&lost), None).unwrap();
        let session = digest(&("session", "Lost")).unwrap();
        let grant = digest(&"live grant").unwrap();
        let cmd = Command::Grant {
            session: session.clone(),
            grant: grant.clone(),
            until: 220,
        };
        approved(&mut w, &id, &cmd, &current, Some(&lost), None).unwrap();
        assert!(w.grant_live(&id, &grant, 126));
        assert!(!w.grant_live(&recovered, &grant, 126));
        let before = w.snapshot().unwrap();
        let mut tampered = history.clone();
        tampered[1].proofs.remove(1);
        assert!(w.advance(&tampered, 130).is_err());
        assert_eq!(before, w.snapshot().unwrap());
        let mut offline = Wallet::restore(&before, &w.pin().unwrap()).unwrap();
        // Replacement has no access to either lost signing key.
        drop(current);
        w.advance(&history, 130).unwrap();
        assert!(!w.grant_live(&recovered, &grant, 131));
        assert!(w.0.sessions.is_empty());
        assert!(w.0.grants.is_empty());
        assert!(w.inventory().next().is_none());
        assert!(w.advance(&history, 130).is_err());
        assert!(Wallet::restore(&before, &w.pin().unwrap()).is_err());
        let mut modified = w.snapshot().unwrap();
        modified.push(b' ');
        assert!(Wallet::restore(&modified, &w.pin().unwrap()).is_err());
        assert!(offline.advance(&history, 500).is_err());
        assert!(offline.synchronize(&history, &id.checkpoint, 500).is_err());
        offline
            .synchronize(&history, &recovered.checkpoint, 500)
            .unwrap();
        assert_eq!(offline.pin().unwrap(), w.pin().unwrap());
        assert!(approved(
            &mut w,
            &recovered,
            &enroll(&phone),
            &new_current,
            None,
            Some(&lost)
        )
        .is_err());
        let new = generate().unwrap();
        let fresh_device = device("Replacement", &new);
        approved(
            &mut w,
            &recovered,
            &enroll(&fresh_device),
            &new_current,
            None,
            Some(&new),
        )
        .unwrap();
        assert!(approved(
            &mut w,
            &recovered,
            &unlock(&phone),
            &new_current,
            Some(&lost),
            None
        )
        .is_err());
        approved(
            &mut w,
            &recovered,
            &unlock(&fresh_device),
            &new_current,
            Some(&new),
            None,
        )
        .unwrap();
        assert!(approved(
            &mut w,
            &recovered,
            &Command::Lock { session },
            &new_current,
            Some(&new),
            None
        )
        .is_err());
        assert_eq!(w.inventory().collect::<Vec<_>>(), vec![&fresh_device]);
        let pin = w.pin().unwrap();
        let mut restored = Wallet::restore(&w.snapshot().unwrap(), &pin).unwrap();
        let tx = Command::Authorize {
            session: digest(&("session", "Replacement")).unwrap(),
            request: digest(&"new action").unwrap(),
        };
        approved(
            &mut restored,
            &recovered,
            &tx,
            &new_current,
            Some(&new),
            None,
        )
        .unwrap();
    }
}
