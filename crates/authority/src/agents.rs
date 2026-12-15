//! Single-attempt agent grants. The service reconstructs each intent from its own
//! current assignment, challenge and authenticated keys. No subdelegation, tool,
//! publication, payment or approval authority is inherited by delivering a result.
//!
//! Persist the grant operation ID uniquely. Lock the assignment, recheck the wallet
//! grant ID, lease fence and policy, then atomically compare and advance the trusted
//! checkpoint before releasing a result. A checkpoint bundled with an untrusted
//! snapshot provides no rollback protection. Revocation fences new acceptance.
//! It cannot erase artifacts or secrets an earlier recipient already obtained.

use crate::storage::{self, Envelope, Recipient, Secret};
use crate::{digest, public, sign, Authority, Intent, Proof, Quorum, Result};
use crate::{identity::Resolved, wallet::Wallet};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha384};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Stage {
    Implement,
    Test,
    Review,
}

/// Source, input set, runtime and recipient certificate are separate SHA-384 pins.
/// The controller authenticates both worker and recipient before issuing this grant.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub network: String,
    pub audience: String,
    pub epoch: u64,
    pub controller_checkpoint: String,
    pub issuer: Quorum,
    pub realm: String,
    pub case_id: String,
    pub revision: u64,
    pub fence: u64,
    pub stage: Stage,
    pub source: String,
    pub inputs: String,
    pub runtime: String,
    pub worker: String,
    pub receiver: String,
    pub recipient_certificate: String,
    pub max_bytes: u64,
}

/// From the verifier's challenge ledger, never from a worker-provided request.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Ticket {
    pub operation: String,
    pub challenge: String,
    pub issued: u64,
    pub expires: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Handoff {
    pub envelope: Envelope,
    pub proof: Proof,
}

impl Handoff {
    pub fn decode(bytes: &[u8], current: &Policy) -> Result<Self> {
        if bytes.len() > 2 * current.max_bytes.min(storage::MAX_PLAINTEXT as u64) as usize + 32_768
        {
            return Err("handoff wire limit");
        }
        crate::decode(bytes)
    }
}

pub struct Verification<'a> {
    pub identity: &'a Resolved,
    pub secret: &'a Secret,
    pub recipient: &'a Recipient,
    pub expected_artifact: &'a str,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
enum Outcome {
    Revoked {
        ticket: Ticket,
        approvals: Vec<Proof>,
    },
    Received {
        ticket: Ticket,
        envelope_id: String,
        proof: Proof,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    grant: Ticket,
    approvals: Vec<Proof>,
    outcome: Option<Outcome>,
}

/// Only an authorized new grant or a snapshot matching an independently trusted
/// head can construct this state. The record contains no keys capable of signing
/// or decrypting, and no plaintext artifact digest.
pub struct Assignment {
    policy: Policy,
    record: Record,
}

/// Local verification pin for independently reproduced bytes. Do not send it
/// alongside the ciphertext, especially for low-entropy private results.
pub fn artifact_pin(bytes: &[u8]) -> String {
    hex::encode(
        Sha384::new()
            .chain_update(b"zweb.agents.artifact/1\0")
            .chain_update(bytes)
            .finalize(),
    )
}

fn is_digest(value: &str) -> bool {
    value.len() == 96
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

impl Policy {
    fn worker_quorum(&self) -> Quorum {
        Quorum {
            keys: vec![self.worker.clone()],
            threshold: 1,
        }
    }

    fn intent(&self, purpose: &str, ticket: &Ticket, body: Value) -> Intent {
        Intent {
            profile: "zweb.intent/1".into(),
            network: self.network.clone(),
            audience: self.audience.clone(),
            epoch: self.epoch,
            purpose: purpose.to_owned(),
            operation: ticket.operation.clone(),
            challenge: ticket.challenge.clone(),
            issued: ticket.issued,
            expires: ticket.expires,
            body,
        }
    }

    pub fn grant_intent(&self, ticket: &Ticket) -> Result<Intent> {
        self.issuer.validate()?;
        self.worker_quorum().validate()?;
        Quorum {
            keys: vec![self.receiver.clone()],
            threshold: 1,
        }
        .validate()?;
        let separated = |a: &str, b: &str| {
            a.as_bytes()[..64] != b.as_bytes()[..64] && a.as_bytes()[64..] != b.as_bytes()[64..]
        };
        if !separated(&self.worker, &self.receiver)
            || self
                .issuer
                .keys
                .iter()
                .any(|key| !separated(key, &self.worker) || !separated(key, &self.receiver))
        {
            return Err("agent role key reuse");
        }
        if [&self.realm, &self.case_id].iter().any(|v| {
            v.is_empty()
                || v.len() > 256
                || !v
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"._:-".contains(&c))
        }) || [
            &self.controller_checkpoint,
            &self.source,
            &self.inputs,
            &self.runtime,
            &self.recipient_certificate,
        ]
        .iter()
        .any(|v| !is_digest(v))
            || self.revision == 0
            || self.fence == 0
            || !(1..=storage::MAX_PLAINTEXT as u64).contains(&self.max_bytes)
        {
            return Err("invalid agent scope");
        }
        let intent = self.intent("agents.grant", ticket, json!({"scope":self}));
        intent.validate(ticket.issued)?;
        Ok(intent)
    }

    pub fn issue(&self, ticket: Ticket, approvals: Vec<Proof>, now: u64) -> Result<Assignment> {
        self.issuer
            .verify(&self.grant_intent(&ticket)?, &approvals, now)?;
        Ok(Assignment {
            policy: self.clone(),
            record: Record {
                grant: ticket,
                approvals,
                outcome: None,
            },
        })
    }
}

impl Assignment {
    pub fn grant_id(&self) -> Result<String> {
        digest(&self.policy.grant_intent(&self.record.grant)?)
    }

    pub fn checkpoint(&self) -> Result<String> {
        digest(&("zweb.agents.checkpoint/1", &self.policy, &self.record))
    }

    pub fn snapshot(&self) -> Result<Vec<u8>> {
        crate::canonical(&self.record)
    }

    /// Restore historical signatures at their declared issuance times, then
    /// check current time and policy again on every live operation.
    pub fn restore(policy: &Policy, trusted_head: &str, snapshot: &[u8]) -> Result<Self> {
        if snapshot.len() > 1_048_576 {
            return Err("agent snapshot size");
        }
        let record: Record = crate::decode(snapshot)?;
        let assignment = Self {
            policy: policy.clone(),
            record,
        };
        if assignment.checkpoint()? != trusted_head {
            return Err("agent checkpoint mismatch");
        }
        let grant = &assignment.record.grant;
        policy.issuer.verify(
            &policy.grant_intent(grant)?,
            &assignment.record.approvals,
            grant.issued,
        )?;
        match &assignment.record.outcome {
            None => {}
            Some(Outcome::Revoked { ticket, approvals }) => {
                let intent = assignment.action(ticket, None)?;
                policy.issuer.verify(&intent, approvals, ticket.issued)?;
            }
            Some(Outcome::Received {
                ticket,
                envelope_id,
                proof,
            }) => {
                let intent = assignment.action(ticket, Some(envelope_id))?;
                policy.worker_quorum().verify(
                    &intent,
                    std::slice::from_ref(proof),
                    ticket.issued,
                )?;
            }
        }
        Ok(assignment)
    }

    fn active(&self, current: &Policy, now: u64) -> Result<()> {
        if self.record.outcome.is_some() || current != &self.policy {
            return Err("agent grant closed or superseded");
        }
        current.grant_intent(&self.record.grant)?.validate(now)
    }

    fn action(&self, ticket: &Ticket, envelope: Option<&str>) -> Result<Intent> {
        let grant = &self.record.grant;
        if ticket.operation == grant.operation
            || ticket.challenge == grant.challenge
            || ticket.issued < grant.issued
            || ticket.expires > grant.expires
        {
            return Err("invalid agent challenge");
        }
        let id = self.grant_id()?;
        Ok(match envelope {
            Some(pin) if is_digest(pin) => self.policy.intent(
                "agents.artifact",
                ticket,
                json!({"grant":id,"envelope":pin}),
            ),
            Some(_) => return Err("invalid envelope pin"),
            None => self
                .policy
                .intent("agents.revoke", ticket, json!({"grant":id})),
        })
    }

    fn context(&self, ticket: &Ticket) -> Result<storage::Context> {
        Ok(storage::Context {
            network: self.policy.network.clone(),
            epoch: self.policy.epoch,
            object: digest(&("zweb.agents.delivery/1", ticket))?,
            version: self.policy.fence,
            policy: self.grant_id()?,
            purpose: "agents.handoff".into(),
        })
    }

    fn active_grant(
        &self,
        current: &Policy,
        wallet: &Wallet,
        identity: &Resolved,
        now: u64,
    ) -> Result<String> {
        self.active(current, now)?;
        let grant = self.grant_id()?;
        if identity.network != current.network
            || identity.checkpoint.epoch != current.epoch
            || digest(&identity.checkpoint)? != current.controller_checkpoint
            || identity.policy.as_ref().map(|p| &p.current) != Some(&current.issuer)
            || !wallet.grant_live(identity, &grant, now)
        {
            return Err("agent wallet authority expired or superseded");
        }
        Ok(grant)
    }

    pub fn revocation_intent(&self, ticket: &Ticket) -> Result<Intent> {
        self.action(ticket, None)
    }

    pub fn revoke(
        &mut self,
        current: &Policy,
        ticket: Ticket,
        approvals: Vec<Proof>,
        wallet: &mut Wallet,
        identity: &Resolved,
        now: u64,
    ) -> Result<()> {
        let grant = self.active_grant(current, wallet, identity, now)?;
        current
            .issuer
            .verify(&self.revocation_intent(&ticket)?, &approvals, now)?;
        wallet.consume_grant(identity, &grant, now)?;
        self.record.outcome = Some(Outcome::Revoked { ticket, approvals });
        Ok(())
    }

    /// The worker encrypts to the exact certificate approved in the original
    /// grant. Neither the broker nor a new key of the same owner can substitute it.
    pub fn seal(
        &self,
        current: &Policy,
        ticket: &Ticket,
        worker: &Authority,
        recipient: &Recipient,
        bytes: &[u8],
        now: u64,
    ) -> Result<Handoff> {
        self.active(current, now)?;
        if public(worker) != current.worker
            || digest(recipient)? != current.recipient_certificate
            || bytes.is_empty()
            || bytes.len() as u64 > current.max_bytes
        {
            return Err("agent handoff out of scope");
        }
        let envelope = storage::seal(
            worker,
            recipient,
            &current.receiver,
            &self.context(ticket)?,
            bytes,
        )?;
        let intent = self.action(ticket, Some(&envelope.export()?.1))?;
        intent.validate(now)?;
        Ok(Handoff {
            envelope,
            proof: sign(worker, &intent)?,
        })
    }

    fn open(
        &self,
        ticket: &Ticket,
        handoff: &Handoff,
        secret: &Secret,
        recipient: &Recipient,
        expected_artifact: &str,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let context = self.context(ticket)?;
        if digest(recipient)? != self.policy.recipient_certificate {
            return Err("recipient certificate changed");
        }
        secret.check_recipient(recipient, &self.policy.receiver, &context)?;
        let bytes = storage::open(
            secret,
            &self.policy.worker,
            &self.policy.receiver,
            &context,
            &handoff.envelope,
        )?;
        if bytes.is_empty()
            || bytes.len() as u64 > self.policy.max_bytes
            || artifact_pin(&bytes) != expected_artifact
        {
            return Err("artifact verification failed");
        }
        Ok(bytes)
    }

    /// Recover bytes of a previously committed result. Restore the assignment
    /// from a separately pinned terminal checkpoint first. This read-only API
    /// cannot authorize a second delivery, a revoked result, or a new artifact.
    pub fn recover(
        &self,
        handoff: &Handoff,
        secret: &Secret,
        recipient: &Recipient,
        expected_artifact: &str,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let Some(Outcome::Received {
            ticket,
            envelope_id,
            proof,
        }) = &self.record.outcome
        else {
            return Err("no accepted agent result");
        };
        if &handoff.proof != proof || &handoff.envelope.export()?.1 != envelope_id {
            return Err("committed envelope mismatch");
        }
        self.open(ticket, handoff, secret, recipient, expected_artifact)
    }

    /// Call under the authoritative assignment lock. Verify the ciphertext
    /// signature before opening, then compare the actual bytes to an independent
    /// local pin. A signed worker assertion alone cannot satisfy this comparison.
    pub fn receive(
        &mut self,
        current: &Policy,
        ticket: Ticket,
        handoff: &Handoff,
        verification: Verification<'_>,
        wallet: &mut Wallet,
        now: u64,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let grant = self.active_grant(current, wallet, verification.identity, now)?;
        let envelope_id = handoff.envelope.export()?.1;
        let intent = self.action(&ticket, Some(&envelope_id))?;
        current
            .worker_quorum()
            .verify(&intent, std::slice::from_ref(&handoff.proof), now)?;
        let bytes = self.open(
            &ticket,
            handoff,
            verification.secret,
            verification.recipient,
            verification.expected_artifact,
        )?;
        wallet.consume_grant(verification.identity, &grant, now)?;
        self.record.outcome = Some(Outcome::Received {
            ticket,
            envelope_id,
            proof: handoff.proof.clone(),
        });
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        generate, identity,
        wallet::{Approvals, Command, Device, Fresh},
    };
    const ARTIFACT: &[u8] = b"private deployment manifest";

    struct Work {
        wallet: Wallet,
        identity: Resolved,
        history: Vec<identity::Event>,
        issuer: Authority,
        worker: Authority,
        receiver: Authority,
        secret: Secret,
        recipient: Recipient,
        policy: Policy,
        assignment: Assignment,
        grant: Ticket,
        ticket: Ticket,
    }

    impl Work {
        fn new() -> Result<Self> {
            let (history, recovered, issuer, _) = identity::recovered_fixture();
            let identity =
                identity::verify(&history[..1], &recovered.checkpoint.did, "test", None, 105)?;
            let worker = generate()?;
            let receiver = generate()?;
            let secret = Secret::generate()?;
            let recipient = secret.recipient(&receiver, "test", 1)?;
            let policy = Policy {
                network: "test".into(),
                audience: "service".into(),
                epoch: 1,
                controller_checkpoint: digest(&identity.checkpoint)?,
                issuer: Quorum {
                    keys: vec![public(&issuer)],
                    threshold: 1,
                },
                realm: "realm-A".into(),
                case_id: "case-4".into(),
                revision: 7,
                fence: 3,
                stage: Stage::Implement,
                source: digest(&"source")?,
                inputs: digest(&"inputs")?,
                runtime: digest(&"runtime")?,
                worker: public(&worker),
                receiver: public(&receiver),
                recipient_certificate: digest(&recipient)?,
                max_bytes: 100,
            };
            let grant = Ticket {
                issued: 100,
                expires: 200,
                operation: "01".repeat(32),
                challenge: "02".repeat(32),
            };
            let ticket = Ticket {
                issued: 110,
                expires: 180,
                operation: "03".repeat(32),
                challenge: "04".repeat(32),
            };
            let approval = sign(&issuer, &policy.grant_intent(&grant)?)?;
            let assignment = policy.issue(grant.clone(), vec![approval], 105)?;
            let mut wallet = Wallet::new(&identity, &policy.audience)?;
            let device = generate()?;
            let credential = digest(&"credential")?;
            let session = digest(&"session")?;
            let commands = [
                Command::Enroll {
                    device: Device {
                        credential: credential.clone(),
                        label: "Phone".into(),
                        key: public(&device),
                    },
                    sponsor: None,
                },
                Command::Unlock {
                    credential: credential.clone(),
                    session: session.clone(),
                    until: 210,
                },
                Command::Grant {
                    session,
                    grant: assignment.grant_id()?,
                    until: 200,
                },
            ];
            for (index, cmd) in commands.iter().enumerate() {
                let fresh = Fresh {
                    operation: format!("{:064x}", index + 2000),
                    challenge: format!("{:064x}", index + 3000),
                    issued: 105,
                    expires: 160,
                };
                let intent = wallet.prepare(&identity, cmd, &fresh)?;
                let control = [sign(&issuer, &intent)?];
                let proof = [sign(&device, &intent)?];
                let mut approvals = Approvals {
                    controller: &control,
                    ..Approvals::default()
                };
                if index == 0 {
                    approvals.applicant = &proof;
                } else {
                    approvals.device = &proof;
                }
                // Test UV adapter. The real relying party verifies WebAuthn.
                wallet.apply(&identity, cmd, &fresh, approvals, 106, |c, i| {
                    assert_eq!(c, credential);
                    assert_eq!(i, &intent);
                    Ok(())
                })?;
            }
            Ok(Self {
                wallet,
                identity,
                history,
                issuer,
                worker,
                receiver,
                secret,
                recipient,
                policy,
                assignment,
                grant,
                ticket,
            })
        }

        fn deliver(&self) -> Result<Handoff> {
            self.assignment.seal(
                &self.policy,
                &self.ticket,
                &self.worker,
                &self.recipient,
                ARTIFACT,
                115,
            )
        }

        fn accept(&mut self, h: &Handoff) -> Result<Zeroizing<Vec<u8>>> {
            self.assignment.receive(
                &self.policy,
                self.ticket.clone(),
                h,
                Verification {
                    identity: &self.identity,
                    secret: &self.secret,
                    recipient: &self.recipient,
                    expected_artifact: &artifact_pin(ARTIFACT),
                },
                &mut self.wallet,
                120,
            )
        }
    }

    #[test]
    fn signed_encrypted_delivery_and_cold_restore() -> Result<()> {
        let mut w = Work::new()?;
        let old = w.assignment.snapshot()?;
        let pin = w.assignment.checkpoint()?;
        let wire = crate::canonical(&w.deliver()?)?;
        let text = std::str::from_utf8(&wire).unwrap();
        assert!(!text.contains(std::str::from_utf8(ARTIFACT).unwrap()));
        assert!(!text.contains(&artifact_pin(ARTIFACT)));
        assert!(!text.contains(&hex::encode(ARTIFACT)));
        let h = Handoff::decode(&wire, &w.policy)?;
        let mut padded = wire.clone();
        padded.push(b' ');
        assert!(Handoff::decode(&padded, &w.policy).is_err());
        assert!(Handoff::decode(&vec![0; 65536], &w.policy).is_err());
        w.assignment = Assignment::restore(&w.policy, &pin, &old)?;
        assert_eq!(w.accept(&h)?.as_slice(), ARTIFACT);
        let head = w.assignment.checkpoint()?;
        assert_ne!(head, pin);
        assert!(w.accept(&h).is_err());
        assert!(Assignment::restore(&w.policy, &head, &old).is_err());
        w.assignment = Assignment::restore(&w.policy, &head, &w.assignment.snapshot()?)?;
        assert!(w.accept(&h).is_err());
        assert!(!w
            .wallet
            .grant_live(&w.identity, &w.assignment.grant_id()?, 120));
        // Even a second process with the pre-commit assignment snapshot must
        // recheck the wallet's independently persisted grant consumption.
        w.assignment = Assignment::restore(&w.policy, &pin, &old)?;
        assert!(w.accept(&h).is_err());
        Ok(())
    }

    #[test]
    fn witnessed_device_recovery_fences_old_grants() -> Result<()> {
        let mut w = Work::new()?;
        let h = w.deliver()?;
        let pin = w.assignment.checkpoint()?;
        assert!(w
            .wallet
            .grant_live(&w.identity, &w.assignment.grant_id()?, 120));
        w.wallet.advance(&w.history, 120)?;
        assert!(w.accept(&h).is_err());
        w.identity = identity::verify(&w.history, &w.identity.checkpoint.did, "test", None, 120)?;
        assert!(w.accept(&h).is_err());
        assert_eq!(w.assignment.checkpoint()?, pin);
        Ok(())
    }

    #[test]
    fn signed_revocation_fences_an_in_flight_result() -> Result<()> {
        let mut w = Work::new()?;
        let h = w.deliver()?;
        let old = w.assignment.snapshot()?;
        let revoke = w.assignment.revocation_intent(&w.ticket)?;
        assert!(w
            .assignment
            .revoke(
                &w.policy,
                w.ticket.clone(),
                vec![sign(&w.worker, &revoke)?],
                &mut w.wallet,
                &w.identity,
                120
            )
            .is_err());
        assert!(w
            .assignment
            .revoke(
                &w.policy,
                w.ticket.clone(),
                vec![h.proof.clone()],
                &mut w.wallet,
                &w.identity,
                120
            )
            .is_err());
        w.assignment.revoke(
            &w.policy,
            w.ticket.clone(),
            vec![sign(&w.issuer, &revoke)?],
            &mut w.wallet,
            &w.identity,
            120,
        )?;
        let pin = w.assignment.checkpoint()?;
        assert!(!w
            .wallet
            .grant_live(&w.identity, &w.assignment.grant_id()?, 120));
        assert!(Assignment::restore(&w.policy, &pin, &old).is_err());
        w.assignment = Assignment::restore(&w.policy, &pin, &w.assignment.snapshot()?)?;
        assert!(w.accept(&h).is_err());
        assert!(w.deliver().is_err());
        assert!(w
            .assignment
            .revoke(
                &w.policy,
                w.ticket.clone(),
                vec![sign(&w.issuer, &revoke)?],
                &mut w.wallet,
                &w.identity,
                121
            )
            .is_err());
        Ok(())
    }

    #[test]
    fn reject_role_reuse_scope_change_and_signature_downgrade() -> Result<()> {
        let w = Work::new()?;
        let intent = w.policy.grant_intent(&w.grant)?;
        let approval = sign(&w.issuer, &intent)?;
        for half in [&approval.signature[..128], &approval.signature[128..]] {
            let mut weak = approval.clone();
            weak.signature = half.to_owned();
            assert!(w.policy.issue(w.grant.clone(), vec![weak], 101).is_err());
        }
        let mut mixed = approval.clone();
        let other = sign(&w.worker, &intent)?;
        mixed
            .signature
            .replace_range(128.., &other.signature[128..]);
        assert!(w.policy.issue(w.grant.clone(), vec![mixed], 101).is_err());
        let mut uncertain = w.policy.clone();
        uncertain
            .worker
            .replace_range(..64, &uncertain.receiver[..64]);
        assert!(uncertain.grant_intent(&w.grant).is_err());
        let mut substituted = w.policy.clone();
        substituted.stage = Stage::Review;
        assert!(substituted
            .issue(w.grant.clone(), vec![approval.clone()], 101)
            .is_err());
        assert!(w
            .policy
            .issue(w.grant.clone(), vec![approval], 201)
            .is_err());
        let mut unknown = serde_json::to_value(&w.policy).unwrap();
        unknown["delegate"] = json!(true);
        assert!(serde_json::from_value::<Policy>(unknown).is_err());
        Ok(())
    }

    #[test]
    fn reject_forged_handoff_bad_recipient_wrong_artifact_and_stale_fence() -> Result<()> {
        let mut w = Work::new()?;
        let h = w.deliver()?;
        let pin = w.assignment.checkpoint()?;
        let mut other = w.deliver()?;
        other.proof = h.proof.clone();
        assert!(w.accept(&other).is_err());
        let alt = Secret::generate()?;
        let substitute = alt.recipient(&w.receiver, "test", 1)?;
        assert!(w
            .assignment
            .seal(&w.policy, &w.ticket, &w.worker, &substitute, ARTIFACT, 111)
            .is_err());
        let artifact = artifact_pin(ARTIFACT);
        let verify = || Verification {
            identity: &w.identity,
            secret: &w.secret,
            recipient: &w.recipient,
            expected_artifact: &artifact,
        };
        assert!(w
            .assignment
            .receive(
                &w.policy,
                w.ticket.clone(),
                &h,
                Verification {
                    secret: &alt,
                    ..verify()
                },
                &mut w.wallet,
                111
            )
            .is_err());
        assert!(w
            .assignment
            .receive(
                &w.policy,
                w.ticket.clone(),
                &h,
                Verification {
                    expected_artifact: &artifact_pin(b"other bytes"),
                    ..verify()
                },
                &mut w.wallet,
                111
            )
            .is_err());
        let mut changed = w.ticket.clone();
        changed.challenge = "ee".repeat(32);
        assert!(w
            .assignment
            .receive(&w.policy, changed, &h, verify(), &mut w.wallet, 111)
            .is_err());
        assert!(w
            .assignment
            .receive(
                &w.policy,
                w.ticket.clone(),
                &h,
                verify(),
                &mut w.wallet,
                181
            )
            .is_err());
        let mut superseded = w.policy.clone();
        superseded.fence += 1;
        assert!(w
            .assignment
            .receive(
                &superseded,
                w.ticket.clone(),
                &h,
                verify(),
                &mut w.wallet,
                111
            )
            .is_err());
        superseded = w.policy.clone();
        superseded.epoch += 1;
        assert!(w
            .assignment
            .receive(
                &superseded,
                w.ticket.clone(),
                &h,
                verify(),
                &mut w.wallet,
                111
            )
            .is_err());
        assert!(w
            .assignment
            .seal(
                &w.policy,
                &w.ticket,
                &w.worker,
                &w.recipient,
                &[1; 101],
                111
            )
            .is_err());
        assert!(w
            .assignment
            .seal(&w.policy, &w.grant, &w.worker, &w.recipient, ARTIFACT, 111)
            .is_err());
        assert_eq!(pin, w.assignment.checkpoint()?);
        assert_eq!(w.accept(&h)?.as_slice(), ARTIFACT);
        Ok(())
    }
}
