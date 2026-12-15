//! Online, one-use AgeAtLeast18 attestations. The issuer must authenticate the
//! applicant, verify eligibility independently and bind enrollment to that session.
//! The status authority must check both issuer and credential before signing.
//! Both can see the verifier and time. The online parties can link activity.
//! The presentation discloses no birth date, persistent subject identifier or
//! holder-chosen attribute. A zero-knowledge requirement fails closed.
//!
//! The caller authenticates the verifier audience and pins the latest policy
//! independently. Retain that pin outside rollbackable storage. A signed active
//! decision can remain usable for the request lifetime (at most 120 seconds).
//! Applying a newer policy, including suspension, invalidates all requests.

use crate::{digest, generate, public, sign, Authority, Intent, Proof, Quorum, Result};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, HashSet};

const WINDOW: u64 = 120;
const MAX_PENDING: usize = 256;
const FACT: &str = "zweb.attested-age-at-least-18/1";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub network: String,
    pub epoch: u64,
    pub active: bool,
    pub issuer: Quorum,
    pub status: Quorum,
}

// Prevent reusing even one component across roles or rebuilding a pair
// from components belonging to different members.
fn distinct<'a>(keys: impl Iterator<Item = &'a String>) -> Result<()> {
    let (mut ed, mut ml) = (HashSet::new(), HashSet::new());
    for k in keys {
        let Some((a, b)) = k.split_at_checked(64) else {
            return Err("bad credential key");
        };
        if !ed.insert(a) || !ml.insert(b) {
            return Err("credential roles share key material");
        }
    }
    Ok(())
}

impl Policy {
    pub fn pin(&self) -> Result<String> {
        if self.network.is_empty() || self.network.len() > 128 || self.epoch == 0 {
            return Err("invalid credential policy");
        }
        self.issuer.validate()?;
        self.status.validate()?;
        distinct(self.issuer.keys.iter().chain(&self.status.keys))?;
        digest(&("zweb.credential-policy/1", self))
    }

    fn request_body(&self) -> Result<serde_json::Value> {
        if !self.active {
            return Err("issuer suspended");
        }
        Ok(json!({"policy":self.pin()?, "fact":FACT}))
    }

    fn check_request(&self, request: &Intent, now: u64) -> Result<()> {
        request.validate(now)?;
        if request.network != self.network
            || request.epoch != self.epoch
            || request.purpose != "credentials.request"
            || request.body != self.request_body()?
            || request.expires.checked_sub(request.issued) != Some(WINDOW)
        {
            return Err("unexpected credential request");
        }
        Ok(())
    }

    /// Both old and new issuer and status quorums sign this exact transition.
    /// Status-only suspension is the sole exception. See Verifier::suspend.
    pub fn transition(&self, next: &Self, issued: u64) -> Result<Intent> {
        if self.network != next.network || self.epoch.checked_add(1) != Some(next.epoch) {
            return Err("unexpected credential epoch");
        }
        let previous = self.pin()?;
        let successor = next.pin()?;
        if self.issuer != next.issuer || self.status != next.status {
            distinct(
                self.issuer
                    .keys
                    .iter()
                    .chain(&self.status.keys)
                    .chain(
                        next.issuer
                            .keys
                            .iter()
                            .filter(|k| !self.issuer.keys.contains(k)),
                    )
                    .chain(
                        next.status
                            .keys
                            .iter()
                            .filter(|k| !self.status.keys.contains(k)),
                    ),
            )?;
        } else if self.active == next.active {
            return Err("empty credential transition");
        }
        let intent = Intent {
            profile: "zweb.intent/1".into(),
            network: self.network.clone(),
            audience: previous.clone(),
            purpose: "credentials.transition".into(),
            epoch: self.epoch,
            operation: digest(&("transition", &previous, &successor, issued))?[..64].to_owned(),
            challenge: digest(&("successor", &previous, &successor))?[..64].to_owned(),
            issued,
            expires: issued.checked_add(WINDOW).ok_or("invalid time")?,
            body: json!({"previous":previous, "successor":successor}),
        };
        intent.validate(issued)?;
        Ok(intent)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Requirement {
    AttestedOver18,
    PrivateProof,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authorization {
    pub issuer: Vec<Proof>,
    pub status: Vec<Proof>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Presentation {
    pub authorization: Authorization,
    pub holder: Proof,
}

fn holder_quorum(policy: &Policy, key: &String) -> Result<Quorum> {
    if key.len() != zweb_hybrid_signature::PUBLIC_BYTES * 2 {
        return Err("bad holder key");
    }
    let holder = Quorum {
        keys: vec![key.clone()],
        threshold: 1,
    };
    holder.validate()?;
    distinct(
        policy
            .issuer
            .keys
            .iter()
            .chain(&policy.status.keys)
            .chain([key]),
    )?;
    Ok(holder)
}

fn bound(request: &Intent, purpose: &str, body: serde_json::Value) -> Intent {
    Intent {
        purpose: purpose.into(),
        body,
        ..request.clone()
    }
}

fn statement(request: &Intent, key: &str) -> Intent {
    bound(
        request,
        "credentials.issue",
        json!({"claim":request.body,"holder":key}),
    )
}

/// The holder proves control of a fresh key before interacting with the issuer.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Enrollment {
    pub request: Intent,
    pub control: Proof,
}
impl Enrollment {
    /// The issuer independently supplies the trusted policy. A valid enrollment
    /// alone is never evidence of age.
    pub fn issuance(&self, policy: &Policy, now: u64) -> Result<Intent> {
        policy.check_request(&self.request, now)?;
        holder_quorum(policy, &self.control.key)?.verify(
            &self.request,
            std::slice::from_ref(&self.control),
            now,
        )?;
        Ok(statement(&self.request, &self.control.key))
    }

    /// Sign only after confirming current good standing for this enrollment.
    pub fn active_status(&self, policy: &Policy, issuer: &[Proof], now: u64) -> Result<Intent> {
        status_statement(policy, &self.issuance(policy, now)?, issuer, now)
    }
}

fn status_statement(
    policy: &Policy,
    issuance: &Intent,
    issuer: &[Proof],
    now: u64,
) -> Result<Intent> {
    policy.issuer.verify(issuance, issuer, now)?;
    Ok(bound(
        issuance,
        "credentials.status",
        json!({"credential":digest(&(issuance,issuer))?, "active":true}),
    ))
}

fn presentation_statement(
    policy: &Policy,
    request: &Intent,
    key: &str,
    auth: &Authorization,
    now: u64,
) -> Result<Intent> {
    policy.check_request(request, now)?;
    let issuance = statement(request, key);
    let status = status_statement(policy, &issuance, &auth.issuer, now)?;
    policy.status.verify(&status, &auth.status, now)?;
    Ok(bound(
        request,
        "credentials.present",
        json!({"credential":digest(&(&issuance,auth))?}),
    ))
}

/// One owner and one presentation per key. No private key export.
pub struct Holder {
    key: Authority,
    request: Intent,
    policy: Policy,
}
impl Holder {
    pub fn prepare(
        request: &Intent,
        policy: &Policy,
        expected_audience: &str,
        now: u64,
    ) -> Result<(Self, Enrollment)> {
        Self::with_ephemeral_key(request, policy, expected_audience, now, generate()?)
    }

    /// File-based holders can reopen the same one-use key to finish a pending
    /// enrollment. Supply a freshly generated key for each new request.
    pub fn with_ephemeral_key(
        request: &Intent,
        policy: &Policy,
        expected_audience: &str,
        now: u64,
        key: Authority,
    ) -> Result<(Self, Enrollment)> {
        policy.check_request(request, now)?;
        if request.audience != expected_audience {
            return Err("wrong credential audience");
        }
        holder_quorum(policy, &public(&key))?;
        let enrollment = Enrollment {
            request: request.clone(),
            control: sign(&key, request)?,
        };
        Ok((
            Self {
                key,
                request: request.clone(),
                policy: policy.clone(),
            },
            enrollment,
        ))
    }

    pub fn present(self, authorization: Authorization, now: u64) -> Result<Presentation> {
        let intent = presentation_statement(
            &self.policy,
            &self.request,
            &public(&self.key),
            &authorization,
            now,
        )?;
        Ok(Presentation {
            holder: sign(&self.key, &intent)?,
            authorization,
        })
    }
}

/// Single-writer verifier. Opening a fresh instance invalidates outstanding
/// requests. Restore pending requests only with an independently pinned head.
pub struct Verifier {
    policy: Policy,
    audience: String,
    pending: BTreeMap<String, Intent>,
    last_seen: u64,
}
fn nonce() -> Result<String> {
    let mut bytes = [0u8; 32];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| "credential entropy unavailable")?;
    Ok(hex::encode(bytes))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    profile: String,
    revision: u64,
    policy: Policy,
    audience: String,
    last_seen: u64,
    pending: BTreeMap<String, Intent>,
}
impl Verifier {
    /// Publish a new head only after durable storage. Increment the revision on
    /// every commit, including when two actions occur in the same second.
    pub fn snapshot(&self, revision: u64) -> Result<(String, Vec<u8>)> {
        let state = Snapshot {
            profile: "zweb.credential-verifier/1".into(),
            revision,
            policy: self.policy.clone(),
            audience: self.audience.clone(),
            last_seen: self.last_seen,
            pending: self.pending.clone(),
        };
        Ok((digest(&state)?, crate::canonical(&state)?))
    }

    pub fn restore(bytes: &[u8], trusted_head: &str) -> Result<(u64, Self)> {
        let state: Snapshot = crate::decode(bytes)?;
        if state.profile != "zweb.credential-verifier/1"
            || state.pending.len() > MAX_PENDING
            || digest(&state)? != trusted_head
        {
            return Err("untrusted credential snapshot");
        }
        let mut verifier = Self::open(state.policy.clone(), &state.policy.pin()?, &state.audience)?;
        for (operation, request) in &state.pending {
            if request.audience != state.audience || &request.operation != operation {
                return Err("inconsistent credential snapshot");
            }
            state.policy.check_request(request, state.last_seen)?;
        }
        verifier.last_seen = state.last_seen;
        verifier.pending = state.pending;
        Ok((state.revision, verifier))
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    pub fn open(policy: Policy, trusted_pin: &str, audience: &str) -> Result<Self> {
        if policy.pin()? != trusted_pin
            || !(1..=256).contains(&audience.len())
            || !audience.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err("credential policy pin or audience mismatch");
        }
        Ok(Self {
            policy,
            audience: audience.into(),
            pending: BTreeMap::new(),
            last_seen: 0,
        })
    }

    // The clock comes from the verifier host, never from the presenter.
    // Purge old requests even on failure so they cannot revive after a clock rollback.
    fn tick(&mut self, now: u64) -> Result<()> {
        if now < self.last_seen {
            return Err("credential clock moved backwards");
        }
        self.last_seen = now;
        self.pending.retain(|_, r| r.expires > now);
        Ok(())
    }

    pub fn request(&mut self, requirement: Requirement, now: u64) -> Result<Intent> {
        if requirement != Requirement::AttestedOver18 {
            return Err("post-quantum private proof unavailable");
        }
        self.tick(now)?;
        if self.pending.len() >= MAX_PENDING {
            return Err("too many pending age requests");
        }
        let request = Intent {
            profile: "zweb.intent/1".into(),
            network: self.policy.network.clone(),
            epoch: self.policy.epoch,
            purpose: "credentials.request".into(),
            audience: self.audience.clone(),
            operation: nonce()?,
            challenge: nonce()?,
            issued: now,
            expires: now.checked_add(WINDOW).ok_or("invalid time")?,
            body: self.policy.request_body()?,
        };
        request.validate(now)?;
        if self.pending.contains_key(&request.operation) {
            return Err("duplicate credential request");
        }
        self.pending
            .insert(request.operation.clone(), request.clone());
        Ok(request)
    }

    /// Also bind the verifier's local copy of the exact challenge when it is
    /// supplied separately from the journal.
    pub fn consume_request(
        &mut self,
        request: &Intent,
        presentation: &Presentation,
        now: u64,
    ) -> Result<()> {
        if self.pending.get(&request.operation) != Some(request) {
            return Err("unexpected credential request");
        }
        self.consume(&request.operation, presentation, now)
    }

    /// The caller supplies its own pending operation bound to the protected
    /// action. Do not trust an operation chosen by the presenter.
    pub fn consume(
        &mut self,
        operation: &str,
        presentation: &Presentation,
        now: u64,
    ) -> Result<()> {
        self.tick(now)?;
        let request = self
            .pending
            .get(operation)
            .ok_or("missing credential request")?;
        let key = &presentation.holder.key;
        let q = holder_quorum(&self.policy, key)?;
        let intent =
            presentation_statement(&self.policy, request, key, &presentation.authorization, now)?;
        q.verify(&intent, std::slice::from_ref(&presentation.holder), now)?;
        self.pending.remove(operation);
        Ok(())
    }

    /// The independent status quorum can suspend without issuer cooperation,
    /// even if the issuer has lost control of a key. Resuming or changing
    /// authorities still needs the full transition ceremony.
    pub fn suspend(&mut self, issued: u64, proofs: &[Proof], now: u64) -> Result<String> {
        self.tick(now)?;
        let mut stopped = self.policy.clone();
        stopped.active = false;
        stopped.epoch = stopped
            .epoch
            .checked_add(1)
            .ok_or("invalid credential epoch")?;
        let intent = self.policy.transition(&stopped, issued)?;
        self.policy.status.verify(&intent, proofs, now)?;
        let pin = stopped.pin()?;
        self.pending.clear();
        self.policy = stopped;
        Ok(pin)
    }

    pub fn rotate(
        &mut self,
        next: Policy,
        issued: u64,
        old: &Authorization,
        new: &Authorization,
        now: u64,
    ) -> Result<String> {
        self.tick(now)?;
        let intent = self.policy.transition(&next, issued)?;
        for (policy, proofs) in [(&self.policy, old), (&next, new)] {
            policy.issuer.verify(&intent, &proofs.issuer, now)?;
            policy.status.verify(&intent, &proofs.status, now)?;
        }
        let pin = next.pin()?;
        self.pending.clear();
        self.policy = next;
        Ok(pin)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Authorities {
        issuer: Authority,
        status: Authority,
        policy: Policy,
    }

    fn keys(epoch: u64) -> Authorities {
        let issuer = generate().unwrap();
        let status = generate().unwrap();
        let policy = Policy {
            network: "test".into(),
            epoch,
            active: true,
            issuer: Quorum {
                keys: vec![public(&issuer)],
                threshold: 1,
            },
            status: Quorum {
                keys: vec![public(&status)],
                threshold: 1,
            },
        };
        Authorities {
            issuer,
            status,
            policy,
        }
    }

    impl Authorities {
        fn verifier(&self) -> Verifier {
            Verifier::open(self.policy.clone(), &self.policy.pin().unwrap(), "service").unwrap()
        }
        fn issue(&self, request: &Intent) -> Presentation {
            let now = request.issued;
            let (holder, enrollment) =
                Holder::prepare(request, &self.policy, "service", now).unwrap();
            let issuance = enrollment.issuance(&self.policy, now).unwrap();
            let issuer = vec![sign(&self.issuer, &issuance).unwrap()];
            let active = enrollment
                .active_status(&self.policy, &issuer, now)
                .unwrap();
            let status = vec![sign(&self.status, &active).unwrap()];
            holder
                .present(Authorization { issuer, status }, now)
                .unwrap()
        }
        fn authorize(&self, intent: &Intent) -> Authorization {
            Authorization {
                issuer: vec![sign(&self.issuer, intent).unwrap()],
                status: vec![sign(&self.status, intent).unwrap()],
            }
        }
    }

    #[test]
    fn fresh_holder_key_and_exactly_one_verifier_decision() {
        let keys = keys(1);
        let mut v = keys.verifier();
        let request = v.request(Requirement::AttestedOver18, 100).unwrap();
        let other = v.request(Requirement::AttestedOver18, 100).unwrap();
        let p = keys.issue(&request);
        let second = keys.issue(&other);
        assert_ne!(request.challenge, other.challenge);
        assert_ne!(p.holder.key, second.holder.key);
        assert!(v.consume(&other.operation, &p, 110).is_err());
        let mut swapped = p.clone();
        swapped.holder = second.holder.clone();
        assert!(v.consume(&request.operation, &swapped, 110).is_err());
        assert!(keys
            .verifier()
            .consume(&request.operation, &p, 110)
            .is_err());
        let bytes = crate::canonical(&p).unwrap();
        assert!(bytes.len() < 40 * 1024);
        let p: Presentation = crate::decode(&bytes).unwrap();
        v.consume(&request.operation, &p, 110).unwrap();
        assert!(v.consume(&request.operation, &p, 111).is_err());
        assert!(v.consume(&other.operation, &second, other.expires).is_err());
        assert!(v
            .consume(&other.operation, &second, other.expires - 1)
            .is_err());
        assert!(v.pending.is_empty());
    }

    #[test]
    fn no_private_proof_fallback_no_attributes_no_arbitrary_audience() {
        let keys = keys(1);
        let mut v = keys.verifier();
        assert!(v.request(Requirement::PrivateProof, 100).is_err());
        assert!(v.pending.is_empty());
        let mut req = v.request(Requirement::AttestedOver18, 100).unwrap();
        assert!(Holder::prepare(&req, &keys.policy, "different", 100).is_err());
        let mut other = req.clone();
        other.body["fact"] = json!("CL");
        assert!(Holder::prepare(&other, &keys.policy, "service", 100).is_err());
        other.body = req.body.clone();
        other.profile = "zweb.intent/2".into();
        assert!(Holder::prepare(&other, &keys.policy, "service", 100).is_err());
        req.body["birthDate"] = json!("withheld");
        assert!(Holder::prepare(&req, &keys.policy, "service", 100).is_err());
        let mut mixed = keys.policy.clone();
        mixed.status.keys[0].replace_range(..64, &mixed.issuer.keys[0][..64]);
        assert!(mixed.pin().is_err());
    }

    #[test]
    fn invalid_enrollment_and_wrong_status_do_not_issue() {
        let keys = keys(1);
        let mut v = keys.verifier();
        let req = v.request(Requirement::AttestedOver18, 100).unwrap();
        let (holder, enrollment) = Holder::prepare(&req, &keys.policy, "service", 100).unwrap();
        let mut malicious = enrollment.clone();
        malicious.request.audience = "another".into();
        assert!(malicious.issuance(&keys.policy, 100).is_err());
        let claim = enrollment.issuance(&keys.policy, 100).unwrap();
        let issuer = vec![sign(&keys.issuer, &claim).unwrap()];
        let mut status = enrollment
            .active_status(&keys.policy, &issuer, 101)
            .unwrap();
        status.body["active"] = json!(false);
        let authorization = Authorization {
            issuer,
            status: vec![sign(&keys.status, &status).unwrap()],
        };
        assert!(holder.present(authorization, 102).is_err());
    }

    #[test]
    fn all_three_hybrid_signatures_are_mandatory() {
        let keys = keys(1);
        let mut v = keys.verifier();
        let request = v.request(Requirement::AttestedOver18, 100).unwrap();
        let p = keys.issue(&request);
        for role in 0..3 {
            for remove_left in [true, false] {
                let mut invalid = p.clone();
                let proof = match role {
                    0 => &mut invalid.holder,
                    1 => &mut invalid.authorization.issuer[0],
                    _ => &mut invalid.authorization.status[0],
                };
                let signature = &mut proof.signature;
                if remove_left {
                    signature.drain(..128);
                } else {
                    signature.truncate(128);
                }
                assert!(v.consume(&request.operation, &invalid, 110).is_err());
            }
        }
        let mut bad = p.clone();
        bad.authorization.status.clear();
        assert!(v.consume(&request.operation, &bad, 110).is_err());
        bad.authorization.status = bad.authorization.issuer.clone();
        assert!(v.consume(&request.operation, &bad, 110).is_err());
        v.consume(&request.operation, &p, 110).unwrap();
    }

    #[test]
    fn suspension_then_authenticated_rotation_requires_reissuance() {
        let first = keys(1);
        let mut v = first.verifier();
        let req = v.request(Requirement::AttestedOver18, 100).unwrap();
        let old = first.issue(&req);
        let mut stopped = first.policy.clone();
        stopped.epoch = 2;
        stopped.active = false;
        let suspend = first.policy.transition(&stopped, 110).unwrap();
        assert!(v
            .suspend(110, &[sign(&first.issuer, &suspend).unwrap()], 110)
            .is_err());
        let pin = v
            .suspend(110, &[sign(&first.status, &suspend).unwrap()], 110)
            .unwrap();
        assert!(v.request(Requirement::AttestedOver18, 115).is_err());
        assert!(v.consume(&req.operation, &old, 115).is_err());
        assert!(Verifier::open(first.policy.clone(), &pin, "service").is_err());
        let next = keys(3);
        let change = stopped.transition(&next.policy, 120).unwrap();
        let prior = first.authorize(&change);
        let successor = next.authorize(&change);
        assert!(v
            .rotate(next.policy.clone(), 120, &prior, &prior, 121)
            .is_err());
        let mut expired = Verifier::open(stopped.clone(), &pin, "service").unwrap();
        assert!(expired
            .rotate(next.policy.clone(), 120, &prior, &successor, change.expires)
            .is_err());
        assert!(expired
            .rotate(next.policy.clone(), 120, &prior, &successor, 121)
            .is_err());
        let pin = v
            .rotate(next.policy.clone(), 120, &prior, &successor, 121)
            .unwrap();
        assert_eq!(pin, next.policy.pin().unwrap());
        assert!(v
            .rotate(next.policy.clone(), 120, &prior, &successor, 122)
            .is_err());
        let fresh = v.request(Requirement::AttestedOver18, 125).unwrap();
        assert!(Holder::prepare(&fresh, &first.policy, "service", 125).is_err());
        assert!(v.consume(&fresh.operation, &old, 126).is_err());
        v.consume(&fresh.operation, &next.issue(&fresh), 126)
            .unwrap();
    }
}
