//! ML-DSA-65 identity method. A DID commits to an inception intent, never a
//! particular proof ordering or quorum subset. Verification checks history, not
//! freshness of the latest published head. Keep a checkpoint independently of
//! the history source and require a fresh challenge for liveness.
//!
//! Sign `identity.incept` at epoch 1, audience INCEPTION, with empty previous.
//! Later events target the DID and extend the previous intent's digest.
//! Controllers, successors, recovery holders and witnesses use the same suite.

use crate::{Authority, Intent, Proof, Quorum, Result, canonical, digest, public, sign};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::File;
use std::io::Write;
use std::path::Path;

pub const INCEPTION: &str = "zweb.identity/2";
pub const MAX_EVENTS: usize = 128;
pub const MAX_HISTORY_BYTES: usize = 8 * 1024 * 1024;
const EVENT_BYTES: usize = 512 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub current: Quorum,
    pub successor: String,
    pub recovery: Quorum,
    pub witnesses: Quorum,
}

#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub previous: String,
    /// Explicit null is required for permanent retirement.
    pub policy: Option<Policy>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub intent: Intent,
    pub proofs: Vec<Proof>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub did: String,
    pub epoch: u64,
    pub head: String,
}

/// Never accept a deserialized result as evidence. Recompute from signed events.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Resolved {
    pub checkpoint: Checkpoint,
    pub network: String,
    pub policy: Option<Policy>,
}

pub fn head(intent: &Intent) -> Result<String> {
    digest(&("zweb.identity.head/2", intent))
}

pub fn did(inception: &Intent) -> Result<String> {
    inception.validate(inception.issued)?;
    if inception.purpose != "identity.incept"
        || inception.epoch != 1
        || inception.audience != INCEPTION
    {
        return Err("invalid identity inception");
    }
    Ok(format!("did:zwebpq:{}", head(inception)?))
}

pub fn commitment(q: &Quorum) -> Result<String> {
    q.validate()?;
    if q.keys.len() > 6 {
        return Err("identity quorum exceeds profile bound");
    }
    let mut normalized = q.clone();
    normalized.keys.sort_unstable();
    digest(&("zweb.identity.successor/2", normalized))
}

impl Policy {
    /// Check the successor before hiding it behind its commitment. Verifiers
    /// repeat the independence check on opening, including historical keys.
    pub fn enroll(
        current: Quorum,
        successor: &Quorum,
        recovery: Quorum,
        witnesses: Quorum,
    ) -> Result<Self> {
        let policy = Self {
            current,
            successor: commitment(successor)?,
            recovery,
            witnesses,
        };
        let mut usage = Usage::default();
        usage.check(&policy, None)?;
        for key in &successor.keys {
            if usage.keys.contains(key) {
                return Err("successor key reused");
            }
        }
        Ok(policy)
    }

    pub fn validate(&self) -> Result<()> {
        Usage::default().check(self, None)
    }
}

#[derive(Default)]
struct Usage {
    keys: HashSet<String>,
    disclosed: HashSet<String>,
    reserved: HashSet<String>,
}

impl Usage {
    // Retained recovery and witness keys can stay in the same role. Every
    // other addition, including a replacement device, needs a fresh key.
    fn check(&mut self, new: &Policy, old: Option<&Policy>) -> Result<()> {
        if new.recovery.threshold > 6
            || new.witnesses.threshold > 6
            || new.recovery.threshold < 2
            || new.recovery.threshold * 2 <= new.recovery.keys.len()
            || new.witnesses.keys.len() < 4
            || new.witnesses.threshold * 3 <= new.witnesses.keys.len() * 2
        {
            return Err("weak identity recovery or witness policy");
        }
        for (group, keep) in [
            (&new.current, None),
            (&new.recovery, old.map(|p| &p.recovery)),
            (&new.witnesses, old.map(|p| &p.witnesses)),
        ] {
            let id = commitment(group)?;
            if self.reserved.contains(&id)
                && !old.is_some_and(|p| group == &new.current && p.successor == id)
            {
                return Err("abandoned successor");
            }
            self.disclosed.insert(id);
            for key in &group.keys {
                if keep.is_some_and(|prior| prior.keys.contains(key)) {
                    continue;
                }
                if !self.keys.insert(key.clone()) {
                    return Err("identity key reused");
                }
            }
        }
        if new.successor.len() != 96
            || !new
                .successor
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
            || new.successor == "0".repeat(96)
            || self.disclosed.contains(&new.successor)
            || !self.reserved.insert(new.successor.clone())
        {
            return Err("invalid or repeated successor commitment");
        }
        Ok(())
    }
}

fn authorize(
    event: &Event,
    prior: Option<&Policy>,
    next: Option<&Policy>,
    witness: Option<&str>,
) -> Result<()> {
    let intent = &event.intent;
    let mut roles = Vec::new();
    let mut witnesses = Vec::new();
    if let Some(p) = prior {
        witnesses.push(&p.witnesses);
    }
    if let Some(p) = next {
        roles.push(&p.current);
        if !witnesses.contains(&&p.witnesses) {
            witnesses.push(&p.witnesses);
        }
    }
    match (intent.purpose.as_str(), prior, next) {
        ("identity.incept", None, Some(new)) => roles.push(&new.recovery),
        ("identity.rotate", Some(old), Some(new)) => {
            if old.successor != commitment(&new.current)? || old.recovery != new.recovery {
                return Err("incorrect opening or recovery bypass");
            }
            roles.push(&old.current);
        }
        ("identity.recover", Some(old), Some(new)) => {
            roles.push(&old.recovery);
            if old.recovery != new.recovery {
                roles.push(&new.recovery);
            }
        }
        ("identity.retire", Some(old), None) => {
            roles.push(&old.current);
            roles.push(&old.recovery);
        }
        _ => return Err("unsupported identity transition"),
    }
    // A witness reviews the fully authorized proposal before any witness
    // signatures are attached. Never expose this intermediate state to readers.
    match witness {
        Some(key) if !witnesses.iter().any(|w| w.keys.iter().any(|k| k == key)) => {
            return Err("unrecognized witness");
        }
        Some(_) => {}
        None => roles.extend(witnesses),
    }
    let mut seen = HashSet::new();
    for proof in &event.proofs {
        if !seen.insert(&proof.key) || !roles.iter().any(|q| q.keys.contains(&proof.key)) {
            return Err("duplicate or unexpected identity signer");
        }
    }
    for q in roles {
        let signatures = event
            .proofs
            .iter()
            .filter(|p| q.keys.contains(&p.key))
            .cloned()
            .collect::<Vec<_>>();
        q.verify(intent, &signatures, intent.issued)?;
    }
    Ok(())
}

fn replay(
    history: &[Event],
    expected: &str,
    network: &str,
    pin: Option<&Checkpoint>,
    now: u64,
    witnessing: Option<&str>,
) -> Result<Resolved> {
    if history.is_empty()
        || history.len() > MAX_EVENTS
        || pin.is_some_and(|p| p.did != expected || p.epoch == 0 || p.epoch > history.len() as u64)
    {
        return Err("invalid identity history or rollback");
    }
    let mut usage = Usage::default();
    let mut operations = HashSet::new();
    let mut challenges = HashSet::new();
    let mut issued = 0;
    let mut state = None;
    let mut previous = String::new();
    // Account for the brackets and commas of the canonical JSON array.
    let mut budget = MAX_HISTORY_BYTES - history.len() - 1;
    for (index, event) in history.iter().enumerate() {
        let size = canonical(event)?.len();
        if size > EVENT_BYTES || size > budget || event.proofs.len() > 30 {
            return Err("identity event size limit");
        }
        budget -= size;
        let intent = &event.intent;
        intent.validate(intent.issued)?;
        if intent.network != network
            || intent.epoch != index as u64 + 1
            || intent.issued < issued
            || intent.issued > now
            || !operations.insert(&intent.operation)
            || !challenges.insert(&intent.challenge)
        {
            return Err("identity domain, sequence, clock or nonce mismatch");
        }
        if index == 0 {
            if did(intent)? != expected {
                return Err("wrong identity");
            }
        } else if state.is_none() || intent.audience != expected {
            return Err("retired or misdirected identity");
        }
        let change: Change =
            serde_json::from_value(intent.body.clone()).map_err(|_| "malformed identity change")?;
        if change.previous != previous || intent.body.get("policy").is_none() {
            return Err("missing policy or broken identity link");
        }
        if let Some(new) = change.policy.as_ref() {
            usage.check(new, state.as_ref())?;
        }
        let candidate = if index + 1 == history.len() {
            witnessing
        } else {
            None
        };
        authorize(event, state.as_ref(), change.policy.as_ref(), candidate)?;
        state = change.policy;
        issued = intent.issued;
        previous = head(intent)?;
        if pin.is_some_and(|p| p.epoch == intent.epoch && p.head != previous) {
            return Err("identity fork against checkpoint");
        }
    }
    Ok(Resolved {
        checkpoint: Checkpoint {
            did: expected.into(),
            epoch: history.len() as u64,
            head: previous,
        },
        network: network.into(),
        policy: state,
    })
}

/// Replay a signed log from inception through a separately held checkpoint.
/// Signature windows apply at the time of the witnessed event. This cannot
/// determine whether a peer withholds a subsequent event.
pub fn verify(
    history: &[Event],
    did: &str,
    network: &str,
    pin: Option<&Checkpoint>,
    now: u64,
) -> Result<Resolved> {
    replay(history, did, network, pin, now, None)
}

/// For new writes require exactly one fresh event after the durable checkpoint.
/// Persist the new checkpoint atomically with session and grant invalidation.
pub fn advance(
    history: &[Event],
    did: &str,
    network: &str,
    pin: Option<&Checkpoint>,
    now: u64,
) -> Result<Resolved> {
    let last = history.last().ok_or("missing identity history")?;
    if pin.map_or(0, |p| p.epoch) != history.len() as u64 - 1 {
        return Err("not the next identity event");
    }
    last.intent.validate(now)?;
    verify(history, did, network, pin, now)
}

fn reserve(path: &Path, expected: &str) -> Result<()> {
    let file = match File::create_new(path) {
        Ok(mut f) => {
            f.write_all(expected.as_bytes())
                .map_err(|_| "cannot write witness head")?;
            f
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            if std::fs::read(path).map_err(|_| "cannot read witness head")? != expected.as_bytes() {
                return Err("conflicting or incomplete witness head");
            }
            File::open(path).map_err(|_| "cannot reopen witness head")?
        }
        Err(_) => return Err("cannot create witness head"),
    };
    file.sync_all().map_err(|_| "cannot persist witness head")
}

/// Each witness owns an existing private, durable directory on local storage.
/// Persist every prefix before issuing a receipt, including when a new witness
/// joins. Exclusive file creation prevents competing heads across processes.
/// A torn record fails closed. Do not restore a witness from an older snapshot
/// or run another signer under its key without transferring its full journal.
/// The candidate must contain all non-witness proofs and no witness proofs.
pub fn witness(
    journal: &Path,
    key: &Authority,
    history: &[Event],
    did: &str,
    network: &str,
    now: u64,
) -> Result<Proof> {
    let last = history.last().ok_or("missing identity history")?;
    last.intent.validate(now)?;
    replay(history, did, network, None, now, Some(&public(key)))?;
    let folder = File::open(journal).map_err(|_| "witness directory unavailable")?;
    let prefix = digest(&("zweb.identity.witness/2", did))?;
    for event in history {
        let path = journal.join(format!("{}-{}", prefix, event.intent.epoch));
        let expected = head(&event.intent)?;
        reserve(&path, &expected)?;
    }
    folder
        .sync_all()
        .map_err(|_| "cannot persist witness directory")?;
    sign(key, &last.intent)
}

#[cfg(test)]
mod fixtures {
    use super::*;
    use crate::{generate, sample};

    pub(super) fn group(keys: &[Authority], threshold: usize) -> Quorum {
        Quorum {
            keys: keys.iter().map(public).collect(),
            threshold,
        }
    }
    pub(super) fn single(key: &Authority) -> Quorum {
        group(std::slice::from_ref(key), 1)
    }
    pub(super) struct Kit {
        pub current: Authority,
        pub successor: Authority,
        pub recovery: Vec<Authority>,
        pub witnesses: Vec<Authority>,
    }
    impl Kit {
        pub fn new() -> Self {
            Self {
                current: generate().unwrap(),
                successor: generate().unwrap(),
                recovery: (0..3).map(|_| generate().unwrap()).collect(),
                witnesses: (0..4).map(|_| generate().unwrap()).collect(),
            }
        }
        pub fn policy(&self) -> Policy {
            Policy {
                current: single(&self.current),
                successor: commitment(&single(&self.successor)).unwrap(),
                recovery: group(&self.recovery, 2),
                witnesses: group(&self.witnesses, 3),
            }
        }
        pub fn event(
            &self,
            purpose: &str,
            ancestors: &[Event],
            next: Option<Policy>,
            extra: &[&Authority],
        ) -> Event {
            let mut intent = sample(
                purpose,
                serde_json::to_value(Change {
                    previous: ancestors
                        .last()
                        .map(|e| head(&e.intent).unwrap())
                        .unwrap_or_default(),
                    policy: next,
                })
                .unwrap(),
            );
            intent.audience = ancestors
                .first()
                .map(|e| did(&e.intent).unwrap())
                .unwrap_or_else(|| INCEPTION.to_string());
            intent.epoch = ancestors.len() as u64 + 1;
            intent.issued = 100 + ancestors.len() as u64 * 10;
            intent.expires = intent.issued + 100;
            intent.challenge = format!("{:064x}", intent.epoch + 256);
            intent.operation = format!("{:064x}", intent.epoch + 512);
            let proofs = extra
                .iter()
                .copied()
                .chain(self.witnesses.iter().take(3))
                .map(|k| sign(k, &intent).unwrap())
                .collect();
            Event { intent, proofs }
        }
        pub fn inception(&self) -> Event {
            self.event(
                "identity.incept",
                &[],
                Some(self.policy()),
                &[&self.current, &self.recovery[0], &self.recovery[1]],
            )
        }
        pub fn transition(&self, inc: &Event, key: &Authority, purpose: &str) -> Event {
            let mut next = self.policy();
            next.current = single(key);
            next.successor = commitment(&single(&generate().unwrap())).unwrap();
            let mut approvers = vec![key];
            if purpose == "identity.recover" {
                approvers.extend(self.recovery.iter().take(2));
            } else {
                approvers.push(&self.current);
            }
            self.event(purpose, std::slice::from_ref(inc), Some(next), &approvers)
        }
    }
    pub(super) fn resolve(events: &[Event]) -> Resolved {
        verify(events, &did(&events[0].intent).unwrap(), "test", None, 120).unwrap()
    }
}

#[cfg(test)]
pub fn fixture() -> (Vec<Event>, Resolved, Authority) {
    let kit = fixtures::Kit::new();
    let history = vec![kit.inception()];
    let state = fixtures::resolve(&history);
    (history, state, kit.current)
}

#[cfg(test)]
pub fn recovered_fixture() -> (Vec<Event>, Resolved, Authority, Authority) {
    let kit = fixtures::Kit::new();
    let inc = kit.inception();
    let replacement = crate::generate().unwrap();
    let recover = kit.transition(&inc, &replacement, "identity.recover");
    let history = vec![inc, recover];
    let state = fixtures::resolve(&history);
    (history, state, kit.current, replacement)
}

#[cfg(test)]
pub fn fork_fixture() -> (Vec<Event>, Vec<Event>, Authority, Authority) {
    let kit = fixtures::Kit::new();
    let inc = kit.inception();
    let a = crate::generate().unwrap();
    let b = crate::generate().unwrap();
    let left = kit.transition(&inc, &a, "identity.recover");
    let right = kit.transition(&inc, &b, "identity.recover");
    (vec![inc.clone(), left], vec![inc, right], a, b)
}

#[cfg(test)]
mod tests {
    use super::fixtures::{Kit, group, resolve, single};
    use super::*;
    use crate::{canonical, decode, generate};

    #[test]
    fn local_enrollment_checks_hidden_key_independence_before_commitment() {
        let kit = Kit::new();
        let p = kit.policy();
        let mut successor = single(&kit.successor);
        let enroll = |next: &Quorum| {
            Policy::enroll(
                p.current.clone(),
                next,
                p.recovery.clone(),
                p.witnesses.clone(),
            )
        };
        assert_eq!(enroll(&successor).unwrap(), p);
        successor.keys[0] = p.witnesses.keys[0].clone();
        assert!(enroll(&successor).is_err());
        let mut successor = single(&kit.successor);
        successor.keys[0] = p.recovery.keys[0].clone();
        assert!(enroll(&successor).is_err());
    }

    #[test]
    fn opened_rotation_requires_both_controllers_and_fresh_witnessed_head() {
        let kit = Kit::new();
        let inc = kit.inception();
        let mut history = vec![inc.clone()];
        let id = did(&inc.intent).unwrap();
        let pin = advance(&history, &id, "test", None, 101)
            .unwrap()
            .checkpoint;
        let rot = kit.transition(&inc, &kit.successor, "identity.rotate");
        history.push(rot.clone());
        let saved = canonical(&history).unwrap();
        let loaded: Vec<Event> = decode(&saved).unwrap();
        let new = advance(&loaded, &id, "test", Some(&pin), 111).unwrap();
        assert_eq!(new.policy.unwrap().current, single(&kit.successor));
        assert_eq!(new.checkpoint.epoch, 2);
        assert!(advance(&history, &id, "test", Some(&new.checkpoint), 111).is_err());
        assert!(advance(&history, &id, "test", Some(&pin), 210).is_err());
        assert!(verify(&history, &id, "test", Some(&new.checkpoint), 1234).is_ok());
        assert!(verify(&history, &id, "other", Some(&new.checkpoint), 1234).is_err());
        assert!(verify(&history[..1], &id, "test", Some(&new.checkpoint), 1234).is_err());
        for index in [0, 1, 2] {
            let mut bad = history.clone();
            bad[1].proofs.remove(index);
            assert!(verify(&bad, &id, "test", None, 112).is_err());
        }
        let wrong = kit.transition(&inc, &generate().unwrap(), "identity.rotate");
        assert!(verify(&[inc, wrong], &id, "test", None, 120).is_err());
    }

    #[test]
    fn recovery_needs_an_enrolled_majority_and_permanent_retirement_is_terminal() {
        let (mut log, state, old, new) = recovered_fixture();
        let id = &state.checkpoint.did;
        let mut missing = log.clone();
        missing[1].proofs[1] = sign(&old, &log[1].intent).unwrap();
        assert!(verify(&missing, id, "test", None, 120).is_err());
        assert_eq!(state.policy.unwrap().current, single(&new));
        let mut duplicate = log.clone();
        duplicate[1].proofs[1] = duplicate[1].proofs[2].clone();
        assert!(verify(&duplicate, id, "test", None, 120).is_err());
        log[1].intent.body["policy"]["current"]["keys"][0] = serde_json::json!(public(&old));
        assert!(verify(&log, id, "test", None, 120).is_err());
        let kit = Kit::new();
        let mut log = vec![kit.inception()];
        let id = did(&log[0].intent).unwrap();
        let retire = kit.event(
            "identity.retire",
            &log,
            None,
            &[&kit.current, &kit.recovery[0], &kit.recovery[1]],
        );
        log.push(retire);
        assert!(resolve(&log).policy.is_none());
        log.push(kit.event(
            "identity.recover",
            &log,
            Some(kit.policy()),
            &[&kit.current, &kit.recovery[0], &kit.recovery[1]],
        ));
        assert!(verify(&log, &id, "test", None, 123).is_err());
    }

    #[test]
    fn independent_witness_handoff_and_local_fork_prevention() {
        let kit = Kit::new();
        let inc = kit.inception();
        let id = did(&inc.intent).unwrap();
        let replacement = Kit::new();
        let policy = Policy {
            current: single(&kit.successor),
            witnesses: group(&replacement.witnesses, 3),
            successor: commitment(&single(&replacement.successor)).unwrap(),
            ..kit.policy()
        };
        let mut branch = vec![inc.clone()];
        branch.push(kit.event(
            "identity.rotate",
            &branch,
            Some(policy),
            &[&kit.current, &kit.successor],
        ));
        assert!(verify(&branch, &id, "test", None, 120).is_err());
        let candidate = branch[1].intent.clone();
        for w in &replacement.witnesses[..3] {
            branch[1].proofs.push(sign(w, &candidate).unwrap());
        }
        let pin = resolve(&branch).checkpoint;
        let alt = kit.transition(&inc, &kit.successor, "identity.rotate");
        assert!(verify(&[inc.clone(), alt.clone()], &id, "test", Some(&pin), 120).is_err());
        let journal = tempfile::tempdir().unwrap();
        let key = &kit.witnesses[0];
        branch[1].proofs.truncate(2);
        assert!(witness(journal.path(), key, &branch, &id, "test", 210).is_err());
        let receipt = witness(journal.path(), key, &branch, &id, "test", 120).unwrap();
        assert_eq!(receipt, sign(key, &candidate).unwrap());
        assert!(witness(journal.path(), key, &branch, &id, "test", 120).is_ok());
        let mut other = vec![inc, alt];
        other[1].proofs.truncate(2);
        assert!(witness(journal.path(), key, &other, &id, "test", 120).is_err());
    }

    #[test]
    fn reject_other_profiles_and_migration_events() {
        let kit = Kit::new();
        let inc = kit.inception();
        let id = did(&inc.intent).unwrap();
        let mut invalid = inc.clone();
        invalid.intent.profile = "zweb.intent/1".into();
        assert!(did(&invalid.intent).is_err());
        assert!(verify(&[invalid], &id, "test", None, 120).is_err());
        let mut invalid = inc.clone();
        invalid.intent.audience = "zweb.identity/1".into();
        assert!(did(&invalid.intent).is_err());
        let change = kit.transition(&inc, &kit.successor, "identity.migrate");
        assert!(verify(&[inc, change], &id, "test", None, 120).is_err());
    }
}
