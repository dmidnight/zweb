//! Distinct experimental method. A DID commits to an inception intent, never a
//! particular proof ordering or quorum subset. Verification checks history, not
//! freshness of the latest published head. Keep a checkpoint independently of
//! the history source and require a fresh challenge for liveness.
//!
//! Sign `identity.incept` at epoch 1, audience INCEPTION, with empty previous.
//! Later events target the DID and extend the previous intent's digest.
//! Existing pilot identities cannot enter this history as inception events.

use crate::{canonical, digest, public, sign, Authority, Intent, Proof, Quorum, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::File;
use std::io::Write;
use std::path::Path;

pub const INCEPTION: &str = "zweb.identity/1";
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
    digest(&("zweb.identity.head/1", intent))
}

pub fn did(inception: &Intent) -> Result<String> {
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
    digest(&("zweb.identity.successor/1", normalized))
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
            let (a, b) = key.split_at_checked(64).ok_or("invalid successor key")?;
            if usage.classical.contains(a) || usage.lattice.contains(b) {
                return Err("successor key component reused");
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
    classical: HashSet<String>,
    lattice: HashSet<String>,
    disclosed: HashSet<String>,
    reserved: HashSet<String>,
}

impl Usage {
    // Retained recovery and witness keys can stay in the same role. Every
    // other addition, including a replacement device, needs two fresh halves.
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
                let (a, b) = key.split_at_checked(64).ok_or("invalid hybrid key")?;
                if !self.classical.insert(a.into()) || !self.lattice.insert(b.into()) {
                    return Err("identity key component reused");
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
            return Err("unrecognized witness")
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
    let prefix = digest(&("zweb.identity.witness/1", did))?;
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

/// Trusted ceremony inputs. Obtain the pilot head and its four prior witness
/// keys independently. The relying party chooses the target, challenge and
/// validity interval before collecting signatures. Do not use this procedure
/// for a suspected compromise of the old suite.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Cutover {
    pub source: Checkpoint,
    pub witnesses: [String; 4],
    pub target: String,
    pub network: String,
    pub audience: String,
    pub operation: String,
    pub challenge: String,
    pub issued: u64,
    pub expires: u64,
}

/// Source contains a verified pilot history followed by exactly one KERI
/// rotation opening its committed successor. The detached cutover is a new
/// authorization by that successor, the old 3/4 witnesses, and the target
/// hybrid controller and witness quorums.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Migration {
    pub source: serde_json::Value,
    pub inception: Event,
    /// URL-safe unpadded Ed25519 keys and signatures, like pilot checkpoint receipts.
    pub classical: Vec<Proof>,
    pub hybrid: Vec<Proof>,
}

impl Cutover {
    pub fn intent(&self, source: &serde_json::Value, inception: &Event) -> Result<Intent> {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
        use serde_json::json;
        // Migration is an explicit cutover to a fresh identity. A prior
        // historical inception could have been rotated or retired elsewhere.
        inception.intent.validate(self.issued)?;
        let opened = web5_identity::verify(source).map_err(|_| "invalid pilot opening")?;
        let mut previous = source.clone();
        previous["events"]
            .as_array_mut()
            .and_then(Vec::pop)
            .ok_or("no rotation")?;
        let prior = web5_identity::verify(&previous).map_err(|_| "invalid pilot history")?;
        if prior["did"] != self.source.did
            || prior["version"] != self.source.epoch
            || prior["head"] != self.source.head
        {
            return Err("incorrect pilot checkpoint");
        }
        let state = verify(
            std::slice::from_ref(inception),
            &self.target,
            &self.network,
            None,
            self.issued,
        )?;
        let policy = state.policy.ok_or("missing target policy")?;
        let mut retired = HashSet::new();
        for k in opened["keys"].as_array().ok_or("missing pilot keys")? {
            retired.insert(k.as_str().ok_or("invalid pilot key")?);
        }
        for w in &self.witnesses {
            if !retired.insert(w.as_str())
                || B64.decode(w).map_err(|_| "invalid pilot witness")?.len() != 32
            {
                return Err("invalid or repeated pilot witness");
            }
        }
        for q in [&policy.current, &policy.recovery, &policy.witnesses] {
            for k in &q.keys {
                let bytes = hex::decode(k.get(..64).ok_or("invalid target key")?)
                    .map_err(|_| "invalid target key")?;
                if retired.contains(B64.encode(bytes).as_str()) {
                    return Err("pilot key reused by migrated identity");
                }
            }
        }
        let intent = Intent {
            profile: "zweb.intent/1".into(),
            network: self.network.clone(),
            audience: self.audience.clone(),
            purpose: "identity.cutover".into(),
            epoch: self.source.epoch + 1,
            operation: self.operation.clone(),
            challenge: self.challenge.clone(),
            issued: self.issued,
            expires: self.expires,
            body: json!({
                "prior":self.source, "opening":opened["head"],
                "successor":opened["keys"][self.source.epoch as usize],
                "sourceProfile":web5_identity::PROFILE,
                "sourcePolicy":digest(&("web5.kel.checkpoint/1",3,&self.witnesses))?,
                "target":state.checkpoint, "targetProfile":INCEPTION,
                "targetPolicy":digest(&(INCEPTION,&policy))?
            }),
        };
        intent.validate(self.issued)?;
        Ok(intent)
    }

    /// A signer must first authenticate this request and independently check
    /// the pilot checkpoint against its own witness log. Pin exactly one target
    /// for a given pilot DID before releasing either type of signature. Multiple
    /// relying parties can ask for the same transition with separate challenges.
    fn reserve(&self, journal: &Path, intent: &Intent, now: u64) -> Result<()> {
        intent.validate(now)?;
        let directory = File::open(journal).map_err(|_| "unavailable witness journal")?;
        let path = journal.join(digest(&("zweb.identity.endorse/1", &self.source.did))?);
        reserve(
            &path,
            &digest(&(&intent.network, intent.epoch, &intent.body))?,
        )?;
        directory
            .sync_all()
            .map_err(|_| "cannot persist migration pin")
    }

    pub fn endorse_pilot(
        &self,
        journal: &Path,
        key: &ed25519_dalek::SigningKey,
        source: &serde_json::Value,
        inception: &Event,
        now: u64,
    ) -> Result<Proof> {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
        use ed25519_dalek::Signer;
        let intent = self.intent(source, inception)?;
        let id = B64.encode(key.verifying_key().as_bytes());
        if !self.witnesses.contains(&id) && intent.body["successor"] != id {
            return Err("unrecognized pilot signer");
        }
        self.reserve(journal, &intent, now)?;
        let sig = key.sign(&Self::pilot_message(&intent)?);
        Ok(Proof {
            key: id,
            signature: B64.encode(sig.to_bytes()),
        })
    }

    pub fn endorse_target(
        &self,
        journal: &Path,
        key: &Authority,
        source: &serde_json::Value,
        inception: &Event,
        now: u64,
    ) -> Result<Proof> {
        let intent = self.intent(source, inception)?;
        let change: Change = serde_json::from_value(inception.intent.body.clone())
            .map_err(|_| "malformed target")?;
        let policy = change.policy.ok_or("missing target policy")?;
        let id = public(key);
        if !policy.current.keys.contains(&id) && !policy.witnesses.keys.contains(&id) {
            return Err("unrecognized target signer");
        }
        self.reserve(journal, &intent, now)?;
        sign(key, &intent)
    }

    /// The legacy signing payload is deliberately separate from both KERI events
    /// and checkpoint requests. The hybrid side signs this same typed intent.
    pub fn pilot_message(intent: &Intent) -> Result<Vec<u8>> {
        if intent.purpose != "identity.cutover" {
            return Err("not a migration");
        }
        let mut bytes = b"zweb.identity.cutover/1\0".to_vec();
        bytes.extend(canonical(intent)?);
        Ok(bytes)
    }

    pub fn verify(&self, evidence: &Migration, now: u64) -> Result<Checkpoint> {
        if evidence.classical.len() > 5 || evidence.hybrid.len() > 12 {
            return Err("too many migration proofs");
        }
        let intent = self.intent(&evidence.source, &evidence.inception)?;
        intent.validate(now)?;
        let raw = Self::pilot_message(&intent)?;
        let successor = intent.body["successor"]
            .as_str()
            .ok_or("missing pilot successor")?;
        let mut signers = HashSet::new();
        for p in &evidence.classical {
            if !(p.key == successor || self.witnesses.contains(&p.key))
                || !signers.insert(p.key.as_str())
                || !web5_identity::verify_signature(&p.key, &raw, &p.signature)
            {
                return Err("invalid pilot migration signature");
            }
        }
        if !signers.contains(successor) || signers.len() < 4 {
            return Err("missing pilot succession or witnesses");
        }
        // The target inception was fully verified by intent(), including
        // enrollment of its own recovery authorities. Bind this transition
        // to that same current authority and target witness policy.
        let change: Change = serde_json::from_value(evidence.inception.intent.body.clone())
            .map_err(|_| "invalid target change")?;
        let policy = change.policy.ok_or("missing target policy")?;
        let mut counted = 0;
        for q in [&policy.current, &policy.witnesses] {
            let proofs: Vec<_> = evidence
                .hybrid
                .iter()
                .filter(|p| q.keys.contains(&p.key))
                .cloned()
                .collect();
            q.verify(&intent, &proofs, now)?;
            counted += proofs.len();
        }
        if counted != evidence.hybrid.len() {
            return Err("unrecognized migration signer");
        }
        Ok(Checkpoint {
            did: self.target.clone(),
            epoch: 1,
            head: head(&evidence.inception.intent)?,
        })
    }

    /// Seal the complete signed evidence before exposing continuity to this
    /// relying party. One source may have at most one cutover, even if another
    /// successor, target or operation is later offered. Keep the journal off
    /// the restorable wallet. This does not transfer assets, grants or offices.
    pub fn accept(&self, journal: &Path, evidence: &Migration, now: u64) -> Result<Checkpoint> {
        let target = self.verify(evidence, now)?;
        let name = digest(&("zweb.identity.cutover/1", &self.source.did))?;
        let directory = File::open(journal).map_err(|_| "unavailable migration journal")?;
        let mut file = File::create_new(journal.join(name))
            .map_err(|_| "prior migration or unavailable journal")?;
        serde_json::to_writer(&mut file, &(self, evidence))
            .map_err(|_| "cannot write migration")?;
        file.sync_all()
            .and_then(|_| directory.sync_all())
            .map_err(|_| "cannot persist migration")?;
        Ok(target)
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::{group, resolve, single, Kit};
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
        successor.keys[0].replace_range(..64, &p.witnesses.keys[0][..64]);
        assert!(enroll(&successor).is_err());
        let mut successor = single(&kit.successor);
        successor.keys[0].replace_range(64.., &p.recovery.keys[0][64..]);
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
    fn pilot_successor_and_both_witness_policies_bind_one_cutover() {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
        use ed25519_dalek::SigningKey;
        let old = |b| SigningKey::from_bytes(&[b; 32]);
        let encode = |b| B64.encode(old(b).verifying_key().as_bytes());
        let prior = web5_identity::create(&[1; 32], old(2).verifying_key().as_bytes()).unwrap();
        let anchor = web5_identity::verify(&prior).unwrap();
        let source =
            web5_identity::rotate(&prior, &[2; 32], old(3).verifying_key().as_bytes()).unwrap();
        let kit = Kit::new();
        let inception = kit.inception();
        let request = Cutover {
            source: Checkpoint {
                did: prior["did"].as_str().unwrap().to_owned(),
                epoch: 1,
                head: anchor["head"].as_str().unwrap().to_owned(),
            },
            witnesses: [encode(4), encode(5), encode(6), encode(7)],
            target: did(&inception.intent).unwrap(),
            network: "test".into(),
            audience: "wallet".into(),
            operation: "ab".repeat(32),
            challenge: "cd".repeat(32),
            issued: 110,
            expires: 210,
        };
        assert!(request.intent(&prior, &inception).is_err());
        let book = tempfile::tempdir().unwrap();
        let classical = [2, 4, 5, 6]
            .map(|b| {
                request
                    .endorse_pilot(book.path(), &old(b), &source, &inception, 120)
                    .unwrap()
            })
            .to_vec();
        let hybrid = std::iter::once(&kit.current)
            .chain(kit.witnesses.iter().take(3))
            .map(|k| {
                request
                    .endorse_target(book.path(), k, &source, &inception, 120)
                    .unwrap()
            })
            .collect();
        let alternate = Kit::new().inception();
        let mut fork = request.clone();
        fork.target = did(&alternate.intent).unwrap();
        assert!(fork
            .endorse_pilot(book.path(), &old(4), &source, &alternate, 120)
            .is_err());
        let evidence = Migration {
            source,
            inception,
            classical,
            hybrid,
        };
        let journal = tempfile::tempdir().unwrap();
        let target = request.accept(journal.path(), &evidence, 120).unwrap();
        assert_eq!(target.did, request.target);
        assert!(request.accept(journal.path(), &evidence, 120).is_err());
        assert!(request.verify(&evidence, 210).is_err());
        let mut bad = evidence.clone();
        bad.classical.remove(0);
        assert!(request.verify(&bad, 120).is_err());
        let mut bad = evidence.clone();
        bad.hybrid.pop();
        assert!(request.verify(&bad, 120).is_err());
        let mut swapped = request.clone();
        swapped.audience = "other".into();
        assert!(swapped.verify(&evidence, 120).is_err());
    }
}
