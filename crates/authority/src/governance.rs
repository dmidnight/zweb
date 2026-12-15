//! Witnessed governance of a versioned, deterministic workflow. The archive
//! reader requires two independently retained pins. It never learns trust from
//! the archive, downloads evaluators, or guesses a missing historical reducer.
use crate::{canonical, decode, digest, Intent, Proof, Quorum, Result};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, Read, Write};

const MAX_LINE: usize = 1 << 20;
pub const PROFILE: &str = "zweb.governance/1";
pub const MIGRATION: &str = "zweb.governance.carry/1";
const START: &str = "start";
const END: &str = "closed";

/// Evaluator identifiers are semantic pins, independent of compiler and build IDs.
/// Version 2 requires a commitment to evidence on every process step.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Evaluator {
    #[serde(rename = "zweb.workflow/1")]
    Rules,
    #[serde(rename = "zweb.workflow/2")]
    Evidence,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub from: String,
    pub action: String,
    pub to: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Constitution {
    pub epoch: u64,
    pub controllers: Quorum,
    pub witnesses: Quorum,
    pub evaluator: Evaluator,
    pub rules: Vec<Rule>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Genesis {
    pub profile: String,
    pub network: String,
    pub organization: String,
    pub constitution: Constitution,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub enum Command {
    Form {},
    Advance {
        case: String,
        action: String,
        evidence: Option<String>,
    },
    Adopt {
        successor: Box<Constitution>,
        transform: String,
        // Every open case must be carried explicitly. No implicit completion.
        carry: BTreeMap<String, String>,
    },
}

/// The old controller quorum signs the proposal. On adoption, the proposed
/// controller quorum separately accepts office. Neither replaces the other.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    pub proposal: Intent,
    pub approvals: Vec<Proof>,
    pub acceptance: Vec<Proof>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub decision: Decision,
    pub witnesses: Vec<Proof>,
    pub incoming_witnesses: Vec<Proof>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub revision: u64,
    pub epoch: u64,
    pub head: String,
    pub policy: String,
    pub state: String,
}

type Cases = BTreeMap<String, String>;
type Set = BTreeSet<String>;

pub struct Ledger {
    network: String,
    organization: String,
    checkpoint: Checkpoint,
    policy: Constitution,
    cases: Cases,
    operations: Set,
    challenges: Set,
    retired: Set,
    issued: u64,
}

fn token(s: &str) -> bool {
    (1..=96).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

fn commitment(s: &str) -> bool {
    s.len() == 96
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn state_root(policy: &str, cases: &Cases) -> Result<String> {
    digest(&json!({"profile":"zweb.governance.state/1","policy":policy,"cases":cases}))
}

impl Constitution {
    fn offices(&self) -> impl Iterator<Item = &String> {
        self.controllers.keys.iter().chain(&self.witnesses.keys)
    }

    fn validate(&self, previous: Option<&Self>, retired: &Set) -> Result<()> {
        if self.epoch != previous.map_or(1, |p| p.epoch.saturating_add(1))
            || self.controllers.keys.len() > 8
            || self.witnesses.keys.len() > 8
            || self.rules.is_empty()
            || self.rules.len() > 128
        {
            return Err("invalid constitution bounds or epoch");
        }
        self.controllers.validate()?;
        self.witnesses.validate()?;
        if self.witnesses.threshold <= self.witnesses.keys.len() / 2 {
            return Err("disjoint witness quorums");
        }
        let mut components = BTreeSet::new();
        for key in self.offices() {
            // A shared component would collapse independence if the other suite broke.
            let (ed, ml) = key.split_at(64);
            if !components.insert(ed)
                || !components.insert(ml)
                || retired.contains(ed)
                || retired.contains(ml)
            {
                return Err("reused authority or witness component");
            }
        }
        if let Some(old) = previous {
            if old.evaluator == Evaluator::Evidence && self.evaluator != Evaluator::Evidence {
                return Err("evaluator downgrade");
            }
            for (outgoing, incoming) in [
                (&old.controllers, &self.controllers),
                (&old.witnesses, &self.witnesses),
            ] {
                for key in &outgoing.keys {
                    if !incoming.keys.contains(key) {
                        let (ed, ml) = key.split_at(64);
                        if components.contains(ed) || components.contains(ml) {
                            return Err("authority role switch or key splice");
                        }
                    }
                }
            }
        }
        let mut edges = BTreeSet::new();
        for rule in &self.rules {
            if !token(&rule.from)
                || !token(&rule.action)
                || !token(&rule.to)
                || rule.from == END
                || rule.to == START
                || !edges.insert((&rule.from, &rule.action))
            {
                return Err("invalid or ambiguous process rule");
            }
        }
        // No unreachable states or cases stranded without a path to completion.
        let mut forward = BTreeSet::from([START]);
        let mut backward = BTreeSet::from([END]);
        loop {
            let size = forward.len() + backward.len();
            for rule in &self.rules {
                if forward.contains(rule.from.as_str()) {
                    forward.insert(&rule.to);
                }
                if backward.contains(rule.to.as_str()) {
                    backward.insert(&rule.from);
                }
            }
            if size == forward.len() + backward.len() {
                break;
            }
        }
        if forward != backward
            || self
                .rules
                .iter()
                .any(|r| !forward.contains(r.from.as_str()))
        {
            return Err("unreachable process step");
        }
        Ok(())
    }
}

impl Ledger {
    pub fn start(root: Genesis, trusted_genesis: &str) -> Result<Self> {
        if root.profile != PROFILE
            || root.constitution.epoch != 1
            || !token(&root.organization)
            || !token(&root.network)
            || digest(&root)? != trusted_genesis
        {
            return Err("untrusted genesis");
        }
        root.constitution.validate(None, &Set::new())?;
        let policy = digest(&root.constitution)?;
        let cases = Cases::new();
        Ok(Self {
            network: root.network,
            organization: root.organization,
            policy: root.constitution,
            checkpoint: Checkpoint {
                revision: 0,
                epoch: 1,
                head: trusted_genesis.into(),
                state: state_root(&policy, &cases)?,
                policy,
            },
            cases,
            operations: Set::new(),
            challenges: Set::new(),
            retired: Set::new(),
            issued: 0,
        })
    }

    pub fn checkpoint(&self) -> &Checkpoint {
        &self.checkpoint
    }
    pub fn cases(&self) -> &Cases {
        &self.cases
    }
    pub fn constitution(&self) -> &Constitution {
        &self.policy
    }

    fn evaluate(&self, cmd: &Command) -> Result<Cases> {
        let mut cases = self.cases.clone();
        match cmd {
            Command::Form {} if self.checkpoint.revision == 0 => (),
            Command::Form {} => return Err("already formed"),
            _ if self.checkpoint.revision == 0 => return Err("formation required"),
            Command::Advance {
                case,
                action,
                evidence,
            } => {
                if !token(case)
                    || evidence.as_deref().is_some_and(|v| !commitment(v))
                    || (self.policy.evaluator == Evaluator::Evidence && evidence.is_none())
                {
                    return Err("missing or invalid case evidence");
                }
                let from = cases.get(case).map_or(START, String::as_str);
                let rule = self
                    .policy
                    .rules
                    .iter()
                    .find(|r| r.from == from && r.action == *action)
                    .ok_or("action denied by preceding constitution")?;
                cases.insert(case.clone(), rule.to.clone());
            }
            Command::Adopt {
                successor,
                transform,
                carry,
            } => {
                successor.validate(Some(&self.policy), &self.retired)?;
                if transform != MIGRATION
                    || carry.len() != cases.values().filter(|v| v.as_str() != END).count()
                {
                    return Err("unsupported transform or incomplete case disposition");
                }
                for (case, stage) in &mut cases {
                    if stage == END {
                        continue;
                    }
                    let target = carry.get(case).ok_or("case disposition absent")?;
                    if target == START || !successor.rules.iter().any(|r| &r.from == target) {
                        return Err("cannot reset, strand or silently close a case");
                    }
                    stage.clone_from(target);
                }
            }
        }
        Ok(cases)
    }

    fn prepare(&self, mut header: Intent, cmd: &Command, now: u64) -> Result<(Intent, Cases)> {
        let purpose = match cmd {
            Command::Form {} => "governance.form",
            Command::Advance { .. } => "governance.advance",
            Command::Adopt { .. } => "governance.adopt",
        };
        if header.network != self.network
            || header.audience != self.organization
            || header.purpose != purpose
            || header.epoch != self.policy.epoch
            || header.issued < self.issued
            || self.operations.contains(&header.operation)
            || self.challenges.contains(&header.challenge)
        {
            return Err("stale or misdirected governance proposal");
        }
        let cases = self.evaluate(cmd)?;
        let policy = match cmd {
            Command::Adopt { successor, .. } => digest(successor)?,
            _ => self.checkpoint.policy.clone(),
        };
        header.body = json!({"previous":self.checkpoint,"evaluator":self.policy.evaluator,
                          "command":cmd,"state":state_root(&policy,&cases)?});
        header.validate(now)?;
        // Leave room for the maximum four quorums of eight hybrid proofs each.
        if canonical(&header)?.len() > MAX_LINE / 2 {
            return Err("oversize governance proposal");
        }
        Ok((header, cases))
    }

    /// The caller supplies a fresh intent header with an empty object as its body.
    pub fn propose(&self, header: Intent, cmd: &Command, now: u64) -> Result<Intent> {
        if header.body != json!({}) {
            return Err("expected empty proposal body");
        }
        Ok(self.prepare(header, cmd, now)?.0)
    }

    pub fn acceptance(proposal: &Intent) -> Result<Intent> {
        if proposal.purpose != "governance.adopt" {
            return Err("no successor");
        }
        Ok(Intent {
            purpose: "governance.accept".into(),
            ..proposal.clone()
        })
    }

    fn verify_decision(&self, decision: &Decision, now: u64) -> Result<(Command, Cases)> {
        let p = &decision.proposal;
        p.validate(now)?;
        let cmd = serde_json::from_value::<Command>(p.body["command"].clone())
            .map_err(|_| "unsupported governance command")?;
        let (expected, cases) = self.prepare(p.clone(), &cmd, now)?;
        if &expected != p {
            return Err("head, policy or result does not match replay");
        }
        self.policy
            .controllers
            .verify(p, &decision.approvals, now)?;
        if let Command::Adopt { successor, .. } = &cmd {
            successor
                .controllers
                .verify(&Self::acceptance(p)?, &decision.acceptance, now)?;
        } else if !decision.acceptance.is_empty() {
            return Err("unexpected successor");
        }
        Ok((cmd, cases))
    }

    /// An independent witness first replays the event and checks all controller
    /// seals against its retained state. Its countersignature commits to those
    /// exact seals, with a separate purpose for incoming witnesses.
    /// Use one protected, non-rollback directory per independent witness.
    pub fn witness(
        &self,
        decision: &Decision,
        incoming: bool,
        now: u64,
        key: &crate::Authority,
        directory: &std::path::Path,
    ) -> Result<Proof> {
        let (cmd, _) = self.verify_decision(decision, now)?;
        let intent = witness_intent(decision, incoming)?;
        let quorum = match (&cmd, incoming) {
            (Command::Adopt { successor, .. }, true) => &successor.witnesses,
            (_, true) => return Err("no incoming witness"),
            _ => &self.policy.witnesses,
        };
        if !quorum.keys.contains(&crate::public(key)) {
            return Err("unauthorized witness");
        }
        // Commit before signing. Only an exact retry may use this parent again.
        // No timeout unlocks a conflicting decision, even after process restart.
        reserve(directory, &self.checkpoint.head, &digest(decision)?)?;
        crate::sign(key, &intent)
    }

    /// Live acceptance always requires the caller's trusted current time.
    /// No state advances on a failed proof, absent witness or stale command.
    pub fn apply(&mut self, record: &Record, now: u64) -> Result<()> {
        if canonical(record)?.len() > MAX_LINE {
            return Err("governance record too large");
        }
        let decision = &record.decision;
        let proposal = &decision.proposal;
        let (cmd, cases) = self.verify_decision(decision, now)?;
        self.policy
            .witnesses
            .verify(&witness_intent(decision, false)?, &record.witnesses, now)?;
        let mut retired = self.retired.clone();
        let mut policy = self.policy.clone();
        if let Command::Adopt { successor, .. } = cmd {
            successor.witnesses.verify(
                &witness_intent(decision, true)?,
                &record.incoming_witnesses,
                now,
            )?;
            for key in self.policy.offices() {
                if !successor.offices().any(|k| k == key) {
                    let (ed, ml) = key.split_at(64);
                    retired.insert(ed.to_owned());
                    retired.insert(ml.to_owned());
                }
            }
            policy = *successor;
        } else if !record.incoming_witnesses.is_empty() {
            return Err("unexpected successor witness");
        }
        let policy_digest = digest(&policy)?;
        let checkpoint = Checkpoint {
            revision: self
                .checkpoint
                .revision
                .checked_add(1)
                .ok_or("revision overflow")?,
            epoch: policy.epoch,
            // A different valid quorum subset must not fork the semantic head.
            head: digest(&json!({"profile":"zweb.governance.head/1","proposal":proposal}))?,
            state: state_root(&policy_digest, &cases)?,
            policy: policy_digest,
        };
        self.checkpoint = checkpoint;
        self.cases = cases;
        self.retired = retired;
        self.policy = policy;
        self.issued = proposal.issued;
        self.operations.insert(proposal.operation.clone());
        self.challenges.insert(proposal.challenge.clone());
        Ok(())
    }
}

fn reserve(directory: &std::path::Path, parent: &str, decision: &str) -> Result<()> {
    use std::fs::{File, OpenOptions};
    let path = directory.join(parent);
    let unavailable = "unavailable witness journal";
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = match options.open(&path) {
        Ok(mut fresh) => {
            fresh
                .write_all(decision.as_bytes())
                .map_err(|_| unavailable)?;
            fresh
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let mut file = File::open(path).map_err(|_| unavailable)?;
            let mut stored = Vec::new();
            Read::by_ref(&mut file)
                .take(97)
                .read_to_end(&mut stored)
                .map_err(|_| unavailable)?;
            if stored != decision.as_bytes() {
                return Err("witness conflict or incomplete commitment");
            }
            file
        }
        Err(_) => return Err(unavailable),
    };
    file.sync_all()
        .and_then(|_| File::open(directory)?.sync_all())
        .map_err(|_| unavailable)
}

fn witness_intent(d: &Decision, incoming: bool) -> Result<Intent> {
    if incoming && d.proposal.purpose != "governance.adopt" {
        return Err("no incoming witness");
    }
    Ok(Intent {
        purpose: if incoming {
            "governance.assume"
        } else {
            "governance.witness"
        }
        .into(),
        body: json!({"decision":digest(d)?}),
        ..d.proposal.clone()
    })
}

/// Canonical JSON Lines: genesis, then a record per line. Replay is historical
/// only, pinned to the exact expected terminal head. It grants no live authority.
pub fn audit<R: BufRead>(archive: R, genesis: &str, head: &str, now: u64) -> Result<Checkpoint> {
    Ok(restore(archive, genesis, head, now)?.checkpoint)
}

/// Rebuild the entire state including challenge, operation and retired-key
/// history. Before resuming, obtain the latest head independently and fence
/// any prior writer. Preserve the witness journals separately.
pub fn restore<R: BufRead>(mut archive: R, genesis: &str, head: &str, now: u64) -> Result<Ledger> {
    let mut budget = 64usize << 20;
    let mut line = Vec::new();
    let mut ledger = None::<Ledger>;
    loop {
        line.clear();
        let size = archive
            .by_ref()
            .take(MAX_LINE as u64 + 2)
            .read_until(b'\n', &mut line)
            .map_err(|_| "archive read failed")?;
        if size == 0 {
            break;
        }
        if size > budget || size > MAX_LINE + 1 || line.pop() != Some(b'\n') {
            return Err("invalid archive framing or size");
        }
        budget -= size;
        if let Some(l) = ledger.as_mut() {
            let r = decode::<Record>(&line)?;
            let issued = r.decision.proposal.issued;
            if issued > now {
                return Err("future governance decision");
            }
            l.apply(&r, issued)?;
        } else {
            ledger = Some(Ledger::start(decode(&line)?, genesis)?);
        }
    }
    let l = ledger.ok_or("no genesis")?;
    if l.checkpoint.head != head || l.checkpoint.revision == 0 {
        return Err("expected witnessed head not reached");
    }
    Ok(l)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{generate, public, sample, sign, Authority};

    struct Keys {
        board: Authority,
        witness: Authority,
    }
    fn quorum(key: &Authority) -> Quorum {
        Quorum {
            keys: vec![public(key)],
            threshold: 1,
        }
    }
    impl Keys {
        fn new() -> Self {
            Self {
                board: generate().unwrap(),
                witness: generate().unwrap(),
            }
        }
        fn policy(&self, epoch: u64) -> Constitution {
            let stage = if epoch == 1 { "pending" } else { "review" };
            Constitution {
                epoch,
                controllers: quorum(&self.board),
                witnesses: quorum(&self.witness),
                evaluator: if epoch == 1 {
                    Evaluator::Rules
                } else {
                    Evaluator::Evidence
                },
                rules: vec![
                    Rule {
                        from: START.into(),
                        action: "submit".into(),
                        to: stage.into(),
                    },
                    Rule {
                        from: stage.into(),
                        action: "approve".into(),
                        to: END.into(),
                    },
                ],
            }
        }
        fn genesis(&self) -> Genesis {
            Genesis {
                profile: PROFILE.into(),
                network: "test".into(),
                organization: "service".into(),
                constitution: self.policy(1),
            }
        }
        fn adopt(&self) -> Command {
            Command::Adopt {
                successor: Box::new(self.policy(2)),
                transform: MIGRATION.into(),
                carry: BTreeMap::from([("permit".into(), "review".into())]),
            }
        }
    }

    fn advance(action: &str, evidence: Option<String>) -> Command {
        Command::Advance {
            case: "permit".into(),
            action: action.into(),
            evidence,
        }
    }
    fn header(l: &Ledger, verb: &str) -> Intent {
        let mut header = sample(&format!("governance.{verb}"), json!({}));
        header.epoch = l.policy.epoch;
        header.operation = format!("{:064x}", l.checkpoint.revision + 1);
        header.challenge = format!("{:064x}", l.checkpoint.revision + 1000);
        header
    }
    fn signed(l: &Ledger, proposal: Intent, current: &Keys, next: Option<&Keys>) -> Record {
        let approvals = vec![sign(&current.board, &proposal).unwrap()];
        let acceptance = next
            .map(|k| vec![sign(&k.board, &Ledger::acceptance(&proposal).unwrap()).unwrap()])
            .unwrap_or_default();
        let decision = Decision {
            proposal,
            approvals,
            acceptance,
        };
        let witnesses = vec![l
            .witness(
                &decision,
                false,
                100,
                &current.witness,
                tempfile::tempdir().unwrap().path(),
            )
            .unwrap()];
        let incoming_witnesses = next
            .map(|k| {
                vec![l
                    .witness(
                        &decision,
                        true,
                        100,
                        &k.witness,
                        tempfile::tempdir().unwrap().path(),
                    )
                    .unwrap()]
            })
            .unwrap_or_default();
        Record {
            decision,
            witnesses,
            incoming_witnesses,
        }
    }
    fn append(lines: &mut Vec<u8>, x: &impl Serialize) {
        lines.extend(canonical(x).unwrap());
        lines.push(b'\n');
    }
    fn start(k: &Keys) -> (Ledger, Vec<u8>, String) {
        let genesis = k.genesis();
        let pin = digest(&genesis).unwrap();
        let mut l = Ledger::start(genesis.clone(), &pin).unwrap();
        let mut lines = vec![];
        append(&mut lines, &genesis);
        for (action, cmd) in [
            ("form", Command::Form {}),
            ("advance", advance("submit", None)),
        ] {
            let proposal = l.propose(header(&l, action), &cmd, 100).unwrap();
            let record = signed(&l, proposal, k, None);
            l.apply(&record, 100).unwrap();
            append(&mut lines, &record);
        }
        (l, lines, pin)
    }

    #[test]
    fn offline_replay_uses_archived_rules_and_exact_head_across_cutover() {
        let old = Keys::new();
        let new = Keys::new();
        let (mut l, mut lines, pin) = start(&old);
        let old_head = l.checkpoint.head.clone();
        let prefix = lines.len();
        let proposal = l.propose(header(&l, "adopt"), &new.adopt(), 100).unwrap();
        let handoff = signed(&l, proposal, &old, Some(&new));
        l.apply(&handoff, 101).unwrap();
        append(&mut lines, &handoff);
        assert_eq!(l.cases()["permit"], "review");
        assert!(l.apply(&handoff, 101).is_err());
        // v1 permitted missing evidence. v2 rejects it even on a carried case.
        assert!(l
            .propose(header(&l, "advance"), &advance("approve", None), 102)
            .is_err());
        let proposal = l
            .propose(
                header(&l, "advance"),
                &advance("approve", Some(digest(&"inspected").unwrap())),
                102,
            )
            .unwrap();
        let approved = signed(&l, proposal, &new, None);
        let mut stale = approved.clone();
        stale.decision.approvals = vec![sign(&old.board, &approved.decision.proposal).unwrap()];
        assert!(l.verify_decision(&stale.decision, 102).is_err());
        l.apply(&approved, 102).unwrap();
        append(&mut lines, &approved);
        assert_eq!(l.cases()["permit"], END);
        let head = l.checkpoint.head.clone();
        assert_eq!(
            audit(&lines[..], &pin, &head, 500).unwrap(),
            *l.checkpoint()
        );
        let restored = restore(&lines[..], &pin, &head, 500).unwrap();
        assert_eq!(restored.cases(), l.cases());
        assert_eq!(restored.retired, l.retired);
        assert_eq!(restored.operations, l.operations);
        assert_eq!(restored.challenges, l.challenges);
        assert!(audit(&lines[..prefix], &pin, &head, 500).is_err());
        assert!(audit(&lines[..], &pin, &old_head, 500).is_err());
        assert!(audit(&lines[..], &head, &head, 500).is_err());
        assert!(audit(&lines[..], &pin, &head, 99).is_err());
        let mut stale = header(&l, "advance");
        stale.operation = approved.decision.proposal.operation.clone();
        let next = Command::Advance {
            case: "another".into(),
            action: "submit".into(),
            evidence: Some(digest(&"a").unwrap()),
        };
        assert!(l.propose(stale, &next, 103).is_err());
        let mut reinstall = old.policy(3);
        assert!(reinstall.validate(Some(&l.policy), &l.retired).is_err());
        reinstall = new.policy(3);
        reinstall.evaluator = Evaluator::Rules;
        assert!(reinstall.validate(Some(&l.policy), &l.retired).is_err());
        let mut forged = lines;
        let offset = forged
            .windows(b"zweb.workflow/1".len())
            .position(|x| x == b"zweb.workflow/1")
            .unwrap();
        forged[offset + 14] = b'9';
        assert!(audit(&forged[..], &pin, &head, 500).is_err());
    }

    #[test]
    fn no_self_approval_no_missing_witness_no_partial_seal() {
        let old = Keys::new();
        let new = Keys::new();
        let (mut l, _, _) = start(&old);
        let header = header(&l, "adopt");
        let mut incomplete = new.adopt();
        if let Command::Adopt { carry, .. } = &mut incomplete {
            carry.clear();
        }
        assert!(l.propose(header.clone(), &incomplete, 101).is_err());
        let proposal = l.propose(header, &new.adopt(), 101).unwrap();
        let handoff = signed(&l, proposal, &old, Some(&new));
        let before = l.checkpoint().clone();
        for i in 0..9 {
            let mut r = handoff.clone();
            match i {
                0 => r.decision.approvals = vec![sign(&new.board, &r.decision.proposal).unwrap()],
                1 => r.decision.acceptance.clear(),
                2 => r.witnesses.clear(),
                3 => r.incoming_witnesses.clear(),
                4 => r.incoming_witnesses = r.witnesses.clone(),
                5 => r.decision.approvals[0].signature.truncate(128),
                6 => r.witnesses[0].signature.drain(..128).for_each(drop),
                7 => r.decision.proposal.body["state"] = json!("changed"),
                _ => r.decision.proposal.body["unknown"] = json!(1),
            }
            assert!(l.apply(&r, 101).is_err());
            assert_eq!(l.checkpoint(), &before);
        }
        assert!(l.apply(&handoff, 200).is_err());
        l.apply(&handoff, 102).unwrap();
    }

    #[test]
    fn persisted_witness_refuses_an_equivocation_even_after_restart() {
        let k = Keys::new();
        let (l, _, _) = start(&k);
        let dir = tempfile::tempdir().unwrap();
        let decision = |evidence| {
            let proposal = l
                .propose(header(&l, "advance"), &advance("approve", evidence), 100)
                .unwrap();
            Decision {
                approvals: vec![sign(&k.board, &proposal).unwrap()],
                proposal,
                acceptance: vec![],
            }
        };
        let a = decision(None);
        let b = decision(Some(digest(&"changed").unwrap()));
        assert!(l.witness(&a, false, 100, &k.board, dir.path()).is_err());
        let first = l.witness(&a, false, 100, &k.witness, dir.path()).unwrap();
        let (restored, _, _) = start(&k);
        assert_eq!(
            restored
                .witness(&a, false, 101, &k.witness, dir.path())
                .unwrap(),
            first
        );
        assert!(restored
            .witness(&b, false, 101, &k.witness, dir.path())
            .is_err());
    }

    #[test]
    fn two_of_two_requires_distinct_board_and_witness_members() {
        let a = Keys::new();
        let b = Keys::new();
        let mut g = a.genesis();
        g.constitution.controllers.keys.push(public(&b.board));
        g.constitution.controllers.threshold = 2;
        g.constitution.witnesses.keys.push(public(&b.witness));
        assert!(Ledger::start(g.clone(), &digest(&g).unwrap()).is_err());
        g.constitution.witnesses.threshold = 2;
        let mut l = Ledger::start(g.clone(), &digest(&g).unwrap()).unwrap();
        let proposal = l
            .propose(header(&l, "form"), &Command::Form {}, 100)
            .unwrap();
        let seal = sign(&a.board, &proposal).unwrap();
        let mut decision = Decision {
            approvals: vec![seal.clone(), seal],
            proposal,
            acceptance: vec![],
        };
        let witness = |l: &Ledger, d: &Decision, k: &Keys| {
            l.witness(
                d,
                false,
                100,
                &k.witness,
                tempfile::tempdir().unwrap().path(),
            )
        };
        assert!(witness(&l, &decision, &a).is_err());
        decision.approvals[1] = sign(&b.board, &decision.proposal).unwrap();
        let wa = witness(&l, &decision, &a).unwrap();
        let wb = witness(&l, &decision, &b).unwrap();
        let mut r = Record {
            decision,
            witnesses: vec![wa.clone(), wa],
            incoming_witnesses: vec![],
        };
        assert!(l.apply(&r, 100).is_err());
        r.witnesses[1] = wb;
        l.apply(&r, 101).unwrap();
    }

    #[test]
    fn reject_shadow_roles_ambiguous_rules_and_malformed_archives() {
        let k = Keys::new();
        let mut g = k.genesis();
        g.constitution.witnesses = g.constitution.controllers.clone();
        assert!(Ledger::start(g.clone(), &digest(&g).unwrap()).is_err());
        let mut mixed = k.genesis();
        mixed.constitution.witnesses.keys[0].replace_range(..64, &public(&k.board)[..64]);
        assert!(Ledger::start(mixed.clone(), &digest(&mixed).unwrap()).is_err());
        let mut rules = k.genesis();
        rules
            .constitution
            .rules
            .push(rules.constitution.rules[0].clone());
        assert!(Ledger::start(rules.clone(), &digest(&rules).unwrap()).is_err());
        let mut disconnected = k.genesis();
        disconnected.constitution.rules.push(Rule {
            from: "opaque".into(),
            action: "spin".into(),
            to: "opaque".into(),
        });
        assert!(Ledger::start(disconnected.clone(), &digest(&disconnected).unwrap()).is_err());
        let mut bytes = canonical(&k.genesis()).unwrap();
        let root = digest(&k.genesis()).unwrap();
        assert!(audit(&bytes[..], &root, &root, 100).is_err());
        bytes.push(b'\n');
        assert!(audit(&bytes[..], &root, &root, 100).is_err());
        assert!(audit(&vec![b' '; MAX_LINE + 2][..], &root, &root, 100).is_err());
    }
}
