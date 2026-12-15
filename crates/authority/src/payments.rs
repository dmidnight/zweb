//! Hybrid consent before handing a single output to a separate spending wallet.
//! No custody, settlement, or assurance about the chain's own signature scheme.
use crate::{digest, Intent, Proof, Quorum, Result};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use zcash_address::unified::{Address, Container, Encoding, Receiver, Revision};
use zcash_protocol::consensus::NetworkType;

const DAY: u64 = 86_400;
const MAX: u64 = 2_100_000_000_000_000;
const HEIGHT: u64 = 3_428_143;
const RAIL: &str = "zcash:mainnet";
const ISSUE: &str = "payments.renew";
const SPEND: &str = "payments.disburse";
const SETTLE: &str = "payments.record";
const STOP: &str = "payments.revoke";

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum Assurance {
    HybridConsentOnly,
    RequirePostQuantumRail,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Policy {
    pub assurance: Assurance,
    pub network: String,
    pub audience: String,
    pub epoch: u64,
    pub approvers: Quorum,
    pub operators: Quorum,
    pub observers: Quorum,
    pub expires: u64,
    pub max_fee: String,
    pub rule: Rule,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(
    tag = "type",
    deny_unknown_fields,
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum Rule {
    Lease {
        provider: String,
        plan: Plan,
        cycles: u64,
        total_limit: String,
    },
    Treasury {
        realm: String,
        vault: String,
        vault_fingerprint: String,
        group_key: String,
        policy_digest: String,
        daily_limit: String,
    },
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub amount: String,
    pub bytes: u64,
    pub days: u64,
    pub confirmations: u64,
    pub pool: String,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Approvals {
    pub approvers: Vec<Proof>,
    pub operators: Vec<Proof>,
    pub observers: Vec<Proof>,
}

fn identifier(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c))
}
fn hash(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}
fn nonce() -> Result<String> {
    let mut bytes = [0u8; 32];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| "entropy unavailable")?;
    Ok(hex::encode(bytes))
}
fn zats(s: &str) -> Result<u64> {
    s.parse::<u64>()
        .ok()
        .filter(|n| (1..=MAX).contains(n) && n.to_string() == s)
        .ok_or("invalid zats")
}
fn receiver(s: &str) -> bool {
    s.len() == 106
        && s.starts_with("u1")
        && matches!(Address::decode(s),Ok((NetworkType::Main,Revision::R0,ua))
        if matches!(ua.items().as_slice(),[Receiver::Orchard(_)]) && ua.encode(&NetworkType::Main)==s)
}
fn seconds(s: &str) -> Result<u64> {
    // Same UTC millisecond syntax as lease.rs. Round down so expiry is conservative.
    if s.len() != 24
        || s.as_bytes()[10] != b'T'
        || s.as_bytes()[19] != b'.'
        || !s.ends_with('Z')
        || s.get(17..19) == Some("60")
    {
        return Err("invalid UTC expiry");
    }
    let time = OffsetDateTime::parse(s, &Rfc3339).map_err(|_| "invalid UTC expiry")?;
    time.unix_timestamp()
        .try_into()
        .map_err(|_| "invalid UTC expiry")
}

impl Policy {
    fn check(&self) -> Result<()> {
        if self.assurance != Assurance::HybridConsentOnly {
            return Err("no reviewed post-quantum Zcash rail");
        }
        if self.epoch == 0
            || self.expires > 253_402_300_799
            || [&self.network, &self.audience]
                .iter()
                .any(|x| x.is_empty() || x.len() > 256 || !x.bytes().all(|c| c.is_ascii_graphic()))
        {
            return Err("invalid policy binding");
        }
        let mut classical = std::collections::HashSet::new();
        let mut lattice = std::collections::HashSet::new();
        for group in [&self.approvers, &self.operators, &self.observers] {
            group.validate()?;
            for k in &group.keys {
                if !classical.insert(&k[..64]) || !lattice.insert(&k[64..]) {
                    return Err("independent payment roles required");
                }
            }
        }
        let fee = zats(&self.max_fee)?;
        match &self.rule {
            Rule::Lease {
                provider,
                plan,
                cycles,
                total_limit,
            } => {
                let u = url::Url::parse(provider).map_err(|_| "invalid provider")?;
                if u.scheme() != "https"
                    || u.origin().ascii_serialization() != *provider
                    || !(1..=12).contains(cycles)
                    || !(1..=365).contains(&plan.days)
                    || !(10..=1000).contains(&plan.confirmations)
                    || !(1..=9_007_199_254_740_991).contains(&plan.bytes)
                    || plan.pool != "ironwood"
                    || zats(&plan.amount)? + fee > zats(total_limit)?
                {
                    return Err("invalid renewal policy");
                }
            }
            Rule::Treasury {
                realm,
                vault,
                vault_fingerprint,
                group_key,
                policy_digest,
                daily_limit,
            } => {
                if !identifier(realm)
                    || !identifier(vault)
                    || !hash(vault_fingerprint)
                    || !hash(group_key)
                    || group_key.bytes().all(|c| c == b'0')
                    || !policy_digest.strip_prefix("sha256:").is_some_and(hash)
                    || self.approvers.threshold < 2
                    || self.approvers.keys.len() > 16
                    || fee >= zats(daily_limit)?
                {
                    return Err("invalid treasury policy");
                }
            }
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Entry {
    id: String,
    receiver: String,
    nonce: String,
    amount: u64,
    fee: u64,
    reservation: String,
    settled: Option<u64>,
    transaction: Option<String>,
    until: u64,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    policy: Policy,
    incarnation: String,
    last: u64,
    previous: String,
    event: String,
    revoked: bool,
    entries: Vec<Entry>,
}

/// A trusted, independently retained head is required on every restore. Persist
/// with compare-and-swap against the old head before releasing any instruction.
pub struct Ledger(Snapshot);

impl Ledger {
    pub fn new(policy: Policy, now: u64) -> Result<Self> {
        policy.check()?;
        if now >= policy.expires {
            return Err("stale policy");
        }
        if let Rule::Lease { cycles, plan, .. } = &policy.rule {
            if policy.expires - now > (cycles + 1) * plan.days * DAY {
                return Err("excessive renewal lifetime");
            }
        }
        Ok(Self(Snapshot {
            policy,
            incarnation: nonce()?,
            last: now,
            previous: String::new(),
            event: String::new(),
            revoked: false,
            entries: vec![],
        }))
    }
    pub fn head(&self) -> Result<String> {
        digest(&("zweb.payments/1", &self.0))
    }
    pub fn snapshot(&self) -> Result<Vec<u8>> {
        crate::canonical(&self.0)
    }
    pub fn restore(data: &[u8], pin: &str) -> Result<Self> {
        let ledger = Self(crate::decode(data)?);
        if ledger.head()? != pin {
            return Err("untrusted payment checkpoint");
        }
        ledger.0.policy.check()?;
        Ok(ledger)
    }

    /// Prepare the exact exchange payload and pinned policy including the
    /// operator roster, assurance choice, cap, epoch, audience and expiry.
    pub fn prepare(&self, purpose: &str, payload: Value, now: u64) -> Result<Intent> {
        let p = &self.0.policy;
        let mut expires = now.checked_add(60).ok_or("clock")?;
        if matches!(purpose, ISSUE | SPEND) {
            expires = expires.min(p.expires).min(seconds(
                payload["expiresAt"].as_str().ok_or("missing expiry")?,
            )?);
        }
        let i = Intent {
            profile: "zweb.intent/1".into(),
            network: p.network.clone(),
            audience: p.audience.clone(),
            purpose: purpose.into(),
            epoch: p.epoch,
            issued: now,
            expires,
            operation: nonce()?,
            challenge: nonce()?,
            body: json!({"policy":p,"previous":self.head()?,"payload":payload}),
        };
        self.next(&i, now)?;
        Ok(i)
    }

    fn next(&self, i: &Intent, now: u64) -> Result<Self> {
        i.validate(now)?;
        let p = &self.0.policy;
        let payload = &i.body["payload"];
        let previous = self.head()?;
        if now < self.0.last
            || i.issued < self.0.last
            || i.network != p.network
            || i.audience != p.audience
            || i.epoch != p.epoch
            || i.body != json!({"policy":p,"previous":previous,"payload":payload})
        {
            return Err("stale or mismatched authority");
        }
        let mut s = self.0.clone();
        s.last = now;
        s.previous = previous;
        s.event = digest(i)?;
        match i.purpose.as_str() {
            STOP if !s.revoked && payload == &json!({}) => s.revoked = true,
            SETTLE => s.record(payload, now)?,
            ISSUE | SPEND if !s.revoked && i.expires <= p.expires => {
                s.reserve(&i.purpose, payload, i.expires, now)?;
            }
            _ => return Err("unsupported or disabled operation"),
        }
        Ok(Self(s))
    }

    /// Persist receives the trusted prior head, the new head and a canonical
    /// snapshot. A failed or ambiguous commit never authorizes a wallet call.
    pub fn apply(
        &mut self,
        i: &Intent,
        a: &Approvals,
        now: u64,
        persist: impl FnOnce(&str, &str, &[u8]) -> Result<()>,
    ) -> Result<String> {
        let next = self.next(i, now)?;
        let p = &self.0.policy;
        match i.purpose.as_str() {
            SETTLE if a.operators.is_empty() && a.approvers.is_empty() => {
                p.observers.verify(i, &a.observers, now)?
            }
            STOP if a.operators.is_empty() && a.observers.is_empty() => {
                p.approvers.verify(i, &a.approvers, now)?
            }
            ISSUE | SPEND if a.observers.is_empty() => {
                p.approvers.verify(i, &a.approvers, now)?;
                p.operators.verify(i, &a.operators, now)?;
            }
            _ => return Err("unexpected approvals"),
        }
        let head = next.head()?;
        persist(&next.0.previous, &head, &next.snapshot()?)?;
        *self = next;
        Ok(head)
    }
}

fn field<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    v[key].as_str().ok_or("missing payment field")
}
impl Snapshot {
    fn reserve(&mut self, purpose: &str, v: &Value, expiry: u64, now: u64) -> Result<()> {
        let p = &self.policy;
        let amount = zats(field(v, "amount")?)?;
        let fee = zats(field(v, "maxFee")?)?;
        let until = seconds(field(v, "expiresAt")?)?;
        if amount + fee > MAX
            || fee > zats(&p.max_fee)?
            || expiry > until
            || until > p.expires
            || until <= now
            || self.entries.len() >= 1024
        {
            return Err("payment outside policy");
        }
        let (id, destination, nonce, limit) = match &p.rule {
            Rule::Lease {
                provider,
                plan,
                cycles,
                total_limit,
            } if purpose == ISSUE => {
                let id = field(v, "invoice")?;
                let destination = field(v, "payTo")?;
                let nonce = field(v, "dcxNonce")?;
                let tip = v["minHeight"].as_u64().ok_or("missing height")?;
                let cycle = self.entries.len() as u64 + 1;
                let key = hex::encode(Sha256::digest(
                    json!(["zweb.lease.v1", provider, id]).to_string(),
                ));
                let expected = json!({"orchardOnly":true,"pool":"ironwood","idempotencyKey":key,
                    "network":RAIL,"payTo":destination,"amount":plan.amount,"maxFee":p.max_fee,
                    "expiresAt":v["expiresAt"],"dcxNonce":nonce,"minHeight":tip,"confirmations":plan.confirmations,
                    "provider":provider,"invoice":id,"cycle":cycle,"cycles":cycles,"lease":plan});
                if cycle > *cycles
                    || !hash(nonce)
                    || !(HEIGHT..=i32::MAX as u64).contains(&tip)
                    || !(30..=900).contains(&(until - now))
                    || expected != *v
                    || self
                        .entries
                        .last()
                        .is_some_and(|e| e.settled.is_none() || e.until > now + plan.days * DAY / 5)
                {
                    return Err("changed, premature or exhausted renewal");
                }
                (id, destination, nonce, zats(total_limit)?)
            }
            Rule::Treasury {
                realm,
                vault,
                vault_fingerprint,
                group_key,
                policy_digest,
                daily_limit,
            } if purpose == SPEND => {
                let id = field(v, "id")?;
                let destination = field(v, "recipient")?;
                let height = v["expiryHeight"].as_u64().ok_or("missing height")?;
                let reason = field(v, "reason")?;
                let expected = json!({"profile":"zweb.vault.payment/1","id":id,"realm":realm,"vault":vault,
                    "vaultFingerprint":vault_fingerprint,"groupKey":group_key,"policyDigest":policy_digest,
                    "network":RAIL,"asset":"ZEC","threshold":p.approvers.threshold,"recipient":destination,
                    "amount":v["amount"],"maxFee":v["maxFee"],"reason":reason,"expiryHeight":height,"expiresAt":v["expiresAt"]});
                if !(HEIGHT..=i32::MAX as u64).contains(&height)
                    || until - now > DAY
                    || expected != *v
                    || reason.trim() != reason
                    || reason.is_empty()
                    || reason.chars().count() > 240
                    || reason.chars().any(|c| {
                        c.is_control()
                            || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}')
                    })
                {
                    return Err("invalid treasury package");
                }
                (id, destination, "", zats(daily_limit)?)
            }
            _ => return Err("wrong payment policy"),
        };
        if !identifier(id) || !receiver(destination) {
            return Err("invalid destination or identifier");
        }
        let mut remaining = limit;
        for e in &self.entries {
            if e.id == id || e.receiver == destination || (!nonce.is_empty() && e.nonce == nonce) {
                return Err("reused payment reference");
            }
            // Unconfirmed instructions never age out of the rolling treasury limit.
            if purpose == SPEND && e.settled.is_some_and(|t| now.saturating_sub(t) >= DAY) {
                continue;
            }
            remaining = remaining
                .checked_sub(e.amount + e.fee)
                .ok_or("insufficient budget")?;
        }
        if remaining < amount + fee {
            return Err("insufficient budget");
        }
        let earliest_end = match &p.rule {
            Rule::Lease { plan, .. } => {
                self.entries.last().map_or(now, |e| e.until.max(now)) + plan.days * DAY
            }
            Rule::Treasury { .. } => 0,
        };
        self.entries.push(Entry {
            id: id.into(),
            receiver: destination.into(),
            nonce: nonce.into(),
            amount,
            fee,
            reservation: self.event.clone(),
            transaction: None,
            settled: None,
            until: earliest_end,
        });
        Ok(())
    }

    // Only independent observers can report finality. They must first validate
    // the actual transaction and lease receipt, including canonical blocks.
    fn record(&mut self, v: &Value, now: u64) -> Result<()> {
        let tx = field(v, "transaction")?;
        let reservation = field(v, "reservation")?;
        let fee = zats(field(v, "fee")?)?;
        if !hash(tx)
            || self
                .entries
                .iter()
                .any(|e| e.transaction.as_deref() == Some(tx))
        {
            return Err("invalid or reused transaction");
        }
        let e = self
            .entries
            .iter_mut()
            .find(|e| e.reservation == reservation && e.settled.is_none())
            .ok_or("unknown reservation")?;
        let mut expected = json!({"reservation":reservation,"transaction":tx,"fee":v["fee"]});
        if let Rule::Lease { plan, .. } = &self.policy.rule {
            let until = v["serviceUntil"].as_u64().ok_or("missing lease end")?;
            // Late reconciliation may observe an expired lease. A shorter
            // period must never advance the schedule of the next payment.
            if until < e.until || until > now + 2 * plan.days * DAY {
                return Err("invalid service period");
            }
            expected["serviceUntil"] = json!(until);
            e.until = until;
        }
        if v != &expected || fee > e.fee {
            return Err("invalid payment evidence");
        }
        e.fee = fee;
        e.transaction = Some(tx.into());
        e.settled = Some(now);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{generate, public, sign, Authority};
    // Same shielded recipients and terms as scripts/renew-lease.test.ts.
    const ONE:&str="u1ddnjsdcpm36r6aq79n3s68shjweksnmwtdltrh046s8m6xcws9ygyawalxx8n6hg6vegk0wh8zjnafxgh6msppjsljvyt0ynece3lvm0";
    const TWO:&str="u1nztelxna9h7w0vtpd2xjhxt4lpu8s9cmdl8n8vcr7actf2ny45nd07cy8cyuhuvw3axcp545y0ktq9cezuzx84jyhex8dk4tdvwhu4dl";
    const PROVIDER: &str = "https://node.invalid";
    type Keys = [Authority; 4];
    fn setup() -> (Policy, Keys) {
        let keys: Keys = std::array::from_fn(|_| generate().unwrap());
        let group = |i| Quorum {
            keys: vec![public(&keys[i])],
            threshold: 1,
        };
        let plan = Plan {
            amount: "3000".into(),
            bytes: 50000,
            days: 1,
            pool: "ironwood".into(),
            confirmations: 10,
        };
        (
            Policy {
                network: "test".into(),
                audience: "wallet".into(),
                epoch: 1,
                assurance: Assurance::HybridConsentOnly,
                approvers: group(0),
                operators: group(1),
                observers: group(2),
                expires: 3 * DAY,
                max_fee: "15000".into(),
                rule: Rule::Lease {
                    provider: PROVIDER.into(),
                    plan,
                    cycles: 2,
                    total_limit: "36000".into(),
                },
            },
            keys,
        )
    }
    fn authorize(i: &Intent, k: &Keys) -> Approvals {
        let mut a = Approvals::default();
        match i.purpose.as_str() {
            SETTLE => a.observers.push(sign(&k[2], i).unwrap()),
            _ => {
                a.approvers.push(sign(&k[0], i).unwrap());
                if i.purpose != STOP {
                    a.operators.push(sign(&k[1], i).unwrap())
                }
                if i.purpose == SPEND {
                    a.approvers.push(sign(&k[3], i).unwrap())
                }
            }
        }
        a
    }
    fn lease(cycle: u64) -> Value {
        let id = format!("order-{cycle}");
        let key = hex::encode(Sha256::digest(
            json!(["zweb.lease.v1", PROVIDER, id]).to_string(),
        ));
        json!({"orchardOnly":true,"pool":"ironwood","idempotencyKey":key,"network":RAIL,
            "payTo":if cycle==1{ONE}else{TWO},"amount":"3000","maxFee":"15000",
            "expiresAt":format!("1970-01-0{cycle}T00:15:00.000Z"),"dcxNonce":format!("{cycle:064x}"),
            "minHeight":3800000,"confirmations":10,"provider":PROVIDER,"invoice":id,
            "cycle":cycle,"cycles":2,"lease":{"amount":"3000","bytes":50000,"days":1,"pool":"ironwood","confirmations":10}})
    }
    fn save(_: &str, _: &str, _: &[u8]) -> Result<()> {
        Ok(())
    }

    #[test]
    fn renewal_recovery_and_fenced_replay() -> Result<()> {
        let (p, k) = setup();
        let mut l = Ledger::new(p, 0)?;
        let old = l.snapshot()?;
        let pin = l.head()?;
        let first = l.prepare(ISSUE, lease(1), 0)?;
        let a = authorize(&first, &k);
        assert!(l.apply(&first, &a, 0, |_, _, _| Err("disk full")).is_err());
        let mut saved = vec![];
        let current = l.apply(&first, &a, 0, |previous, _, bytes| {
            assert_eq!(previous, pin);
            saved = bytes.to_vec();
            Ok(())
        })?;
        assert!(Ledger::restore(&old, &current).is_err());
        let mut l = Ledger::restore(&saved, &current)?;
        assert!(l.apply(&first, &a, 0, save).is_err());
        assert!(l.prepare(ISSUE, lease(2), DAY).is_err()); // no observer evidence
        let event=l.prepare(SETTLE,json!({"reservation":digest(&first)?,"transaction":"a".repeat(64),"fee":"14000","serviceUntil":DAY}),1)?;
        let mut truncated = event.body["payload"].clone();
        truncated["serviceUntil"] = json!(DAY - 1);
        assert!(l.prepare(SETTLE, truncated, 1).is_err());
        let mut wrong = authorize(&event, &k);
        wrong.observers[0] = sign(&k[0], &event)?;
        assert!(l.apply(&event, &wrong, 1, save).is_err());
        l.apply(&event, &authorize(&event, &k), 1, save)?;
        let mut early = lease(2);
        early["expiresAt"] = lease(1)["expiresAt"].clone();
        assert!(l.prepare(ISSUE, early, 2).is_err());
        for field in ["payTo", "dcxNonce", "invoice"] {
            let mut reused = lease(2);
            reused[field] = lease(1)[field].clone();
            assert!(l.prepare(ISSUE, reused, DAY).is_err())
        }
        let second = l.prepare(ISSUE, lease(2), DAY)?;
        l.apply(&second, &authorize(&second, &k), DAY, save)?;
        assert!(l.prepare(ISSUE, lease(3), DAY * 2).is_err());
        Ok(())
    }

    #[test]
    fn unsupported_rail_changed_terms_split_approval_and_revocation() -> Result<()> {
        let (mut p, k) = setup();
        p.assurance = Assurance::RequirePostQuantumRail;
        assert!(Ledger::new(p.clone(), 0).is_err());
        p.assurance = Assurance::HybridConsentOnly;
        let mut bad = p.clone();
        bad.operators = bad.approvers.clone();
        assert!(Ledger::new(bad, 0).is_err());
        let mut l = Ledger::new(p, 0)?;
        for (field, x) in [
            ("fee", json!(0)),
            ("maxFee", json!("15001")),
            ("amount", json!("03000")),
            ("payTo", json!("u1bad")),
            ("minHeight", json!(99)),
            ("pool", json!("future")),
            ("provider", json!("https://elsewhere.invalid")),
            ("orchardOnly", json!(false)),
            ("confirmations", json!(1)),
            ("expiresAt", json!("1970-01-01T00:16:00.000Z")),
        ] {
            let mut v = lease(1);
            v[field] = x;
            assert!(l.prepare(ISSUE, v, 0).is_err(), "accepted {field}")
        }
        let first = l.prepare(ISSUE, lease(1), 0)?;
        let mut approvals = authorize(&first, &k);
        let mut changed = first.clone();
        changed.body["payload"]["payTo"] = json!(TWO);
        assert!(l.apply(&changed, &approvals, 0, save).is_err());
        approvals.operators.clear();
        assert!(l.apply(&first, &approvals, 0, save).is_err());
        let stop = l.prepare(STOP, json!({}), 0)?;
        l.apply(&stop, &authorize(&stop, &k), 0, save)?;
        assert!(l.apply(&first, &authorize(&first, &k), 0, save).is_err());
        assert!(l.prepare(ISSUE, lease(1), 0).is_err());
        Ok(())
    }

    #[test]
    fn vault_threshold_and_rolling_fee_exposure_survive_unknown_broadcast() -> Result<()> {
        let (mut p, k) = setup();
        p.approvers.keys.push(public(&k[3]));
        p.approvers.threshold = 2;
        p.rule = Rule::Treasury {
            realm: "r".into(),
            vault: "v".into(),
            vault_fingerprint: "d".repeat(64),
            group_key: "a".repeat(64),
            policy_digest: format!("sha256:{}", "b".repeat(64)),
            daily_limit: "35999".into(),
        };
        let mut l = Ledger::new(p, 0)?;
        let mut v = json!({"profile":"zweb.vault.payment/1","id":"a","realm":"r","vault":"v",
            "vaultFingerprint":"d".repeat(64),"groupKey":"a".repeat(64),"policyDigest":format!("sha256:{}","b".repeat(64)),
            "network":RAIL,"asset":"ZEC","threshold":2,"recipient":ONE,"amount":"3000","maxFee":"15000",
            "reason":"service","expiryHeight":3800000,"expiresAt":"1970-01-01T01:00:00.000Z"});
        let first = l.prepare(SPEND, v.clone(), 0)?;
        let mut a = authorize(&first, &k);
        a.approvers[1] = a.approvers[0].clone();
        assert!(l.apply(&first, &a, 0, save).is_err());
        l.apply(&first, &authorize(&first, &k), 0, save)?;
        v["id"] = json!("b");
        v["recipient"] = json!(TWO);
        v["expiresAt"] = json!("1970-01-02T01:00:00.000Z");
        assert!(l.prepare(SPEND, v.clone(), DAY).is_err());
        let record = l.prepare(
            SETTLE,
            json!({"reservation":digest(&first)?,"transaction":"a".repeat(64),"fee":"15000"}),
            DAY,
        )?;
        l.apply(&record, &authorize(&record, &k), DAY, save)?;
        assert!(l.prepare(SPEND, v.clone(), DAY).is_err());
        v["expiresAt"] = json!("1970-01-03T01:00:00.000Z");
        let second = l.prepare(SPEND, v, DAY * 2)?;
        l.apply(&second, &authorize(&second, &k), DAY * 2, save)?;
        Ok(())
    }
}
