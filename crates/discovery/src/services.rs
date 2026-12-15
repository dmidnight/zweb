//! The public DID locator is signed separately from the wallet's private
//! policy. Never accept or forward a roster, device grant or policy event.
use crate::cache::{MAX_PACKET, compatible};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::Write,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};
use zweb_authority::canonical;

const PROFILE: &str = "zweb.wallet.services/1";
const MAX_LIFETIME: u64 = 30 * 24 * 60 * 60 * 1000;
pub const MAX_LOCAL: usize = 256;
pub const MAX_LOCAL_BYTES: usize = 16 * 1024 * 1024;

pub fn provider_key(did: &str) -> [u8; 32] {
    Sha256::new()
        .chain_update(PROFILE)
        .chain_update([0])
        .chain_update(did)
        .finalize()
        .into()
}

fn exact(value: &Value, keys: &[&str]) -> Result<(), String> {
    if value
        .as_object()
        .is_none_or(|m| m.len() != keys.len() || keys.iter().any(|k| !m.contains_key(*k)))
    {
        return Err("Unexpected locator fields".into());
    }
    Ok(())
}

fn digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex.bytes().any(|b| b != b'0')
            && hex
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    })
}

pub fn valid_origin(s: &str) -> bool {
    s.len() <= 2048
        && s.is_ascii()
        && url::Url::parse(s).is_ok_and(|u| {
            u.origin().ascii_serialization() == s
                && u.port() != Some(0)
                && (u.scheme() == "https"
                    || (u.scheme() == "http" && u.host_str() == Some("localhost")))
                && match u.host() {
                    Some(url::Host::Domain(name)) => {
                        name.len() <= 253
                            && name.split('.').all(|label| {
                                (1..=63).contains(&label.len())
                                    && !label.starts_with('-')
                                    && !label.ends_with('-')
                                    && label
                                        .bytes()
                                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                            })
                    }
                    Some(url::Host::Ipv4(_) | url::Host::Ipv6(_)) => true,
                    None => false,
                }
        })
}

/// An empty list is valid, including a signed withdrawal.
pub fn check_services(services: &Value) -> Result<(), String> {
    let services = services
        .as_array()
        .filter(|s| s.len() <= 8)
        .ok_or("Invalid service count")?;
    let mut origins = BTreeSet::new();
    let mut pins = BTreeSet::new();
    for service in services {
        exact(service, &["origin", "pin"])?;
        let origin = service["origin"].as_str().ok_or("Missing origin")?;
        let pin = service["pin"].as_str().ok_or("Missing pin")?;
        if !valid_origin(origin) || !digest(pin) || !origins.insert(origin) || !pins.insert(pin) {
            return Err("Invalid or repeated storage origin or pin".into());
        }
    }
    Ok(())
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn body(p: &Value) -> &Value {
    &p["descriptor"]["body"]
}

fn fresh(p: &Value, time: u64) -> bool {
    body(p)["expires"]
        .as_u64()
        .is_some_and(|e| time < e && e <= time + MAX_LIFETIME)
}

// Expired checkpoints still constrain successors and remain useful evidence.
fn authenticate(p: &Value, time: u64) -> Result<usize, String> {
    exact(p, &["bundle", "descriptor"])?;
    exact(&p["descriptor"], &["body", "signature"])?;
    let b = body(p);
    exact(
        b,
        &[
            "profile", "did", "head", "version", "previous", "services", "expires",
        ],
    )?;
    let version = b["version"]
        .as_u64()
        .filter(|n| *n > 0)
        .ok_or("Invalid service version")?;
    let expires = b["expires"].as_u64().ok_or("Invalid expiry")?;
    if b["profile"] != PROFILE
        || b["did"] != p["bundle"]["did"]
        || expires == 0
        || expires > time + MAX_LIFETIME
        || (version == 1 && !b["previous"].is_null())
        || (version > 1 && !b["previous"].as_str().is_some_and(digest))
    {
        return Err("Invalid service descriptor".into());
    }
    check_services(&b["services"])?;
    let len = canonical(p)?.len();
    if len > MAX_PACKET {
        return Err("Service publication too large".into());
    }
    let state = web5_identity::verify(&p["bundle"])?;
    let key = state["keys"]
        .as_array()
        .and_then(|v| v.last())
        .and_then(Value::as_str)
        .ok_or("Missing controller")?;
    let sig = p["descriptor"]["signature"]
        .as_str()
        .ok_or("Missing signature")?;
    if b["head"] != state["head"] || !web5_identity::verify_signature(key, &canonical(b)?, sig) {
        return Err("Invalid service authorization".into());
    }
    Ok(len)
}

pub fn verify(p: &Value) -> Result<(), String> {
    let time = now();
    if !fresh(p, time) {
        return Err("stale".into());
    }
    authenticate(p, time).map(|_| ())
}

fn events(bundle: &Value) -> &[Value] {
    bundle["events"].as_array().expect("verified event history")
}

fn rank(p: &Value) -> (usize, u64) {
    (
        events(&p["bundle"]).len(),
        body(p)["version"].as_u64().expect("verified version"),
    )
}

// Compare authenticated checkpoints, never the providers that supplied them.
fn transition(new: &Value, old: &Value) -> Result<(), String> {
    if !compatible(&new["bundle"], &old["bundle"]) {
        return Err("conflicted".into());
    }
    let (epoch, version) = rank(new);
    let (old_epoch, old_version) = rank(old);
    if epoch > old_epoch {
        return if version == 1 {
            Ok(())
        } else {
            Err("stale".into())
        };
    }
    if epoch < old_epoch || version < old_version || version > old_version + 1 {
        return Err("stale".into());
    }
    if version == old_version {
        return if new["descriptor"] == old["descriptor"] {
            Ok(())
        } else {
            Err("conflicted".into())
        };
    }
    let expected = format!(
        "sha256:{:x}",
        Sha256::digest(canonical(&old["descriptor"])?)
    );
    if body(new)["previous"] != expected {
        return Err("conflicted".into());
    }
    Ok(())
}

/// Require a current, authenticated successor of a possibly expired checkpoint.
pub fn extends(new: &Value, prior: &Value) -> Result<(), String> {
    verify(new)?;
    authenticate(prior, now())?;
    transition(new, prior)
}

type Publications = BTreeMap<String, Value>;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Source {
    Direct,
    VerifiedSnapshot,
}

pub(crate) struct Directory {
    dir: PathBuf,
    max: usize,
    local: Publications,
    copies: Publications,
    conflicts: BTreeSet<String>,
}

fn io(error: std::io::Error) -> String {
    format!("Service directory: {error}")
}

impl Directory {
    pub(crate) fn open(dir: PathBuf, max: usize) -> Result<Self, String> {
        let dir = dir.join("service-replicas");
        fs::create_dir_all(&dir).map_err(io)?;
        let mut this = Self {
            dir,
            max,
            local: Publications::new(),
            copies: Publications::new(),
            conflicts: BTreeSet::new(),
        };
        let time = now();
        for entry in fs::read_dir(&this.dir).map_err(io)? {
            let file = entry.map_err(io)?;
            if file.path().extension().is_none_or(|e| e != "json") {
                continue;
            }
            if !file.file_type().map_err(io)?.is_file()
                || file.metadata().map_err(io)?.len() > (2 * MAX_PACKET + 3) as u64
            {
                return Err("Invalid service replica file".into());
            }
            let rows: Vec<Value> = zweb_authority::decode(&fs::read(file.path()).map_err(io)?)?;
            if !(1..=2).contains(&rows.len()) {
                return Err("Invalid service replica".into());
            }
            for p in &rows {
                authenticate(p, time)?;
                if this.path(body(p)["did"].as_str().unwrap()) != file.path() {
                    return Err("Invalid service replica identifier".into());
                }
            }
            let did = body(&rows[0])["did"].as_str().unwrap().to_owned();
            if rows.len() == 2 {
                if transition(&rows[1], &rows[0]).err().as_deref() != Some("conflicted") {
                    return Err("Invalid service fork evidence".into());
                }
                this.conflicts.insert(did);
            } else if max > 0 {
                if this.copies.len() >= max {
                    return Err("Stored service replicas exceed ZWEB_MAX_REPLICAS".into());
                }
                this.copies.insert(did, rows.into_iter().next().unwrap());
            }
        }
        Ok(this)
    }

    fn path(&self, did: &str) -> PathBuf {
        self.dir
            .join(format!("{:x}.json", Sha256::digest(did.as_bytes())))
    }

    fn persist(&self, did: &str, records: &[&Value]) -> Result<(), String> {
        let path = self.path(did);
        let staged = path.with_extension("pending");
        let mut file = File::create(&staged).map_err(io)?;
        file.write_all(&canonical(&records)?).map_err(io)?;
        file.sync_all().map_err(io)?;
        fs::rename(staged, path).map_err(io)?;
        File::open(&self.dir).and_then(|d| d.sync_all()).map_err(io)
    }

    pub(crate) fn sync(&mut self, publications: Vec<Value>, source: Source) -> Result<(), String> {
        if publications.len() > MAX_LOCAL {
            return Err("Too many service publications".into());
        }
        let mut total = 0;
        let mut next = Publications::new();
        let mut seen = BTreeSet::new();
        let time = now();
        for p in publications {
            let did = body(&p)["did"]
                .as_str()
                .ok_or("Missing service DID")?
                .to_owned();
            if !seen.insert(did.clone()) {
                return Err("Duplicate service publication".into());
            }
            if self.conflicts.contains(&did) {
                if source == Source::Direct {
                    return Err("conflicted".into());
                }
                continue;
            }
            if !fresh(&p, time) {
                // A row can expire between a DB read and swarm refresh.
                if source == Source::VerifiedSnapshot {
                    continue;
                }
                return Err("stale".into());
            }
            let prior = self.prior(&did);
            total += if prior == Some(&p) {
                canonical(&p)?.len()
            } else {
                authenticate(&p, time)?
            };
            if total > MAX_LOCAL_BYTES {
                return Err("Oversized service publication set".into());
            }
            if let Some(old) = prior
                && let Err(error) = transition(&p, old)
            {
                if source == Source::Direct {
                    return Err(error);
                }
                if error == "conflicted" {
                    let old = old.clone();
                    self.quarantine(&did, &old, &p)?;
                    continue;
                }
                // A validated snapshot can coalesce local commits. It
                // cannot bridge missing links to a remote checkpoint,
                // replace a newer replica, or undo a local advance.
                if self.copies.contains_key(&did) {
                    continue;
                }
                if rank(&p) <= rank(old) {
                    next.insert(did, old.clone());
                    continue;
                }
            }
            next.insert(did, p);
        }
        for did in next.keys().filter(|did| self.copies.contains_key(*did)) {
            fs::remove_file(self.path(did)).map_err(io)?;
        }
        self.copies.retain(|did, _| !next.contains_key(did));
        self.local = next;
        Ok(())
    }

    fn quarantine(&mut self, did: &str, old: &Value, new: &Value) -> Result<(), String> {
        self.conflicts.insert(did.to_owned());
        self.copies.remove(did);
        self.persist(did, &[old, new])
    }

    fn prior(&self, did: &str) -> Option<&Value> {
        self.local.get(did).or_else(|| self.copies.get(did))
    }

    pub(crate) fn get(&self, did: &str) -> Option<&Value> {
        self.prior(did)
            .filter(|p| !self.conflicts.contains(did) && fresh(p, now()))
    }

    pub(crate) fn dids(&self) -> impl Iterator<Item = String> + '_ {
        self.local
            .keys()
            .chain(self.copies.keys())
            .filter(|did| self.get(did).is_some())
            .cloned()
    }

    pub(crate) fn replicas(&self) -> impl Iterator<Item = String> + '_ {
        self.copies.keys().cloned()
    }

    pub(crate) fn select(
        &mut self,
        did: &str,
        candidates: Vec<Value>,
        known_solo: Option<&Value>,
    ) -> Result<Value, String> {
        if self.conflicts.contains(did) {
            return Err("conflicted".into());
        }
        let time = now();
        let prior = self.prior(did);
        let mut rows = Vec::new();
        if let Some(old) = prior {
            rows.push(old.clone());
        }
        // Identical responses are common on a healthy mesh. Reuse a verified
        // checkpoint and verify a distinct publication only once per lookup.
        for p in candidates {
            if body(&p)["did"] == did
                && fresh(&p, time)
                && !rows.contains(&p)
                && authenticate(&p, time).is_ok()
            {
                rows.push(p);
            }
        }
        rows.sort_by_key(rank);
        let latest = rows.last().ok_or("unavailable")?;
        if let Some(solo) = known_solo {
            if !compatible(&latest["bundle"], solo) {
                return Err("conflicted".into());
            }
            if rank(latest).0 < events(solo).len() {
                return Err("stale".into());
            }
        }
        let capacity = self.copies.len() + self.conflicts.len() < self.max;
        for pair in rows.windows(2) {
            let old = &pair[0];
            let new = &pair[1];
            // A retired controller cannot veto its precommitted successor by
            // equivocating about services in its own obsolete epoch. Still
            // reject forks in the controller history itself.
            if rank(new).0 < rank(latest).0 && compatible(&old["bundle"], &new["bundle"]) {
                continue;
            }
            match transition(new, old) {
                Ok(()) => (),
                Err(e) if e == "conflicted" => {
                    if prior.is_some() || capacity {
                        self.quarantine(did, old, new)?;
                    }
                    return Err(e);
                }
                Err(e) if prior.is_some_and(|p| rank(old) >= rank(p)) => return Err(e),
                Err(_) => (),
            }
        }
        if !fresh(latest, now()) {
            return Err("stale".into());
        }
        if prior != Some(latest) && (capacity || self.copies.contains_key(did)) {
            self.persist(did, &[latest])?;
            // Replication is opt-in. If a replica learns a newer location or
            // signed withdrawal, don't keep serving an older local snapshot.
            self.local.remove(did);
            self.copies.insert(did.to_owned(), latest.clone());
        }
        Ok(latest.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
    use ml_dsa::{MlDsa65, Seed, Signature, Signer, SigningKey};
    use serde_json::json;

    fn signed(seed: u8, old: Option<&Value>, expires: u64) -> Value {
        let bundle = web5_identity::create(
            &[seed; 32],
            &web5_identity::public(&[seed + 1; 32]).unwrap(),
        )
        .unwrap();
        sign_for(&bundle, seed, old, expires)
    }

    fn sign_for(bundle: &Value, seed: u8, old: Option<&Value>, expires: u64) -> Value {
        let state = web5_identity::verify(bundle).unwrap();
        let version = old.map_or(1, |p| rank(p).1 + 1);
        let previous = old.map(|p| {
            format!(
                "sha256:{:x}",
                Sha256::digest(canonical(&p["descriptor"]).unwrap())
            )
        });
        let body = json!({
            "profile":PROFILE, "did":state["did"], "head":state["head"],
            "version":version, "previous":previous, "services":[], "expires":expires
        });
        let key = SigningKey::<MlDsa65>::from_seed(&Seed::from([seed; 32]));
        let signature: Signature<MlDsa65> = key.try_sign(&canonical(&body).unwrap()).unwrap();
        json!({"bundle":bundle, "descriptor":{"body":body, "signature":B64.encode(signature.encode())}})
    }

    #[test]
    fn superseded_signatures_cannot_restore_an_endpoint_or_block_a_rotation() {
        let expiry = now() + 60_000;
        let old = signed(1, None, expiry);
        let obsolete_fork = signed(1, None, expiry + 1);
        let did = body(&old)["did"].as_str().unwrap();
        assert_ne!(provider_key(did), crate::provider_key(did));
        let rotated = web5_identity::rotate(
            &old["bundle"],
            &[2; 32],
            &web5_identity::public(&[3; 32]).unwrap(),
        )
        .unwrap();
        let current = sign_for(&rotated, 2, None, expiry);
        let root = tempfile::tempdir().unwrap();
        let mut dir = Directory::open(root.path().into(), 1).unwrap();
        dir.sync(vec![old.clone()], Source::Direct).unwrap();
        assert_eq!(
            dir.select(did, vec![old.clone()], Some(&rotated))
                .unwrap_err(),
            "stale"
        );
        let result = dir.select(did, vec![obsolete_fork, current.clone()], Some(&rotated));
        assert_eq!(result.unwrap(), current);
        dir.sync(vec![old.clone()], Source::VerifiedSnapshot)
            .unwrap();
        assert_eq!(dir.get(did), Some(&current));
        let mut reopened = Directory::open(root.path().into(), 1).unwrap();
        assert_eq!(
            reopened.select(did, vec![old.clone()], None).unwrap(),
            current
        );
    }

    #[test]
    fn origins_and_pins_are_unique_and_canonical() {
        let pin = format!("sha256:{}", "ab".repeat(32));
        let good = json!({"origin":"https://dwn.example", "pin":pin});
        check_services(&json!([good])).unwrap();
        check_services(&json!([])).unwrap();
        assert!(valid_origin("http://localhost:8080"));
        assert!(valid_origin("https://[::1]:8443"));
        for bad in [
            "https://",
            "http://dwn.example",
            "http://localhost:0",
            "https://dwn.example/",
            "https://dwn.example:443",
            "https://a@dwn.example",
            "https://dwn.example#other",
            "https://a..b",
            "https://-bad.example",
            "https://dwn.example?query",
        ] {
            assert!(!valid_origin(bad), "{bad}");
        }
        for bad in [
            json!([good, {"origin":"https://other.example", "pin":pin}]),
            json!([good, {"origin":"https://dwn.example", "pin":format!("sha256:{}", "bc".repeat(32))}]),
            json!([{"origin":"https://dwn.example", "pin":format!("sha256:{}", "00".repeat(32))}]),
            json!([{"origin":"https://dwn.example", "pin":pin, "private":true}]),
        ] {
            assert!(check_services(&bad).is_err());
        }
    }

    #[test]
    fn expired_signed_checkpoint_still_constrains_withdrawal() {
        let old = signed(1, None, now() - 1);
        let current = signed(1, Some(&old), now() + 60_000);
        let other = signed(1, None, now() + 30_000);
        assert!(verify(&old).is_err());
        extends(&current, &old).unwrap();
        assert!(extends(&current, &other).is_err());
        assert!(verify(&signed(1, None, now() + MAX_LIFETIME + 60_000)).is_err());

        let root = tempfile::tempdir().unwrap();
        let mut dir = Directory::open(root.path().into(), 1).unwrap();
        let did = body(&old)["did"].as_str().unwrap();
        dir.persist(did, &[&old]).unwrap();
        dir = Directory::open(root.path().into(), 1).unwrap();
        assert_eq!(dir.get(did), None);
        assert_eq!(dir.dids().count(), 0);
        assert_eq!(dir.select(did, vec![], None).unwrap_err(), "stale");
        assert_eq!(
            dir.select(did, vec![current.clone()], None).unwrap(),
            current
        );
        let reopened = Directory::open(root.path().into(), 1).unwrap();
        assert_eq!(reopened.get(did), Some(&current));
    }

    #[test]
    fn verified_snapshots_coalesce_local_commits_without_bypassing_replica_checkpoints() {
        let expiry = now() + 60_000;
        let first = signed(1, None, expiry);
        let second = signed(1, Some(&first), expiry);
        let third = signed(1, Some(&second), expiry);
        let separate = signed(3, None, expiry);
        let did = body(&first)["did"].as_str().unwrap();
        let root = tempfile::tempdir().unwrap();
        let mut dir = Directory::open(root.path().into(), 1).unwrap();
        dir.select(did, vec![first.clone()], None).unwrap();
        assert_eq!(
            dir.select(did, vec![third.clone()], None).unwrap_err(),
            "stale"
        );
        dir.sync(vec![third.clone(), separate], Source::VerifiedSnapshot)
            .unwrap();
        assert_eq!(dir.get(did), Some(&first));
        assert_eq!(dir.dids().count(), 2);
        dir.sync(vec![first.clone()], Source::VerifiedSnapshot)
            .unwrap();
        assert_eq!(dir.replicas().count(), 0);
        assert!(dir.sync(vec![third.clone()], Source::Direct).is_err());
        dir.sync(vec![third.clone()], Source::VerifiedSnapshot)
            .unwrap();
        dir.sync(vec![first.clone()], Source::VerifiedSnapshot)
            .unwrap();
        assert_eq!(dir.get(did), Some(&third));
        let mut tampered = third.clone();
        tampered["descriptor"]["body"]["version"] = json!(8);
        assert!(dir.sync(vec![tampered], Source::VerifiedSnapshot).is_err());
        assert_eq!(dir.get(did), Some(&third));
        dir.sync(vec![], Source::VerifiedSnapshot).unwrap();
        assert_eq!(dir.get(did), None);
        let reopened = Directory::open(root.path().into(), 1).unwrap();
        assert_eq!(reopened.get(did), None);
    }
}
