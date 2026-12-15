//! A relay serves only authenticated event histories. Compare signed event bodies
//! rather than signature bytes: a second signature is not a different branch.
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::Write,
    path::PathBuf,
};

type Histories = BTreeMap<String, Value>;
pub(crate) const MAX_PACKET: usize = 1024 * 1024;
const MAX_FILE: usize = 2 * MAX_PACKET;

pub(crate) struct Cache {
    dir: PathBuf,
    max: usize,
    local: Histories,
    copies: Histories,
    conflicts: BTreeSet<String>,
}

fn events(bundle: &Value) -> &[Value] {
    bundle["events"].as_array().expect("verified events")
}

pub(crate) fn compatible(a: &Value, b: &Value) -> bool {
    events(a)
        .iter()
        .zip(events(b))
        .all(|(l, r)| l["raw"] == r["raw"])
}

fn pinned(bundle: &Value, head: &str) -> bool {
    events(bundle).iter().any(|e| {
        let body: Value = serde_json::from_str(e["raw"].as_str().unwrap()).unwrap();
        body["d"] == head
    })
}

fn io(e: std::io::Error) -> String {
    format!("Replica storage: {e}")
}

impl Cache {
    pub(crate) fn open(dir: PathBuf, max: usize) -> Result<Self, String> {
        let dir = dir.join("solo-replicas");
        fs::create_dir_all(&dir).map_err(io)?;
        let mut this = Self {
            dir,
            max,
            local: Histories::new(),
            copies: Histories::new(),
            conflicts: BTreeSet::new(),
        };
        for file in fs::read_dir(&this.dir).map_err(io)? {
            let file = file.map_err(io)?;
            if file.path().extension().is_none_or(|e| e != "json") {
                continue;
            }
            if !file.file_type().map_err(io)?.is_file()
                || file.metadata().map_err(io)?.len() > MAX_FILE as u64
            {
                return Err("Invalid replica file".into());
            }
            let mut rows: Vec<Value> = serde_json::from_slice(&fs::read(file.path()).map_err(io)?)
                .map_err(|_| "Invalid replica file")?;
            if !(1..=2).contains(&rows.len()) {
                return Err("Invalid replica file".into());
            }
            for row in &rows {
                web5_identity::verify(row)?;
                if this.path(row["did"].as_str().unwrap()) != file.path() {
                    return Err("Replica identifier mismatch".into());
                }
            }
            let did = rows[0]["did"].as_str().unwrap().to_owned();
            if rows.len() == 2 {
                if compatible(&rows[0], &rows[1]) {
                    return Err("Invalid fork evidence".into());
                }
                this.conflicts.insert(did);
            } else if max > 0
                && !file
                    .path()
                    .with_extension("owned")
                    .try_exists()
                    .map_err(io)?
            {
                // Ownership supersedes a replica even after a crash between
                // writing the ownership marker and deleting the old copy.
                if this.copies.len() >= max {
                    return Err("Stored replicas exceed ZWEB_MAX_REPLICAS; review before lowering the limit".into());
                }
                this.copies.insert(did, rows.pop().unwrap());
            }
        }
        Ok(this)
    }

    // Only called with a verified solo DID. Hex filenames avoid collisions
    // between case-sensitive identifiers on case-insensitive filesystems.
    fn path(&self, did: &str) -> PathBuf {
        use sha2::{Digest, Sha256};
        self.dir
            .join(format!("{:x}.json", Sha256::digest(did.as_bytes())))
    }

    fn persist(&self, did: &str, rows: &[&Value]) -> Result<(), String> {
        let path = self.path(did);
        let temp = path.with_extension("pending");
        let mut out = File::create(&temp).map_err(io)?;
        let data = serde_json::to_vec(rows).map_err(|_| "Replica encoding failure")?;
        out.write_all(&data).map_err(io)?;
        out.sync_all().map_err(io)?;
        fs::rename(temp, path).map_err(io)?;
        File::open(&self.dir)
            .and_then(|dir| dir.sync_all())
            .map_err(io)
    }

    fn quarantine(&mut self, did: &str, a: &Value, b: &Value) -> Result<(), String> {
        if self.get(did).is_some() || self.copies.len() + self.conflicts.len() < self.max {
            self.conflicts.insert(did.to_owned());
            self.copies.remove(did);
            self.persist(did, &[a, b])?;
        }
        Err("conflicted".into())
    }

    pub(crate) fn sync(&mut self, bundles: Vec<Value>) -> Result<(), String> {
        let mut updated = Histories::new();
        for bundle in bundles {
            let did = bundle["did"]
                .as_str()
                .ok_or("Missing published DID")?
                .to_owned();
            if self.conflicts.contains(&did) {
                continue;
            }
            if self.local.get(&did) != Some(&bundle) {
                web5_identity::verify(&bundle)?;
            }
            if let Some(prior) = self.get(&did) {
                if !compatible(prior, &bundle) {
                    let prior = prior.clone();
                    self.quarantine(&did, &prior, &bundle)?;
                } else if events(prior).len() > events(&bundle).len() {
                    return Err("stale".into());
                }
            }
            if updated.insert(did, bundle).is_some() {
                return Err("Duplicate publication".into());
            }
        }
        // Once this node is the publishing wallet, the wallet is the only
        // source for this DID. Do not resurrect old replicas after withdrawal.
        for did in updated.keys().filter(|d| !self.local.contains_key(*d)) {
            let path = self.path(did);
            // A late result, or a later lookup after restarting, must not
            // re-enroll a withdrawn wallet publication in the public cache.
            let marker = path.with_extension("owned");
            if !marker.try_exists().map_err(io)? {
                File::create_new(marker)
                    .and_then(|file| file.sync_all())
                    .and_then(|_| File::open(&self.dir)?.sync_all())
                    .map_err(io)?;
            }
            if path.try_exists().map_err(io)? {
                fs::remove_file(path).map_err(io)?;
            }
        }
        self.copies.retain(|did, _| !updated.contains_key(did));
        self.local = updated;
        Ok(())
    }

    pub(crate) fn get(&self, did: &str) -> Option<&Value> {
        if self.conflicts.contains(did) {
            return None;
        }
        self.local.get(did).or_else(|| self.copies.get(did))
    }
    pub(crate) fn dids(&self) -> Vec<String> {
        self.local
            .keys()
            .chain(self.copies.keys())
            .filter(|d| !self.conflicts.contains(*d))
            .cloned()
            .collect()
    }
    pub(crate) fn replicas(&self) -> Vec<String> {
        self.copies.keys().cloned().collect()
    }

    // Public directory entries contain a separately verified solo log. Use the
    // longest compatible history without turning an expiring directory entry
    // into an independent replica or counting it as a network response.
    pub(crate) fn serving<'a>(
        &'a self,
        did: &str,
        public: Option<&'a Value>,
    ) -> Result<Option<&'a Value>, String> {
        if self.conflicts.contains(did) {
            return Err("conflicted".into());
        }
        match (self.get(did), public) {
            (Some(solo), Some(log)) if !compatible(solo, log) => Err("conflicted".into()),
            (Some(solo), Some(log)) if events(solo).len() > events(log).len() => Ok(Some(solo)),
            (solo, log) => Ok(log.or(solo)),
        }
    }

    pub(crate) fn select(
        &mut self,
        did: &str,
        candidates: Vec<Value>,
        pin: Option<String>,
        replicate: bool,
        public: Option<&Value>,
    ) -> Result<Value, String> {
        let mut best = self.serving(did, public)?.cloned();
        let mut versions = Vec::new();
        for candidate in candidates {
            if candidate["did"] != did || web5_identity::verify(&candidate).is_err() {
                continue;
            }
            versions.push(events(&candidate).len());
            if let Some(prior) = &best {
                if !compatible(prior, &candidate) {
                    self.quarantine(did, prior, &candidate)?;
                }
                if events(prior).len() >= events(&candidate).len() {
                    continue;
                }
            }
            best = Some(candidate);
        }
        let bundle = best.ok_or("unavailable")?;
        if pin.is_some_and(|p| !pinned(&bundle, &p)) {
            return Err("stale".into());
        }
        if replicate
            && public != Some(&bundle)
            && !self.local.contains_key(did)
            && (self.copies.contains_key(did)
                || self.copies.len() + self.conflicts.len() < self.max)
            && self.copies.get(did) != Some(&bundle)
            && !self
                .path(did)
                .with_extension("owned")
                .try_exists()
                .map_err(io)?
        {
            self.persist(did, &[&bundle])?;
            self.copies.insert(did.into(), bundle.clone());
        }
        let version = events(&bundle).len();
        // All candidates have been verified and checked for compatible prefixes.
        // A reply with a shorter prefix is not evidence of hosting this head.
        let matches = versions.iter().filter(|&&v| v == version).count();
        let event: Value =
            serde_json::from_str(events(&bundle)[version - 1]["raw"].as_str().unwrap()).unwrap();
        Ok(
            json!({"bundle":bundle,"providers":versions.len(),"headProviders":matches,"head":event["d"],"version":version,"status":"self-certified","freshness":"unknown"}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn temp() -> PathBuf {
        std::env::temp_dir().join(format!("zweb-replicas-{}", libp2p::PeerId::random()))
    }

    fn fixture() -> (String, Value, Value) {
        let second: Value =
            serde_json::from_str(include_str!("../../identity/fixtures/solo.json")).unwrap();
        let mut first = second.clone();
        first["events"].as_array_mut().unwrap().pop();
        (first["did"].as_str().unwrap().into(), first, second)
    }

    #[test]
    fn full_solo_history_fits_transport_and_fork_storage() {
        // Use the maximum-width rotation at every position to bound the
        // encoded size. These repeated events are for sizing only.
        let (did, mut history, second) = fixture();
        let inception = did.strip_prefix(web5_identity::PREFIX).unwrap();
        let raw = web5_identity::rotation(
            inception,
            web5_identity::MAX_EVENTS - 1,
            inception,
            &web5_identity::public(&[2; 32]).unwrap(),
            &web5_identity::public(&[3; 32]).unwrap(),
        );
        let row = json!({"raw":raw,"sig":second["events"][1]["sig"]});
        history["events"] = Value::Array(vec![row; web5_identity::MAX_EVENTS]);
        // Include the largest possible CBOR text-string header.
        assert!(history.to_string().len() + 9 <= MAX_PACKET);
        assert!(serde_json::to_vec(&[&history, &history]).unwrap().len() <= MAX_FILE);
    }

    #[test]
    fn restart_pin_and_withdrawal() {
        let dir = temp();
        let (did, first, second) = fixture();
        let mut cache = Cache::open(dir.clone(), 1).unwrap();
        let pin = web5_identity::verify(&second).unwrap()["head"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(
            cache
                .select(&did, vec![first.clone()], Some(pin.clone()), true, None)
                .unwrap_err(),
            "stale"
        );
        assert!(cache.get(&did).is_none());
        let result = cache
            .select(
                &did,
                vec![Value::Null, second.clone(), first.clone()],
                Some(pin),
                true,
                None,
            )
            .unwrap();
        assert_eq!(result["providers"], 2);
        assert_eq!(result["version"], 2);
        assert_eq!(result["headProviders"], 1);
        let mut cache = Cache::open(dir.clone(), 1).unwrap();
        let answer = cache.select(&did, vec![first], None, true, None).unwrap();
        assert_eq!(answer["bundle"], second);
        assert_eq!(answer["providers"], 1);
        assert_eq!(answer["headProviders"], 0);
        cache.sync(vec![second.clone()]).unwrap();
        assert!(cache.replicas().is_empty());
        assert!(cache.sync(vec![Value::Null]).is_err());
        assert_eq!(cache.get(&did), Some(&second));
        cache.sync(vec![]).unwrap();
        assert!(cache.dids().is_empty());
        let mut cache = Cache::open(dir.clone(), 1).unwrap();
        cache.select(&did, vec![second], None, true, None).unwrap();
        assert!(cache.dids().is_empty());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn public_history_is_local_and_cannot_supersede_a_newer_or_forked_solo_log() {
        let dir = tempfile::tempdir().unwrap();
        let mut cache = Cache::open(dir.path().into(), 1).unwrap();
        let (did, first, second) = fixture();
        let answer = cache
            .select(&did, vec![first.clone()], None, true, Some(&second))
            .unwrap();
        assert_eq!(answer["bundle"], second);
        assert_eq!(answer["providers"], 1);
        assert_eq!(answer["headProviders"], 0);
        assert!(cache.replicas().is_empty());
        assert!(cache.serving(&did, None).unwrap().is_none());

        cache.sync(vec![second.clone()]).unwrap();
        assert_eq!(cache.serving(&did, Some(&first)).unwrap(), Some(&second));
        let next = web5_identity::public(&[4; 32]).unwrap();
        let fork = web5_identity::rotate(&first, &[2; 32], &next).unwrap();
        assert_eq!(cache.serving(&did, Some(&fork)).unwrap_err(), "conflicted");
    }

    #[test]
    fn ownership_marker_blocks_resurrection_after_interrupted_transfer() {
        let dir = temp();
        let (did, first, second) = fixture();
        let mut cache = Cache::open(dir.clone(), 1).unwrap();
        cache.select(&did, vec![first], None, true, None).unwrap();
        File::create(cache.path(&did).with_extension("owned")).unwrap();
        let mut cache = Cache::open(dir.clone(), 1).unwrap();
        assert!(cache.dids().is_empty());
        cache
            .select(&did, vec![second.clone()], None, true, None)
            .unwrap();
        assert!(cache.dids().is_empty());
        cache.sync(vec![second]).unwrap();
        assert_eq!(cache.dids(), vec![did]);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn conflicting_successors_remain_quarantined() {
        let dir = temp();
        let (did, first, second) = fixture();
        let mut cache = Cache::open(dir.clone(), 1).unwrap();
        let next = web5_identity::public(&[4; 32]).unwrap();
        let fork = web5_identity::rotate(&first, &[2; 32], &next).unwrap();
        cache.sync(vec![second.clone()]).unwrap();
        assert_eq!(
            cache
                .select(&did, vec![fork], None, false, None)
                .unwrap_err(),
            "conflicted"
        );
        assert!(cache.get(&did).is_none());
        let mut cache = Cache::open(dir.clone(), 1).unwrap();
        cache.sync(vec![second.clone()]).unwrap();
        assert!(cache.dids().is_empty());
        assert_eq!(
            cache
                .select(&did, vec![second], None, true, None)
                .unwrap_err(),
            "conflicted"
        );
        fs::remove_dir_all(dir).unwrap();
    }
}
