//! Offline update verification. Authenticate both the root file digest and the
//! latest returned head outside the update channel and the rollback domain.
//! Local disk alone cannot distinguish power loss from a full snapshot restore.
//! Stages one non-executable artifact. This does not grant launch approval.
use crate::{Intent, Proof, Quorum, Result};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256, Sha384};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::Write,
    path::Path,
};

pub const MAX_META: usize = 16 * 1024 * 1024;
pub const MAX_ARTIFACT: usize = 512 * 1024 * 1024;
const MAX_COUNTER: u64 = (1 << 53) - 1;

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
fn sha384(bytes: &[u8]) -> String {
    hex::encode(Sha384::digest(bytes))
}
fn valid_hex(value: &str, size: usize) -> bool {
    value.len() == size
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn label(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
        && !matches!(value, "." | "..")
}
fn valid_path(name: &str) -> bool {
    name.len() <= 512 && name.split('/').all(label)
}

/// The trusted installer selects the platform, architecture, logical artifact
/// path, ordered qualification plan, release authorities and minimum counter.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Root {
    profile: String,
    network: String,
    platform: String,
    arch: String,
    artifact: String,
    epoch: u64,
    minimum: u64,
    checks: Vec<String>,
    signers: Quorum,
}

pub struct Trust {
    root: Root,
    pin: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileHash {
    sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    name: String,
    digest: FileHash,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Toolchain {
    bun: String,
    cargo: String,
    rustc: String,
    platform: String,
    arch: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Manifest {
    profile: String,
    commit: String,
    dirty: bool,
    build: Toolchain,
    inputs: Vec<Entry>,
    output: Vec<Entry>,
    inventory: Entry,
    image_id: String,
    report: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "camelCase")]
struct Inventory {
    bom_format: String,
    spec_version: String,
    version: u32,
    components: Vec<serde::de::IgnoredAny>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    commit: String,
    dirty: bool,
    digest: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Check {
    name: String,
    exit: i32,
    log_digest: String,
    duration_ms: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Lock {
    name: String,
    sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Report {
    source: Source,
    release: bool,
    started: String,
    platform: String,
    bun: String,
    locks: Vec<Lock>,
    checks: Vec<Check>,
    passed: bool,
}

/// Raw bytes from scripts/attest.ts and scripts/release-check.ts. Signatures
/// bind the exact files, even where the existing provenance uses SHA-256.
pub struct Bundle<'a> {
    pub manifest: &'a [u8],
    pub sbom: &'a [u8],
    pub report: &'a [u8],
    pub artifact: &'a [u8],
}

#[derive(Deserialize, Serialize, Debug, Clone, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub root: String,
    pub counter: u64,
    pub artifact: String,
    pub head: String,
}

impl Trust {
    pub fn pinned(root_bytes: &[u8], pin: &str) -> Result<Self> {
        if root_bytes.len() > MAX_META || sha384(root_bytes) != pin {
            return Err("untrusted update root");
        }
        let root: Root = serde_json::from_slice(root_bytes).map_err(|_| "malformed update root")?;
        let checks: BTreeSet<_> = root.checks.iter().map(String::as_str).collect();
        if root.profile != "zweb.update-root/1"
            || !label(&root.network)
            || !label(&root.platform)
            || !label(&root.arch)
            || !valid_path(&root.artifact)
            || !(1..=MAX_COUNTER).contains(&root.epoch)
            || !(1..=MAX_COUNTER).contains(&root.minimum)
            || checks.len() != root.checks.len()
            || !checks.iter().all(|s| label(s))
            || ![
                "suite",
                "image",
                "runtime",
                "wallet",
                "hybrid-signature",
                "hybrid-kem",
                "authority-build",
                "authority-suite",
                "candidate-profiles",
                "hybrid-wallet",
                "hybrid-payments",
                "hybrid-dwn",
            ]
            .iter()
            .all(|s| checks.contains(s))
            || root.checks.last().map(String::as_str) != Some("manifest")
        {
            return Err("unsupported update policy");
        }
        root.signers.validate()?;
        Ok(Self {
            root,
            pin: pin.to_owned(),
        })
    }

    fn evidence(&self, bundle: &Bundle<'_>, counter: u64) -> Result<serde_json::Value> {
        let root = &self.root;
        if !(root.minimum..=MAX_COUNTER).contains(&counter)
            || [bundle.manifest, bundle.sbom, bundle.report]
                .iter()
                .any(|b| b.is_empty() || b.len() > MAX_META)
            || !(1..=MAX_ARTIFACT).contains(&bundle.artifact.len())
        {
            return Err("update outside bounds");
        }
        let m: Manifest =
            serde_json::from_slice(bundle.manifest).map_err(|_| "malformed manifest")?;
        let q: Report =
            serde_json::from_slice(bundle.report).map_err(|_| "malformed qualification")?;
        let inventory: Inventory =
            serde_json::from_slice(bundle.sbom).map_err(|_| "malformed inventory")?;
        if m.profile != "web5.build-evidence/2"
            || inventory.bom_format != "CycloneDX"
            || inventory.spec_version != "1.5"
            || inventory.version != 1
            || inventory.components.is_empty()
            || m.dirty
            || q.source.dirty
            || !q.release
            || !q.passed
            || !valid_hex(&m.commit, 40)
            || q.source.commit != m.commit
            || !valid_hex(&q.source.digest, 64)
            || m.build.platform != root.platform
            || q.platform != root.platform
            || m.build.arch != root.arch
            || m.build.bun.is_empty()
            || q.bun != m.build.bun
            || q.started.is_empty()
            || !m.build.cargo.starts_with("cargo ")
            || !m.build.rustc.starts_with("rustc ")
            || !m
                .image_id
                .strip_prefix("sha256:")
                .is_some_and(|s| valid_hex(s, 64))
            || m.inventory.name != "sbom.cdx.json"
            || m.inventory.digest.sha256 != sha256(bundle.sbom)
            || m.report != sha256(bundle.report)
        {
            return Err("unexpected release provenance");
        }
        // Reconstruct the exact unsigned candidate hashed before the report
        // field was appended. A report for another snapshot must not qualify.
        let suffix = format!(",\n  \"report\": \"{}\"\n}}\n", m.report);
        let prefix = bundle
            .manifest
            .strip_suffix(suffix.as_bytes())
            .ok_or("unexpected manifest encoding")?;
        let snapshot = sha256(&[prefix, b"\n}\n"].concat());
        let commitment = sha256(format!("Candidate SHA256 {snapshot}\n").as_bytes());
        if !q.checks.iter().map(|c| &c.name).eq(root.checks.iter())
            || q.checks.iter().any(|c| {
                c.exit != 0 || c.duration_ms > MAX_COUNTER || !valid_hex(&c.log_digest, 64)
            })
            || !q.checks.last().is_some_and(|c| c.log_digest == commitment)
        {
            return Err("qualification mismatch");
        }
        let mut seen = BTreeSet::new();
        for entry in m.inputs.iter().chain(&m.output) {
            if !valid_path(&entry.name)
                || !seen.insert(&entry.name)
                || !valid_hex(&entry.digest.sha256, 64)
            {
                return Err("invalid manifest entry");
            }
        }
        let inputs: BTreeMap<_, _> = m
            .inputs
            .iter()
            .map(|entry| (&entry.name, &entry.digest.sha256))
            .collect();
        let mut locks = BTreeSet::new();
        if !q.locks.iter().all(|lock| {
            locks.insert(lock.name.as_str())
                && inputs.get(&lock.name).copied() == Some(&lock.sha256)
        }) || !locks.contains("backend/Cargo.lock")
            || !locks.contains("bun.lock")
        {
            return Err("qualification dependency mismatch");
        }
        let artifact_sha256 = sha256(bundle.artifact);
        if !m
            .output
            .iter()
            .any(|e| e.name == root.artifact && e.digest.sha256 == artifact_sha256)
        {
            return Err("wrong artifact");
        }
        Ok(
            json!({"profile":"zweb.update/1","root":self.pin,"counter":counter,
            "platform":root.platform,"arch":root.arch,"artifact":root.artifact,
            "commit":m.commit,"source":q.source.digest,"image":m.image_id,
            "manifestSha384":sha384(bundle.manifest),"sbomSha384":sha384(bundle.sbom),
            "reportSha384":sha384(bundle.report),"artifactSha384":sha384(bundle.artifact)}),
        )
    }

    pub fn prepare(&self, bundle: &Bundle<'_>, counter: u64, now: u64) -> Result<Intent> {
        self.issue("distribution.update", self.evidence(bundle, counter)?, now)
    }

    fn issue(&self, purpose: &str, body: serde_json::Value, now: u64) -> Result<Intent> {
        let mut challenge = [0u8; 32];
        OsRng
            .try_fill_bytes(&mut challenge)
            .map_err(|_| "entropy unavailable")?;
        let intent = Intent {
            profile: "zweb.intent/1".into(),
            network: self.root.network.clone(),
            audience: format!("update.{}", self.pin),
            purpose: purpose.into(),
            epoch: self.root.epoch,
            operation: sha256(&crate::canonical(&body)?),
            challenge: hex::encode(challenge),
            issued: now,
            expires: now.checked_add(600).ok_or("time overflow")?,
            body,
        };
        intent.validate(now)?;
        Ok(intent)
    }

    /// Create a fresh state inside a trusted, writable parent. Never called as
    /// fallback for missing data. Record the returned head independently.
    pub fn bootstrap(&self, path: &Path) -> Result<Receipt> {
        let mut dir = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            dir.mode(0o700);
        }
        dir.create(path)
            .map_err(|_| "expected a new update state directory")?;
        let receipt = self.checkpoint(self.root.minimum - 1, "")?;
        persist(path, &receipt)?;
        Ok(receipt)
    }

    /// A verified update never executes code. The staged filename is the
    /// artifact's SHA-384. An installer must recheck that hash before execution.
    pub fn verify_and_stage(
        &self,
        path: &Path,
        external_head: &str,
        bundle: &Bundle<'_>,
        intent: &Intent,
        proofs: &[Proof],
        now: u64,
    ) -> Result<Receipt> {
        if intent.purpose != "distribution.update"
            || intent.network != self.root.network
            || intent.epoch != self.root.epoch
            || intent.audience != format!("update.{}", self.pin)
        {
            return Err("wrong update domain");
        }
        self.root.signers.verify(intent, proofs, now)?;
        let counter = intent.body["counter"]
            .as_u64()
            .ok_or("missing update counter")?;
        let body = self.evidence(bundle, counter)?;
        if intent.body != body || intent.operation != sha256(&crate::canonical(&body)?) {
            return Err("invalid release binding");
        }
        let artifact = body["artifactSha384"]
            .as_str()
            .ok_or("missing hash")?
            .to_string();
        let _lock = self.check_and_lock(path, external_head, counter)?;
        let receipt = self.checkpoint(counter, &artifact)?;
        atomic_write(path, &artifact, bundle.artifact)?;
        persist(path, &receipt)?;
        Ok(receipt)
    }

    fn check_and_lock(&self, path: &Path, external_head: &str, counter: u64) -> Result<File> {
        let metadata = fs::symlink_metadata(path).map_err(|_| "update state unavailable")?;
        if !metadata.is_dir() {
            return Err("untrusted state directory");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o077 != 0 {
                return Err("untrusted state permissions");
            }
        }
        let lock = File::options()
            .create(true)
            .append(true)
            .open(path.join("lock"))
            .map_err(|_| "update lock")?;
        lock.try_lock().map_err(|_| "update already in progress")?;
        let bytes = bounded_file(&path.join("head.json"), 4096)?;
        let old: Receipt = serde_json::from_slice(&bytes).map_err(|_| "unreadable checkpoint")?;
        if old.root != self.pin
            || old.head != external_head
            || old.counter >= counter
            || old != self.checkpoint(old.counter, &old.artifact)?
        {
            return Err("stale, conflicting or restored checkpoint");
        }
        Ok(lock)
    }

    fn rollover(&self, next: &Trust) -> Result<serde_json::Value> {
        let current = &self.root;
        let candidate = &next.root;
        if candidate.epoch != current.epoch + 1
            || candidate.network != current.network
            || candidate.artifact != current.artifact
            || candidate.platform != current.platform
            || candidate.arch != current.arch
            || candidate.minimum <= current.minimum
            || current.signers.keys.iter().any(|old| {
                candidate
                    .signers
                    .keys
                    .iter()
                    .any(|key| key[..64] == old[..64] || key[64..] == old[64..])
            })
        {
            return Err("incompatible successor");
        }
        Ok(
            json!({"profile":"zweb.update-transition/1","old":self.pin,"new":next.pin,
            "epoch":candidate.epoch,"minimum":candidate.minimum}),
        )
    }

    pub fn prepare_rotation(&self, next: &Trust, now: u64) -> Result<Intent> {
        self.issue("distribution.rotate", self.rollover(next)?, now)
    }

    /// Only a dual authorization over the same rollover can change a pin.
    /// The new release floor must strictly exceed this installation's counter.
    /// Store both returned root and head independently before the next update.
    pub fn rotate(
        &self,
        path: &Path,
        external_head: &str,
        next: &Trust,
        intent: &Intent,
        proofs: &[Proof],
        now: u64,
    ) -> Result<Receipt> {
        let body = self.rollover(next)?;
        if intent.purpose != "distribution.rotate"
            || intent.network != self.root.network
            || intent.epoch != self.root.epoch
            || intent.audience != format!("update.{}", self.pin)
            || intent.body != body
            || intent.operation != sha256(&crate::canonical(&body)?)
        {
            return Err("wrong rollover binding");
        }
        if proofs.len() > 32 {
            return Err("too many proofs");
        }
        let (old, new): (Vec<_>, Vec<_>) = proofs
            .iter()
            .cloned()
            .partition(|p| self.root.signers.keys.contains(&p.key));
        self.root.signers.verify(intent, &old, now)?;
        next.root.signers.verify(intent, &new, now)?;
        let _lock = self.check_and_lock(path, external_head, next.root.minimum)?;
        let receipt = next.checkpoint(next.root.minimum - 1, "")?;
        persist(path, &receipt)?;
        Ok(receipt)
    }

    fn checkpoint(&self, counter: u64, artifact: &str) -> Result<Receipt> {
        let head = if counter == self.root.minimum - 1 && artifact.is_empty() {
            self.pin.clone()
        } else {
            if counter < self.root.minimum || !valid_hex(artifact, 96) {
                return Err("invalid checkpoint");
            }
            sha384(
                format!(
                    "zweb.update-head/1\0{}\0{}\0{}",
                    self.pin, counter, artifact
                )
                .as_bytes(),
            )
        };
        Ok(Receipt {
            root: self.pin.clone(),
            counter,
            artifact: artifact.to_string(),
            head,
        })
    }
}

fn atomic_write(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(dir).map_err(|_| "cannot stage update")?;
    file.write_all(bytes)
        .and_then(|_| file.as_file().sync_all())
        .map_err(|_| "update write failed")?;
    file.persist(dir.join(name))
        .map_err(|_| "cannot publish update")?;
    #[cfg(unix)]
    File::open(dir)
        .and_then(|f| f.sync_all())
        .map_err(|_| "directory sync failed")?;
    Ok(())
}
fn persist(path: &Path, receipt: &Receipt) -> Result<()> {
    atomic_write(
        path,
        "head.json",
        &serde_json::to_vec(receipt).map_err(|_| "cannot encode receipt")?,
    )
}
pub fn bounded_file(path: &Path, limit: usize) -> Result<Vec<u8>> {
    use std::io::Read;
    if !fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && m.len() <= limit as u64) {
        return Err("expected bounded regular file");
    }
    let file = File::open(path).map_err(|_| "cannot open update input")?;
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        return Err("expected a regular file");
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read update input")?;
    if bytes.len() > limit {
        return Err("update input too large");
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{generate, public, sign};
    use serde_json::Value;

    const PLAN: [&str; 13] = [
        "suite",
        "image",
        "runtime",
        "wallet",
        "hybrid-signature",
        "hybrid-kem",
        "authority-build",
        "authority-suite",
        "candidate-profiles",
        "hybrid-wallet",
        "hybrid-payments",
        "hybrid-dwn",
        "manifest",
    ];
    const ARTIFACT: &[u8] = b"an immutable artifact";
    const SBOM: &[u8] =
        br#"{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[{"type":"library","name":"test","version":"1"}]}"#;

    fn evidence() -> (Vec<u8>, Vec<u8>) {
        let lock = "22".repeat(32);
        let commit = "33".repeat(20);
        let entries = |name: &str, hash: &str| json!({"name":name,"digest":{"sha256":hash}});
        let m = json!({"profile":"web5.build-evidence/2","commit":commit,"dirty":false,
            "build":{"platform":"darwin","arch":"arm64","cargo":"cargo 1.96","rustc":"rustc 1.96","bun":"1.4.5"},
            "output":[entries("backend/target/release/web5",&sha256(ARTIFACT))],
            "inputs":[entries("backend/Cargo.lock",&lock),entries("bun.lock",&lock)],
            "inventory":entries("sbom.cdx.json",&sha256(SBOM)),"imageId":format!("sha256:{}","44".repeat(32))});
        let candidate = serde_json::to_string_pretty(&m).unwrap() + "\n";
        let log = sha256(format!("Candidate SHA256 {}\n", sha256(candidate.as_bytes())).as_bytes());
        let q = json!({"source":{"commit":commit,"dirty":false,"digest":"11".repeat(32)},
            "release":true,"passed":true,"started":"2026-12-15","platform":"darwin","bun":"1.4.5",
            "locks":[{"name":"bun.lock","sha256":lock},{"name":"backend/Cargo.lock","sha256":lock}],
            "checks":PLAN.iter().map(|c|json!({"name":c,"exit":0,"durationMs":5,"logDigest":log})).collect::<Vec<_>>()});
        let report = serde_json::to_vec(&q).unwrap();
        let manifest = format!(
            "{},\n  \"report\": \"{}\"\n}}\n",
            candidate.strip_suffix("\n}\n").unwrap(),
            sha256(&report)
        );
        (manifest.into_bytes(), report)
    }
    #[test]
    fn verify_pinned_provenance_replay_after_restart_and_restore() {
        let signer = generate().unwrap();
        let witness = generate().unwrap();
        let root=serde_json::to_vec(&json!({"profile":"zweb.update-root/1","network":"pilot","epoch":1,"minimum":5,
            "platform":"darwin","arch":"arm64","artifact":"backend/target/release/web5","checks":PLAN,
            "signers":{"keys":[public(&signer),public(&witness)],"threshold":2}})).unwrap();
        let pin = sha384(&root);
        assert!(Trust::pinned(&root, &"0".repeat(96)).is_err());
        let trust = Trust::pinned(&root, &pin).unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("state");
        let old = trust.bootstrap(&dir).unwrap();
        assert!(trust.bootstrap(&dir).is_err());
        let (manifest, report) = evidence();
        let bundle = Bundle {
            manifest: &manifest,
            sbom: SBOM,
            report: &report,
            artifact: ARTIFACT,
        };
        assert!(trust.prepare(&bundle, 4, 100).is_err());
        let intent = trust.prepare(&bundle, 5, 100).unwrap();
        let proofs = [
            sign(&signer, &intent).unwrap(),
            sign(&witness, &intent).unwrap(),
        ];
        let attempt = |b: &Bundle, ps: &[Proof], now| {
            trust.verify_and_stage(&dir, &old.head, b, &intent, ps, now)
        };
        assert!(attempt(&bundle, &proofs[..1], 110).is_err());
        assert!(attempt(&bundle, &proofs, 700).is_err());
        assert!(
            attempt(
                &Bundle {
                    artifact: b"other",
                    ..bundle
                },
                &proofs,
                110
            )
            .is_err()
        );
        assert!(
            attempt(
                &Bundle {
                    sbom: b"other",
                    ..bundle
                },
                &proofs,
                110
            )
            .is_err()
        );
        assert!(
            attempt(
                &Bundle {
                    report: b"{}",
                    ..bundle
                },
                &proofs,
                110
            )
            .is_err()
        );
        for offset in [0, 128] {
            let mut bad = proofs.clone();
            let c = if bad[0].signature.as_bytes()[offset] == b'0' {
                "1"
            } else {
                "0"
            };
            bad[0].signature.replace_range(offset..offset + 1, c);
            assert!(attempt(&bundle, &bad, 110).is_err());
        }
        let mut other = intent.clone();
        other.body["counter"] = json!(6);
        assert!(
            trust
                .verify_and_stage(&dir, &old.head, &bundle, &other, &proofs, 110)
                .is_err()
        );
        let mut tampered: Value = serde_json::from_slice(&manifest).unwrap();
        tampered["build"]["arch"] = json!("x64");
        assert!(
            attempt(
                &Bundle {
                    manifest: &serde_json::to_vec(&tampered).unwrap(),
                    ..bundle
                },
                &proofs,
                110
            )
            .is_err()
        );
        // Preserve valid outer checksums while removing required evidence.
        for mutate in ["incomplete", "dirty", "failed", "mismatched"] {
            let mut q: Value = serde_json::from_slice(&report).unwrap();
            match mutate {
                "incomplete" => {
                    q["checks"].as_array_mut().unwrap().remove(0);
                }
                "dirty" => q["source"]["dirty"] = json!(true),
                "failed" => q["checks"][1]["exit"] = json!(1),
                _ => q["checks"][PLAN.len() - 1]["logDigest"] = json!("00".repeat(32)),
            }
            let bad = serde_json::to_vec(&q).unwrap();
            let changed = String::from_utf8(manifest.clone())
                .unwrap()
                .replace(&sha256(&report), &sha256(&bad));
            assert!(
                trust
                    .prepare(
                        &Bundle {
                            manifest: changed.as_bytes(),
                            report: &bad,
                            ..bundle
                        },
                        5,
                        100
                    )
                    .is_err()
            );
        }
        let receipt = attempt(&bundle, &proofs, 110).unwrap();
        assert_eq!(fs::read(dir.join(&receipt.artifact)).unwrap(), ARTIFACT);
        assert_eq!(receipt.counter, 5);
        let restarted = Trust::pinned(&root, &pin).unwrap();
        assert!(
            restarted
                .verify_and_stage(&dir, &receipt.head, &bundle, &intent, &proofs, 110)
                .is_err()
        );
        let next = trust.prepare(&bundle, 6, 120).unwrap();
        let fresh = [
            sign(&signer, &next).unwrap(),
            sign(&witness, &next).unwrap(),
        ];
        persist(&dir, &old).unwrap();
        assert!(
            restarted
                .verify_and_stage(&dir, &receipt.head, &bundle, &next, &fresh, 125)
                .is_err()
        );
        let mut forged = receipt.clone();
        forged.counter -= 1;
        persist(&dir, &forged).unwrap();
        assert!(
            restarted
                .verify_and_stage(&dir, &receipt.head, &bundle, &next, &fresh, 125)
                .is_err()
        );
        persist(&dir, &receipt).unwrap();
        assert_eq!(
            restarted
                .verify_and_stage(&dir, &receipt.head, &bundle, &next, &fresh, 125)
                .unwrap()
                .counter,
            6
        );
    }
    #[test]
    fn rollover_requires_disjoint_old_and_new_approval_and_preserves_floor() {
        let old_key = generate().unwrap();
        let new_key = generate().unwrap();
        let root = |epoch: u64, minimum: u64, key: &crate::Authority| {
            let bytes=serde_json::to_vec(&json!({"profile":"zweb.update-root/1","network":"pilot","epoch":epoch,"minimum":minimum,
                "platform":"darwin","arch":"arm64","artifact":"backend/target/release/web5","checks":PLAN,
                "signers":{"keys":[public(key)],"threshold":1}})).unwrap();
            Trust::pinned(&bytes, &sha384(&bytes)).unwrap()
        };
        let old = root(1, 3, &old_key);
        let next = root(2, 6, &new_key);
        for unsafe_root in [
            root(3, 6, &new_key),
            root(2, 6, &old_key),
            root(2, 2, &new_key),
        ] {
            assert!(old.prepare_rotation(&unsafe_root, 100).is_err());
        }
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("state");
        let prior = old.bootstrap(&dir).unwrap();
        let intent = old.prepare_rotation(&next, 100).unwrap();
        let proofs = [
            sign(&old_key, &intent).unwrap(),
            sign(&new_key, &intent).unwrap(),
        ];
        let apply = |p: &[Proof]| old.rotate(&dir, &prior.head, &next, &intent, p, 101);
        assert!(apply(&proofs[..1]).is_err());
        assert!(apply(&proofs[1..]).is_err());
        assert_eq!(apply(&proofs).unwrap().counter, 5);
        assert!(apply(&proofs).is_err());
        let (manifest, report) = evidence();
        let bundle = Bundle {
            manifest: &manifest,
            sbom: SBOM,
            report: &report,
            artifact: ARTIFACT,
        };
        let bad = old.prepare(&bundle, 7, 110).unwrap();
        assert!(
            old.verify_and_stage(
                &dir,
                &prior.head,
                &bundle,
                &bad,
                &[sign(&old_key, &bad).unwrap()],
                110
            )
            .is_err()
        );
        let good = next.prepare(&bundle, 7, 110).unwrap();
        assert_eq!(
            next.verify_and_stage(
                &dir,
                &next.pin,
                &bundle,
                &good,
                &[sign(&new_key, &good).unwrap()],
                110
            )
            .unwrap()
            .counter,
            7
        );
    }
}
