#![forbid(unsafe_code)]
use serde::{Deserialize, Serialize};
use serde_json::Value;
pub use zweb_hybrid_signature::Authority;
pub type Result<T> = std::result::Result<T, &'static str>;
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    pub profile: String,
    pub network: String,
    pub audience: String,
    pub purpose: String,
    pub epoch: u64,
    pub operation: String,
    pub challenge: String,
    pub issued: u64,
    pub expires: u64,
    pub body: Value,
}
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    pub key: String,
    pub signature: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Quorum {
    pub keys: Vec<String>,
    pub threshold: usize,
}
// keys lowercase hex full public keys. Intent profile zweb.intent/1, purpose surface.action,
// challenge and operation 64 lowercase hex each. Times unix seconds, max window 600s. epoch >=1.
// body object using only safe integer JSON. Caller supplies authoritative expected Intent.
use rand::{RngCore, rngs::OsRng};
use sha2::{Digest, Sha384};
use std::collections::HashSet;
use zeroize::Zeroizing;
use zweb_hybrid_signature as hybrid;
const MAX_SAFE: u64 = (1 << 53) - 1;
pub const MAX_WIRE: usize = 32 * 1024 * 1024;

// No floating-point, implicit defaults or alternate JSON spellings in signed files.
// Sort by UTF-8 bytes independently of serde_json's preserve_order feature.
fn normalize(value: &mut Value, depth: usize) -> Result<()> {
    if depth > 64 {
        return Err("excessive nesting");
    }
    match value {
        Value::Object(fields) => {
            fields.sort_keys();
            for v in fields.values_mut() {
                normalize(v, depth + 1)?
            }
        }
        Value::Array(items) => {
            for v in items {
                normalize(v, depth + 1)?
            }
        }
        Value::Number(n) if !n.as_i64().is_some_and(|i| i.unsigned_abs() <= MAX_SAFE) => {
            return Err("expected safe integer");
        }
        _ => {}
    }
    Ok(())
}
pub fn canonical(value: &impl Serialize) -> Result<Vec<u8>> {
    let mut v = serde_json::to_value(value).map_err(|_| "encoding failed")?;
    normalize(&mut v, 0)?;
    let bytes = serde_json::to_vec(&v).map_err(|_| "encoding failed")?;
    if bytes.len() > MAX_WIRE {
        return Err("document too large");
    }
    Ok(bytes)
}
pub fn decode<T: serde::de::DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T> {
    if bytes.len() > MAX_WIRE {
        return Err("document too large");
    }
    let v = serde_json::from_slice(bytes).map_err(|_| "invalid document")?;
    if canonical(&v)? != bytes {
        return Err("noncanonical document");
    }
    Ok(v)
}
pub fn digest(value: &impl Serialize) -> Result<String> {
    Ok(hex::encode(Sha384::digest(canonical(value)?)))
}
pub fn seeds() -> Result<Zeroizing<[u8; 64]>> {
    let mut buffer = Zeroizing::new([0; 64]);
    for half in buffer.chunks_exact_mut(32) {
        OsRng
            .try_fill_bytes(half)
            .map_err(|_| "entropy unavailable")?
    }
    Ok(buffer)
}
pub fn import(data: &[u8]) -> Result<Authority> {
    if data.len() != 64 {
        return Err("invalid seed length");
    }
    Authority::from_seeds(
        Zeroizing::new(data[..32].try_into().unwrap()),
        Zeroizing::new(data[32..].try_into().unwrap()),
    )
    .map_err(|_| "invalid seeds")
}
pub fn generate() -> Result<Authority> {
    import(seeds()?.as_ref())
}
pub fn public(key: &Authority) -> String {
    hex::encode(key.public())
}
pub fn sign(key: &Authority, intent: &Intent) -> Result<Proof> {
    intent.validate(intent.issued)?;
    let sig = key
        .sign(&intent.purpose, b"zweb.intent/1", &canonical(intent)?)
        .map_err(|_| "signing failed")?;
    Ok(Proof {
        key: public(key),
        signature: hex::encode(sig),
    })
}
fn exact_hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
}
impl Intent {
    pub fn validate(&self, now: u64) -> Result<()> {
        let label =
            |s: &str| (1..=256).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_graphic());
        if self.profile != "zweb.intent/1"
            || !label(&self.network)
            || !label(&self.audience)
            || self.purpose.len() > 64
            || !self.purpose.contains('.')
            || !self.purpose.split('.').all(|p| {
                !p.is_empty()
                    && p.bytes()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
            })
            || !exact_hex(&self.operation, 64)
            || !exact_hex(&self.challenge, 64)
            || self.epoch == 0
            || self.issued > now
            || now >= self.expires
            || self.expires - self.issued > 600
            || !self.body.is_object()
            || canonical(self)?.len() > hybrid::MAX_BODY
        {
            return Err("invalid or expired intent");
        }
        Ok(())
    }
}
impl Quorum {
    pub fn validate(&self) -> Result<()> {
        if self.threshold == 0 || self.keys.len() > 16 || self.threshold > self.keys.len() {
            return Err("invalid threshold");
        }
        let mut classical = HashSet::new();
        let mut lattice = HashSet::new();
        for k in &self.keys {
            if !exact_hex(k, 2 * hybrid::PUBLIC_BYTES)
                || !classical.insert(&k[..64])
                || !lattice.insert(&k[64..])
                || k[64..].bytes().all(|b| b == b'0')
                || ed25519_dalek::VerifyingKey::try_from(
                    hex::decode(&k[..64])
                        .map_err(|_| "key encoding")?
                        .as_slice(),
                )
                .map_or(true, |p| p.is_weak())
            {
                return Err("duplicate or invalid key component");
            }
        }
        Ok(())
    }
    pub fn verify(&self, expected: &Intent, proofs: &[Proof], now: u64) -> Result<()> {
        self.validate()?;
        expected.validate(now)?;
        if proofs.len() < self.threshold || proofs.len() > self.keys.len() {
            return Err("unsatisfied threshold");
        }
        let body = canonical(expected)?;
        let mut used = HashSet::new();
        for proof in proofs {
            if !self.keys.contains(&proof.key)
                || !used.insert(&proof.key)
                || !exact_hex(&proof.signature, 2 * hybrid::SIGNATURE_BYTES)
            {
                return Err("unauthorized or malformed proof");
            }
            hybrid::verify(
                &hex::decode(&proof.key).map_err(|_| "key encoding")?,
                &expected.purpose,
                b"zweb.intent/1",
                &body,
                &hex::decode(&proof.signature).map_err(|_| "signature encoding")?,
            )
            .map_err(|_| "invalid hybrid signature")?;
        }
        Ok(())
    }
}
#[cfg(test)]
pub fn sample(purpose: &str, body: Value) -> Intent {
    Intent {
        profile: "zweb.intent/1".into(),
        network: "test".into(),
        audience: "service".into(),
        epoch: 1,
        issued: 100,
        expires: 200,
        challenge: "aa".repeat(32),
        operation: "bb".repeat(32),
        purpose: purpose.into(),
        body,
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_wire() {
        assert!(decode::<Value>(br#"{"x":1,"x":1}"#).is_err());
        assert!(canonical(&1.5).is_err());
        assert!(canonical(&(MAX_SAFE + 1)).is_err());
        assert_eq!(
            canonical(&serde_json::json!({"z":true,"a":["a"]})).unwrap(),
            br#"{"a":["a"],"z":true}"#
        );
    }
    #[test]
    fn each_surface_needs_both_signatures_and_exact_authority() {
        let a = generate().unwrap();
        let b = generate().unwrap();
        let q = Quorum {
            keys: vec![public(&a), public(&b)],
            threshold: 2,
        };
        for name in [
            "wallet",
            "identity",
            "governance",
            "distribution",
            "credentials",
            "storage",
            "discovery",
            "agents",
            "payments",
        ] {
            let i = sample(&format!("{name}.test"), serde_json::json!({}));
            let ps = [sign(&a, &i).unwrap(), sign(&b, &i).unwrap()];
            q.verify(&i, &ps, 100).unwrap();
            assert!(q.verify(&i, &ps, 200).is_err());
            assert!(q.verify(&i, &[ps[0].clone(), ps[0].clone()], 100).is_err());
            for offset in [0, 128] {
                let mut bad = ps.clone();
                let c = if bad[0].signature.as_bytes()[offset] == b'0' {
                    "1"
                } else {
                    "0"
                };
                bad[0].signature.replace_range(offset..offset + 1, c);
                assert!(q.verify(&i, &bad, 100).is_err());
            }
            let mut stale = i.clone();
            stale.epoch += 1;
            assert!(q.verify(&stale, &ps, 100).is_err());
            let mut bad = i.clone();
            bad.profile.push('2');
            assert!(q.verify(&bad, &ps, 100).is_err());
            let mut bad = q.clone();
            bad.keys[0].replace_range(..64, &q.keys[1][..64]);
            assert!(bad.validate().is_err());
        }
    }
}
pub mod agents;
pub mod credentials;
pub mod discovery;
pub mod distribution;
pub mod governance;
pub mod identity;
pub mod payments;
pub mod storage;
pub mod wallet;
