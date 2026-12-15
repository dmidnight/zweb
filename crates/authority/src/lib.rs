#![forbid(unsafe_code)]
use serde::{Deserialize, Serialize};
use serde_json::Value;
pub use zweb_signature::{Authority, PUBLIC_BYTES, SEED_BYTES, SIGNATURE_BYTES};
pub const INTENT_PROFILE: &str = "zweb.intent/2";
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
// keys lowercase hex full public keys. Intent profile zweb.intent/2, purpose surface.action,
// challenge and operation 64 lowercase hex each. Times unix seconds, max window 600s. epoch >=1.
// body object using only safe integer JSON. Caller supplies authoritative expected Intent.
use rand::{RngCore, rngs::OsRng};
use sha2::{Digest, Sha384};
use std::collections::HashSet;
use zeroize::Zeroizing;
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
/// The returned 32 bytes are private ML-DSA signing material.
pub fn seeds() -> Result<Zeroizing<[u8; SEED_BYTES]>> {
    let mut buffer = Zeroizing::new([0; SEED_BYTES]);
    OsRng
        .try_fill_bytes(buffer.as_mut())
        .map_err(|_| "entropy unavailable")?;
    Ok(buffer)
}
pub fn import(data: &[u8]) -> Result<Authority> {
    let seed = Zeroizing::new(data.try_into().map_err(|_| "invalid seed length")?);
    Authority::from_seed(seed).map_err(|_| "invalid signing seed")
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
        .sign(
            &intent.purpose,
            INTENT_PROFILE.as_bytes(),
            &canonical(intent)?,
        )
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
        if self.profile != INTENT_PROFILE
            || !label(&self.network)
            || !label(&self.audience)
            || self.purpose.len() > 64
            || !self
                .purpose
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_lowercase)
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
            || canonical(self)?.len() > zweb_signature::MAX_BODY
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
        let mut unique = HashSet::new();
        for k in &self.keys {
            if !exact_hex(k, 2 * PUBLIC_BYTES) || k.bytes().all(|b| b == b'0') || !unique.insert(k)
            {
                return Err("duplicate or invalid ML-DSA-65 key");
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
                || !exact_hex(&proof.signature, 2 * SIGNATURE_BYTES)
            {
                return Err("unauthorized or malformed proof");
            }
            zweb_signature::verify(
                &hex::decode(&proof.key).map_err(|_| "key encoding")?,
                &expected.purpose,
                INTENT_PROFILE.as_bytes(),
                &body,
                &hex::decode(&proof.signature).map_err(|_| "signature encoding")?,
            )
            .map_err(|_| "invalid ML-DSA-65 signature")?;
        }
        Ok(())
    }
}
#[cfg(test)]
pub fn sample(purpose: &str, body: Value) -> Intent {
    Intent {
        profile: INTENT_PROFILE.into(),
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
    fn only_ml_dsa65_material_and_current_intents_are_accepted() {
        assert_eq!(seeds().unwrap().len(), 32);
        assert!(import(&[9; 64]).is_err());
        assert!(import(&[0; 32]).is_err());
        let key = import(&[9; 32]).unwrap();
        let mut quorum = Quorum {
            keys: vec![public(&key)],
            threshold: 1,
        };
        let mut intent = sample("wallet.request", serde_json::json!({}));
        let proof = sign(&key, &intent).unwrap();
        assert_eq!(proof.key.len(), 3904);
        assert_eq!(proof.signature.len(), 6618);
        let proofs = std::slice::from_ref(&proof);
        quorum.verify(&intent, proofs, 100).unwrap();
        assert!(
            sample("1.request", serde_json::json!({}))
                .validate(100)
                .is_err()
        );
        intent.profile = "zweb.intent/1".into();
        assert!(sign(&key, &intent).is_err());
        assert!(quorum.verify(&intent, proofs, 100).is_err());
        quorum.keys[0].insert_str(0, &"bb".repeat(32));
        assert!(quorum.validate().is_err());
        quorum.keys[0] = "00".repeat(PUBLIC_BYTES);
        assert!(quorum.validate().is_err());
    }
    #[test]
    fn each_surface_requires_threshold_and_exact_authority() {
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
            for offset in [0, 2 * SIGNATURE_BYTES - 1] {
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
            bad.keys[0] = q.keys[1].clone();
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
#[cfg(feature = "payments")]
pub mod payments;
pub mod storage;
pub mod wallet;
