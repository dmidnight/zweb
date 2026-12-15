pub use crate::storage::Store;
use axum::http::{HeaderMap, HeaderName, HeaderValue};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ml_dsa::{
    EncodedVerifyingKey, Keypair, MlDsa65, Seed, Signature, Signer, SigningKey, Verifier,
    VerifyingKey,
};
pub use serde_json::{json, Value as V};
use sha2::{Digest, Sha256};
pub use std::path::{Path, PathBuf};
use time::{format_description::well_known::Rfc3339, macros::format_description, OffsetDateTime};
use zeroize::Zeroizing;
pub type Result<T> = std::result::Result<T, Error>;
#[derive(Debug, Clone)]
pub struct Error {
    pub status: u16,
    pub message: String,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}
impl std::error::Error for Error {}
pub fn err(status: u16, msg: impl Into<String>) -> Error {
    Error {
        status,
        message: msg.into(),
    }
}
pub fn check(ok: bool, status: u16, msg: &str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(err(status, msg))
    }
}
pub fn require(ok: bool, msg: &str) -> Result<()> {
    check(ok, 422, msg)
}
pub const RUNTIME: &str = include_str!("../runtime.digest");
pub fn hash(x: &V) -> String {
    format!("sha256:{}", hex::encode(sha256(canonical(x).as_bytes())))
}
pub fn canonical(x: &V) -> String {
    fn write(x: &V, s: &mut String) {
        match x {
            V::Object(m) => {
                s.push('{');
                let mut keys: Vec<_> = m.keys().collect();
                keys.sort_by(|a, b| {
                    match (
                        a.parse::<u32>()
                            .ok()
                            .filter(|k| *k != u32::MAX && k.to_string() == **a),
                        b.parse::<u32>()
                            .ok()
                            .filter(|k| *k != u32::MAX && k.to_string() == **b),
                    ) {
                        (Some(x), Some(y)) => x.cmp(&y),
                        (Some(_), _) => std::cmp::Ordering::Less,
                        (_, Some(_)) => std::cmp::Ordering::Greater,
                        _ => a.encode_utf16().cmp(b.encode_utf16()),
                    }
                });
                for (i, k) in keys.into_iter().enumerate() {
                    if i > 0 {
                        s.push(',')
                    }
                    s.push_str(&serde_json::to_string(k).unwrap());
                    s.push(':');
                    write(&m[k], s)
                }
                s.push('}')
            }
            V::Array(a) => {
                s.push('[');
                for (i, v) in a.iter().enumerate() {
                    if i > 0 {
                        s.push(',')
                    }
                    write(v, s)
                }
                s.push(']')
            }
            V::Number(n) if n.is_f64() => {
                s.push_str(ryu_js::Buffer::new().format(n.as_f64().unwrap()))
            }
            _ => s.push_str(&x.to_string()),
        }
    }
    let mut out = String::new();
    write(x, &mut out);
    out
}
pub fn text(v: &V) -> &str {
    v.as_str().unwrap_or_default()
}
pub fn arr(v: &V) -> &[V] {
    v.as_array().map(Vec::as_slice).unwrap_or_default()
}
pub fn has(v: &V, id: &str) -> bool {
    arr(v).iter().any(|x| x == id)
}
pub fn num(v: &V) -> i64 {
    v.as_i64().unwrap_or(0)
}
pub fn find<'a>(v: &'a V, key: &str, id: &str) -> Option<&'a V> {
    arr(v).iter().find(|x| x[key] == id)
}
pub fn push(v: &mut V, item: V) {
    if v.is_null() {
        *v = json!([])
    }
    v.as_array_mut().expect("array required").push(item)
}
pub fn omit(v: &V, keys: &[&str]) -> V {
    let mut out = v.clone();
    if let Some(m) = out.as_object_mut() {
        for k in keys {
            m.remove(*k);
        }
    }
    out
}
pub fn merge(a: &V, b: &V) -> V {
    let mut out = a.as_object().cloned().unwrap_or_default();
    if let Some(m) = b.as_object() {
        out.extend(m.clone())
    }
    V::Object(out)
}
pub fn uuid() -> String {
    uuid::Uuid::new_v4().to_string()
}
pub fn token(len: usize) -> String {
    use rand::RngCore;
    let mut buf = Zeroizing::new(vec![0; len]);
    rand::rngs::OsRng.fill_bytes(&mut buf);
    b64(&buf)
}
pub fn now() -> String {
    iso(millis())
}
fn unix_millis(dt: OffsetDateTime) -> i64 {
    // Floor submillisecond timestamps on both sides of the Unix epoch.
    dt.unix_timestamp() * 1000 + i64::from(dt.millisecond())
}
pub fn millis() -> i64 {
    unix_millis(OffsetDateTime::now_utc())
}
pub fn iso(ms: i64) -> String {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000)
        .ok()
        .and_then(|d| {
            d.format(format_description!(
                "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]Z"
            ))
            .ok()
        })
        .unwrap_or_default()
}
pub fn rfc3339_millis(s: &str) -> Option<i64> {
    OffsetDateTime::parse(s, &Rfc3339).ok().map(unix_millis)
}
pub fn parse_time(v: &V) -> i64 {
    rfc3339_millis(text(v)).unwrap_or(0)
}
pub fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}
pub fn unb64(s: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|_| err(422, "Invalid base64url"))
}
pub fn sha256(data: &[u8]) -> Vec<u8> {
    Sha256::digest(data).to_vec()
}
// Service keys use RFC 9964 AKP. The public value on a private JWK must
// match the encoded seed, including on load after restoring a snapshot.
const ML_DSA_MESSAGE_LIMIT: usize = 32 * 1024 * 1024;

fn key_error() -> Error {
    err(503, "Invalid ML-DSA-65 signing key.")
}

pub fn gen_jwk() -> V {
    use rand::RngCore;
    let mut seed = Zeroizing::new(Seed::default());
    while *seed == Seed::default() {
        rand::rngs::OsRng.fill_bytes(&mut seed);
    }
    let key = SigningKey::<MlDsa65>::from_seed(&seed);
    let mut jwk = ml_dsa_jwk(&key.verifying_key());
    jwk["priv"] = V::String(b64(&seed));
    jwk
}

fn ml_dsa_jwk(key: &VerifyingKey<MlDsa65>) -> V {
    json!({"kty":"AKP","alg":"ML-DSA-65","pub":b64(&key.encode())})
}

/// Project only the public fields. Input validation belongs to the caller.
pub fn public_jwk(k: &V) -> V {
    json!({"kty":text(&k["kty"]),"alg":text(&k["alg"]),"pub":text(&k["pub"])})
}

// This profile allows optional JOSE labels on issuer keys. An operation
// restriction, if present, must authorize the operation being performed.
fn allowed(k: &V, operation: &str) -> bool {
    k["kty"] == "AKP"
        && k["alg"] == "ML-DSA-65"
        && k.as_object().is_some_and(|m| {
            m.keys().all(|field| {
                matches!(
                    field.as_str(),
                    "kty" | "alg" | "pub" | "priv" | "kid" | "use" | "key_ops"
                )
            })
        })
        && k.get("kid").is_none_or(|id| !text(id).is_empty())
        && k.get("use").is_none_or(|purpose| purpose == "sig")
        && k.get("key_ops").is_none_or(|ops| match arr(ops) {
            [single] => single == operation,
            [a, b] => {
                k.get("priv").is_some()
                    && ((a == "sign" && b == "verify") || (a == "verify" && b == "sign"))
            }
            _ => false,
        })
}

// URL_SAFE_NO_PAD rejects noncanonical trailing bits and padding.
// Bound each field before decoding untrusted key or signature material.
fn signing_key(k: &V) -> Result<SigningKey<MlDsa65>> {
    let mut seed = Zeroizing::new(Seed::default());
    let private = text(&k["priv"]);
    if text(&k["pub"]).len() != 2603
        || private.len() != 43
        || URL_SAFE_NO_PAD.decode_slice(private, &mut seed).ok() != Some(32)
        || *seed == Seed::default()
    {
        return Err(key_error());
    }
    let key = SigningKey::<MlDsa65>::from_seed(&seed);
    if k["pub"] != b64(&key.verifying_key().encode()) {
        return Err(key_error());
    }
    Ok(key)
}

pub fn signing_public_jwk(k: &V) -> Result<V> {
    if !allowed(k, "sign") {
        return Err(key_error());
    }
    signing_key(k)?;
    Ok(public_jwk(k))
}

fn verifying_key(k: &V) -> Option<VerifyingKey<MlDsa65>> {
    if !allowed(k, "verify") {
        return None;
    }
    if k.get("priv").is_some() {
        return Some(signing_key(k).ok()?.verifying_key());
    }
    let encoded = k["pub"].as_str()?;
    if encoded.len() != 2603 {
        return None;
    }
    let raw = unb64(encoded).ok()?;
    let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(raw.as_slice()).ok()?;
    raw.iter()
        .any(|b| *b != 0)
        .then(|| VerifyingKey::decode(&encoded))
}

pub fn valid_ml_dsa(public: &V) -> bool {
    public.get("priv").is_none() && verifying_key(public).is_some()
}

pub fn sign_ml_dsa(k: &V, data: &[u8]) -> Result<String> {
    require(
        (1..=ML_DSA_MESSAGE_LIMIT).contains(&data.len()),
        "Invalid signing input length.",
    )?;
    if !allowed(k, "sign") {
        return Err(key_error());
    }
    let signature: Signature<MlDsa65> = signing_key(k)?.try_sign(data).map_err(|_| key_error())?;
    Ok(b64(&signature.encode()))
}

pub fn verify_ml_dsa(k: &V, data: &[u8], signature: &str) -> bool {
    if signature.len() != 4412 || !(1..=ML_DSA_MESSAGE_LIMIT).contains(&data.len()) {
        return false;
    }
    let (Some(key), Ok(raw)) = (verifying_key(k), unb64(signature)) else {
        return false;
    };
    Signature::<MlDsa65>::try_from(raw.as_slice())
        .is_ok_and(|proof| key.verify(data, &proof).is_ok())
}
pub struct Request {
    pub path: String,
    pub input: V,
    pub user: V,
    pub origin: String,
    pub data_dir: PathBuf,
    pub store: Store,
    pub headers: HeaderMap,
    pub ip: String,
    pub approval_id: String,
    pub digest: String,
    pub status: u16,
    pub response_headers: HeaderMap,
}
impl Request {
    pub fn header(&self, k: &str) -> &str {
        self.headers
            .get(k)
            .and_then(|h| h.to_str().ok())
            .unwrap_or_default()
    }
    pub fn set_header(&mut self, k: &str, v: &str) -> Result<()> {
        self.response_headers.insert(
            HeaderName::from_bytes(k.as_bytes()).map_err(|_| err(500, "Invalid header"))?,
            HeaderValue::from_str(v).map_err(|_| err(500, "Invalid header"))?,
        );
        Ok(())
    }
    pub fn check_user(&self, db: &V) -> Result<V> {
        let u = crate::auth::session(db, self);
        check(
            u["id"].is_string() && u["id"] == self.user["id"],
            401,
            "Sign in again.",
        )?;
        Ok(u)
    }
    pub fn authorize(&self, db: &mut V) -> Result<V> {
        self.check_user(db)?;
        crate::auth::consume(db, self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_are_stable_at_millisecond_precision() {
        for (ms, s) in [
            (-1, "1969-12-31T23:59:59.999Z"),
            (0, "1970-01-01T00:00:00.000Z"),
            (100, "1970-01-01T00:00:00.100Z"),
            (253402300799999, "9999-12-31T23:59:59.999Z"),
        ] {
            assert_eq!(iso(ms), s);
            assert_eq!(rfc3339_millis(s), Some(ms));
        }
        assert_eq!(rfc3339_millis("1970-01-01T01:00:00+01:00"), Some(0));
        assert_eq!(rfc3339_millis("1969-12-31T23:59:59.999999Z"), Some(-1));
        assert!(rfc3339_millis("2025-02-29T21:00:00Z").is_none());
        assert!(rfc3339_millis("2026-02-20T21:00:00").is_none());
        assert!(iso(i64::MAX).is_empty());
    }

    #[test]
    fn service_jwk_binds_public_key_and_operation() -> Result<()> {
        let key = gen_jwk();
        let public = signing_public_jwk(&key)?;
        assert_eq!(public, public_jwk(&key));
        assert_eq!(public.as_object().unwrap().len(), 3);
        assert!(valid_ml_dsa(&public));
        assert!(!valid_ml_dsa(&key));
        assert_eq!(unb64(text(&key["priv"]))?.len(), 32);
        assert_eq!(unb64(text(&public["pub"]))?.len(), 1952);
        let message = b"signed receipt";
        let signature = sign_ml_dsa(&key, message)?;
        assert_eq!(unb64(&signature)?.len(), 3309);
        assert!(verify_ml_dsa(&public, message, &signature));
        assert!(verify_ml_dsa(&key, message, &signature));
        assert!(!verify_ml_dsa(&public, b"different receipt", &signature));
        assert!(!verify_ml_dsa(&public, message, &signature[1..]));
        assert!(sign_ml_dsa(&public, message).is_err());
        assert!(sign_ml_dsa(&key, &[]).is_err());
        assert!(sign_ml_dsa(&key, &vec![0; ML_DSA_MESSAGE_LIMIT + 1]).is_err());

        let labels = json!({"kid":"issuer","use":"sig","key_ops":["verify"]});
        let labeled = merge(&public, &labels);
        assert!(valid_ml_dsa(&labeled));
        assert!(verify_ml_dsa(&labeled, message, &signature));
        assert!(sign_ml_dsa(&merge(&key, &labels), message).is_err());
        assert_eq!(public_jwk(&labeled), public);
        let other = gen_jwk();
        assert!(!verify_ml_dsa(&other, message, &signature));
        for secret in [
            other["priv"].clone(),
            json!(b64(&[0; 32])),
            json!("invalid"),
        ] {
            let mut mismatch = key.clone();
            mismatch["priv"] = secret;
            assert!(signing_public_jwk(&mismatch).is_err());
            assert!(sign_ml_dsa(&mismatch, message).is_err());
            assert!(!verify_ml_dsa(&mismatch, message, &signature));
        }
        Ok(())
    }

    #[test]
    fn reject_wrong_suite_and_noncanonical_keys() {
        let key = gen_jwk();
        let public = public_jwk(&key);
        let signature = sign_ml_dsa(&key, b"hello").unwrap();
        for bad in [
            json!({"alg":"ES256"}),
            json!({"kty":"EC"}),
            json!({"priv":null}),
            json!({"use":"enc"}),
            json!({"key_ops":["decrypt"]}),
            json!({"key_ops":["verify","verify"]}),
            json!({"d":"secret"}),
            json!({"pub":b64(&[0;1952])}),
            json!({"pub":b64(&[7;1951])}),
            json!({"pub":format!("{}=",text(&public["pub"]))}),
            // A final B represents non-zero unused bits.
            json!({"pub":format!("{}B",&text(&public["pub"])[..2602])}),
        ] {
            let candidate = merge(&public, &bad);
            assert!(!valid_ml_dsa(&candidate));
            assert!(!verify_ml_dsa(&candidate, b"hello", &signature));
        }
    }
}
