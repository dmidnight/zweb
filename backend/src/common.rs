pub use crate::storage::Store;
use axum::http::{HeaderMap, HeaderName, HeaderValue};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use p256::ecdsa::{
    signature::{Signer, Verifier},
    Signature, SigningKey, VerifyingKey,
};
use p256::elliptic_curve::Generate;
pub use serde_json::{json, Value as V};
use sha2::{Digest, Sha256};
pub use std::path::{Path, PathBuf};
use time::{format_description::well_known::Rfc3339, macros::format_description, OffsetDateTime};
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
    let mut buf = vec![0; len];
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
pub fn gen_jwk() -> V {
    let sk = SigningKey::generate();
    let point = sk.verifying_key().to_sec1_point(false);
    json!({"kty":"EC","crv":"P-256","x":b64(point.x().unwrap()),"y":b64(point.y().unwrap()),"d":b64(&sk.to_bytes())})
}
pub fn public_jwk(k: &V) -> V {
    json!({"kty":k["kty"],"crv":k["crv"],"x":k["x"],"y":k["y"]})
}
pub fn sign_es256(k: &V, data: &[u8]) -> Result<String> {
    let sk = SigningKey::from_slice(&unb64(text(&k["d"]))?)
        .map_err(|_| err(503, "Invalid signing key"))?;
    let sig: Signature = sk.sign(data);
    Ok(b64(&sig.normalize_s().to_bytes()))
}
pub fn es256_public_key(k: &V) -> Option<VerifyingKey> {
    if k["kty"] != "EC" || k["crv"] != "P-256" {
        return None;
    }
    let mut point = [0_u8; 65];
    point[0] = 4;
    for (name, coordinate) in ["x", "y"].iter().zip(point[1..].chunks_exact_mut(32)) {
        let encoded = k[*name].as_str()?;
        if encoded.len() != 43 || URL_SAFE_NO_PAD.decode_slice(encoded, coordinate).ok()? != 32 {
            return None;
        }
    }
    VerifyingKey::from_sec1_bytes(&point).ok()
}
pub fn verify_es256(k: &V, data: &[u8], sig: &str) -> bool {
    let (Some(key), Ok(raw)) = (es256_public_key(k), unb64(sig)) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(&raw) else {
        return false;
    };
    key.verify(data, &sig).is_ok()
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
    fn es256_preserves_rfc6979_signatures_and_low_s_output() {
        // RFC 6979 Appendix A.2.5, "sample", SHA-256. Accept the published
        // high-S signature and retain Zweb's deterministic low-S encoding.
        let encode = |s: &str| b64(&hex::decode(s).unwrap());
        let key = json!({
            "kty":"EC", "crv":"P-256",
            "d":encode("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721"),
            "x":encode("60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6"),
            "y":encode("7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299")
        });
        let r = "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716";
        let high = "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8";
        let low = "0834E36AD29A83BF2BC9385E491D6099C8FDF9D1ED67AA7EA5F51F93782857A9";
        let public = public_jwk(&key);
        let sig = sign_es256(&key, b"sample").unwrap();
        assert_eq!(sig, encode(&format!("{r}{low}")));
        assert!(verify_es256(&public, b"sample", &sig));
        assert!(verify_es256(
            &public,
            b"sample",
            &encode(&format!("{r}{high}"))
        ));
        assert!(!verify_es256(&public, b"changed", &sig));
    }

    #[test]
    fn es256_rejects_malformed_or_off_curve_coordinates() {
        let mut public = public_jwk(&gen_jwk());
        assert!(es256_public_key(&public).is_some());
        public["x"] = json!(b64(&[0; 31]));
        assert!(es256_public_key(&public).is_none());
        public["x"] = json!(b64(&[0; 32]));
        public["y"] = json!(b64(&[0; 32]));
        assert!(es256_public_key(&public).is_none());
    }
}
