pub use crate::storage::Store;
use axum::http::{HeaderMap, HeaderName, HeaderValue};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
pub use chrono::{DateTime, Utc};
use p256::ecdsa::{
    signature::{Signer, Verifier},
    Signature, SigningKey, VerifyingKey,
};
pub use serde_json::{json, Value as V};
use sha2::{Digest, Sha256};
pub use std::path::{Path, PathBuf};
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
pub fn millis() -> i64 {
    Utc::now().timestamp_millis()
}
pub fn iso(ms: i64) -> String {
    DateTime::from_timestamp_millis(ms)
        .map(|d| d.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
        .unwrap_or_default()
}
pub fn parse_time(v: &V) -> i64 {
    DateTime::parse_from_rfc3339(text(v))
        .map(|d| d.timestamp_millis())
        .unwrap_or(0)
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
    let sk = SigningKey::random(&mut rand::rngs::OsRng);
    let point = sk.verifying_key().to_encoded_point(false);
    json!({"kty":"EC","crv":"P-256","x":b64(point.x().unwrap()),"y":b64(point.y().unwrap()),"d":b64(&sk.to_bytes())})
}
pub fn public_jwk(k: &V) -> V {
    json!({"kty":k["kty"],"crv":k["crv"],"x":k["x"],"y":k["y"]})
}
pub fn sign_es256(k: &V, data: &[u8]) -> Result<String> {
    let sk = SigningKey::from_slice(&unb64(text(&k["d"]))?)
        .map_err(|_| err(503, "Invalid signing key"))?;
    let sig: Signature = sk.sign(data);
    Ok(b64(&sig.normalize_s().unwrap_or(sig).to_bytes()))
}
pub fn verify_es256(k: &V, data: &[u8], sig: &str) -> bool {
    if k["kty"] != "EC" || k["crv"] != "P-256" {
        return false;
    }
    let (Ok(x), Ok(y), Ok(raw)) = (unb64(text(&k["x"])), unb64(text(&k["y"])), unb64(sig)) else {
        return false;
    };
    if x.len() != 32 || y.len() != 32 {
        return false;
    }
    let (Ok(key), Ok(sig)) = (
        VerifyingKey::from_sec1_bytes(&[&[4u8][..], &x, &y].concat()),
        Signature::from_slice(&raw),
    ) else {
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
