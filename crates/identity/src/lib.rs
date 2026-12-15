//! Offline KERI 1.0 JSON subset. Single transferable Ed25519 key, SHA2-256
//! commitments and self-addressing identifiers. Signatures in this transport
//! are detached raw signatures, not CESR attachments. A valid log proves a
//! lineage, not its freshness, uniqueness, witness quorum or subject identity.
#![forbid(unsafe_code)]

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use curve25519_dalek::edwards::CompressedEdwardsY;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;

pub const PROFILE: &str = "web5.kel/1";
pub const MAX_EVENTS: usize = 1024;
const DUMMY: &str = "############################################";

// CESR 1-character hard codes replace the first sextet after left padding.
// Concatenating a code with standalone base64url(raw) would shift the bits.
fn qualify(code: char, raw: &[u8; 32]) -> String {
    let mut padded = [0u8; 33];
    padded[1..].copy_from_slice(raw);
    format!("{code}{}", &B64.encode(padded)[1..])
}
fn unqualify(code: char, value: &str) -> Result<[u8; 32], String> {
    if value.len() != 44 || !value.starts_with(code) {
        return Err("Invalid qualified value".into());
    }
    let padded = decode::<33>(&format!("A{}", &value[1..])).ok_or("Invalid CESR encoding")?;
    if padded[0] != 0 {
        return Err("Nonzero CESR pad bits".into());
    }
    padded[1..]
        .try_into()
        .map_err(|_| "Invalid CESR size".into())
}
fn decode<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != (N * 8).div_ceil(6) {
        return None;
    }
    B64.decode(s).ok()?.try_into().ok()
}
fn digest(text: &str) -> String {
    qualify('I', &Sha256::digest(text.as_bytes()).into())
}
fn commitment(public: &[u8; 32]) -> String {
    digest(&qualify('D', public))
}

fn valid_key(bytes: &[u8; 32]) -> Option<VerifyingKey> {
    let point = CompressedEdwardsY(*bytes).decompress()?;
    if point.compress().as_bytes() != bytes || point.is_small_order() || !point.is_torsion_free() {
        return None;
    }
    VerifyingKey::from_bytes(bytes).ok()
}
fn check_signature(bytes: &[u8; 32], message: &[u8], sig: &str) -> Option<()> {
    let signature = Signature::from_bytes(&decode::<64>(sig)?);
    valid_key(bytes)?.verify_strict(message, &signature).ok()
}
/// Accept only unpadded base64url public keys and signatures.
pub fn verify_signature(key: &str, message: &[u8], sig: &str) -> bool {
    decode::<32>(key)
        .and_then(|k| check_signature(&k, message, sig))
        .is_some()
}

// Rebuild the exact allowed bytes. Field order, escaping and the serialized
// length inside v are significant to KERI. d and inception i use dummy slots.
fn render(prior: Option<(&str, usize, &str)>, current: &[u8; 32], next: &str) -> (String, String) {
    let key = qualify('D', current);
    let mut raw = if let Some((aid, s, p)) = prior {
        format!(
            r#"{{"v":"KERI10JSON000000_","t":"rot","d":"{DUMMY}","i":"{aid}","s":"{s:x}","p":"{p}","kt":"1","k":["{key}"],"nt":"1","n":["{next}"],"bt":"0","br":[],"ba":[],"a":[]}}"#
        )
    } else {
        format!(
            r#"{{"v":"KERI10JSON000000_","t":"icp","d":"{DUMMY}","i":"{DUMMY}","s":"0","kt":"1","k":["{key}"],"nt":"1","n":["{next}"],"bt":"0","b":[],"c":[],"a":[]}}"#
        )
    };
    raw = raw.replacen("000000", &format!("{:06x}", raw.len()), 1);
    let said = digest(&raw);
    (raw.replace(DUMMY, &said), said)
}
/// Serialize unsigned inception bytes using public keys.
pub fn inception(current: &[u8; 32], next: &[u8; 32]) -> String {
    render(None, current, &commitment(next)).0
}
/// Serialize unsigned rotation bytes. Use the verified AID and prior SAID.
pub fn rotation(
    aid: &str,
    sequence: usize,
    prior: &str,
    current: &[u8; 32],
    next: &[u8; 32],
) -> String {
    render(Some((aid, sequence, prior)), current, &commitment(next)).0
}

fn field<'a>(v: &'a Value, k: &str) -> Result<&'a str, String> {
    v[k].as_str().ok_or_else(|| format!("Expected string {k}"))
}

/// Verify from inception. Consumers should also check an independently
/// obtained DID and require extension of any previously accepted checkpoint.
pub fn verify(bundle: &Value) -> Result<Value, String> {
    if bundle["profile"] != PROFILE || bundle.as_object().is_none_or(|o| o.len() != 3) {
        return Err("Expected a web5.kel/1 bundle".into());
    }
    let did = field(bundle, "did")?;
    let aid = did.strip_prefix("did:keri:").ok_or("Invalid DID")?;
    unqualify('I', aid)?;
    let events = bundle["events"].as_array().ok_or("Missing key events")?;
    if !(1..=MAX_EVENTS).contains(&events.len()) {
        return Err("Invalid event count".into());
    }
    let mut used = HashSet::new();
    let mut keys = Vec::new();
    let (mut head, mut next, mut current) = (String::new(), String::new(), [0u8; 32]);
    for (index, row) in events.iter().enumerate() {
        let raw = field(row, "raw")?;
        let sig = field(row, "sig")?;
        if row.as_object().is_none_or(|o| o.len() != 2) || raw.len() > 512 || !raw.is_ascii() {
            return Err("Unexpected event shape".into());
        }
        let parsed: Value = serde_json::from_str(raw).map_err(|_| "Malformed KERI JSON")?;
        current = unqualify('D', parsed["k"][0].as_str().ok_or("Missing key")?)?;
        let active = commitment(&current);
        if (index > 0 && active != next) || !used.insert(active) {
            return Err("Unexpected successor or reused key".into());
        }
        next = parsed["n"][0].as_str().ok_or("Missing commitment")?.into();
        unqualify('I', &next)?;
        if used.contains(&next) {
            return Err("Reused next key".into());
        }
        let prior = (index > 0).then_some((aid, index, head.as_str()));
        let (bytes, said) = render(prior, &current, &next);
        if bytes != raw || (index == 0 && said != aid) {
            return Err("Invalid event serialization or chain".into());
        }
        check_signature(&current, raw.as_bytes(), sig).ok_or("Invalid event signature")?;
        keys.push(B64.encode(current));
        head = said;
    }
    let kid = format!("{did}#{}", qualify('D', &current));
    let document = json!({
        "@context":["https://www.w3.org/ns/did/v1","https://w3id.org/security/suites/jws-2020/v1"],
        "id":did,
        "verificationMethod":[{"id":kid,"controller":did,"type":"JsonWebKey2020",
            "publicKeyJwk":{"kty":"OKP","crv":"Ed25519","x":B64.encode(current)}}],
        "authentication":[kid],"assertionMethod":[kid]
    });
    Ok(
        json!({"did":did,"version":events.len(),"head":head,"next":next,"document":document,"keys":keys}),
    )
}

fn signed(key: &SigningKey, raw: String) -> Value {
    let sig = B64.encode(key.sign(raw.as_bytes()).to_bytes());
    json!({"raw":raw,"sig":sig})
}
/// Use an independently generated random seed and a separately held next key.
pub fn create(seed: &[u8; 32], next_public: &[u8; 32]) -> Result<Value, String> {
    let key = SigningKey::from_bytes(seed);
    let current = key.verifying_key().to_bytes();
    if current == *next_public || valid_key(next_public).is_none() {
        return Err("Invalid next key".into());
    }
    let (raw, aid) = render(None, &current, &commitment(next_public));
    Ok(json!({"profile":PROFILE,"did":format!("did:keri:{aid}"),"events":[signed(&key,raw)]}))
}
/// The signing seed must open the prior event's commitment. Check the trusted
/// head before calling this function and avoid signing alternate successors.
pub fn rotate(bundle: &Value, seed: &[u8; 32], next_public: &[u8; 32]) -> Result<Value, String> {
    let state = verify(bundle)?;
    let key = SigningKey::from_bytes(seed);
    let current = key.verifying_key().to_bytes();
    if state["next"] != commitment(&current) {
        return Err("Unexpected rotation key".into());
    }
    if valid_key(next_public).is_none()
        || current == *next_public
        || state["keys"]
            .as_array()
            .unwrap()
            .contains(&json!(B64.encode(next_public)))
    {
        return Err("Invalid next key".into());
    }
    let mut result = bundle.clone();
    let events = result["events"].as_array_mut().unwrap();
    if events.len() >= MAX_EVENTS {
        return Err("History full".into());
    }
    let raw = rotation(
        &field(&state, "did")?[9..],
        events.len(),
        field(&state, "head")?,
        &current,
        next_public,
    );
    events.push(signed(&key, raw));
    Ok(result)
}
