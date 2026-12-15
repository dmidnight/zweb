//! Offline Zweb solo controller. The first event commits to one ML-DSA-65
//! controller and a separately held successor. A verified log proves the
//! succession only. Freshness, checkpoints and witness policy are external.
#![forbid(unsafe_code)]

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ml_dsa::{
    EncodedVerifyingKey, Keypair, MlDsa65, Seed, Signature, Signer, SigningKey, Verifier,
    VerifyingKey,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use zeroize::Zeroizing;

pub const PROFILE: &str = "zweb.solo/1";
pub const PREFIX: &str = "did:zweb:solo:";
pub const MAX_EVENTS: usize = 128;
pub const SIGNATURE_CHARS: usize = 4412;
pub type Public = [u8; 1952];
const DUMMY: &str = "############################################";

// A digest occupies 44 characters. The code replaces the first sextet
// of a zero byte followed by SHA-256. Reject non-zero leftover pad bits.
fn digest(text: &str) -> String {
    let mut padded = [0u8; 33];
    padded[1..].copy_from_slice(&Sha256::digest(text.as_bytes()));
    format!("I{}", &B64.encode(padded)[1..])
}
pub fn valid_digest(value: &str) -> bool {
    value.len() == 44
        && value.starts_with('I')
        && decode::<33>(&format!("A{}", &value[1..])).is_some_and(|bytes| bytes[0] == 0)
}
pub fn valid_did(did: &str) -> bool {
    did.strip_prefix(PREFIX).is_some_and(valid_digest)
}
fn decode<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != (N * 8).div_ceil(6) {
        return None;
    }
    B64.decode(s).ok()?.try_into().ok()
}
/// Commit to a solo controller key, including a still-hidden successor.
pub fn commitment(public: &Public) -> String {
    digest(&format!("zweb.solo.key/1:{}", B64.encode(public)))
}

fn check_signature(bytes: &Public, message: &[u8], sig: &str) -> Option<()> {
    if !bytes.iter().any(|b| *b != 0) || sig.len() != SIGNATURE_CHARS {
        return None;
    }
    let raw = B64.decode(sig).ok()?;
    let signature = Signature::<MlDsa65>::try_from(raw.as_slice()).ok()?;
    let key = VerifyingKey::decode(&EncodedVerifyingKey::<MlDsa65>::from(*bytes));
    key.verify(message, &signature).ok()
}
/// Accept only unpadded base64url public keys and signatures.
pub fn verify_signature(key: &str, message: &[u8], sig: &str) -> bool {
    decode(key)
        .and_then(|k| check_signature(&k, message, sig))
        .is_some()
}

// Reconstruct the exact signed bytes. Field order and escaping matter.
// The event digest uses fixed-width dummy slots for d and for inception i.
fn render(prior: Option<(&str, usize, &str)>, current: &Public, next: &str) -> (String, String) {
    let key = B64.encode(current);
    let raw = if let Some((aid, s, p)) = prior {
        format!(
            r#"{{"v":"{PROFILE}","t":"rot","d":"{DUMMY}","i":"{aid}","s":"{s:x}","p":"{p}","kt":"1","k":["{key}"],"nt":"1","n":["{next}"],"bt":"0","br":[],"ba":[],"a":[]}}"#
        )
    } else {
        format!(
            r#"{{"v":"{PROFILE}","t":"icp","d":"{DUMMY}","i":"{DUMMY}","s":"0","kt":"1","k":["{key}"],"nt":"1","n":["{next}"],"bt":"0","b":[],"c":[],"a":[]}}"#
        )
    };
    let head = digest(&raw);
    (raw.replace(DUMMY, &head), head)
}
/// Serialize unsigned inception bytes using public keys.
pub fn inception(current: &Public, next: &Public) -> String {
    render(None, current, &commitment(next)).0
}
/// Serialize unsigned rotation bytes. Supply the verified identifier and prior digest.
pub fn rotation(
    aid: &str,
    sequence: usize,
    prior: &str,
    current: &Public,
    next: &Public,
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
        return Err(format!("Expected a {PROFILE} bundle"));
    }
    let did = field(bundle, "did")?;
    let aid = did
        .strip_prefix(PREFIX)
        .filter(|s| valid_digest(s))
        .ok_or("Invalid DID")?;
    let events = bundle["events"].as_array().ok_or("Missing key events")?;
    if !(1..=MAX_EVENTS).contains(&events.len()) {
        return Err("Invalid event count".into());
    }
    let mut used = HashSet::new();
    let mut keys = Vec::new();
    let (mut head, mut next, mut current) = (String::new(), String::new(), [0u8; 1952]);
    for (index, row) in events.iter().enumerate() {
        let raw = field(row, "raw")?;
        let sig = field(row, "sig")?;
        if row.as_object().is_none_or(|o| o.len() != 2) || raw.len() > 4096 || !raw.is_ascii() {
            return Err("Unexpected event shape".into());
        }
        let parsed: Value = serde_json::from_str(raw).map_err(|_| "Malformed event JSON")?;
        current =
            decode(parsed["k"][0].as_str().ok_or("Missing key")?).ok_or("Invalid ML-DSA-65 key")?;
        let active = commitment(&current);
        if (index > 0 && active != next) || !used.insert(active) {
            return Err("Unexpected successor or reused key".into());
        }
        next = parsed["n"][0]
            .as_str()
            .filter(|value| valid_digest(value))
            .ok_or("Invalid commitment")?
            .into();
        if used.contains(&next) {
            return Err("Reused next key".into());
        }
        let prior = (index > 0).then_some((aid, index, head.as_str()));
        let (bytes, event_id) = render(prior, &current, &next);
        if bytes != raw || (index == 0 && event_id != aid) {
            return Err("Invalid event serialization or chain".into());
        }
        check_signature(&current, raw.as_bytes(), sig).ok_or("Invalid event signature")?;
        keys.push(B64.encode(current));
        head = event_id;
    }
    let kid = format!("{did}#{}", commitment(&current));
    let document = json!({
        "@context":["https://www.w3.org/ns/did/v1","https://w3id.org/security/suites/jws-2020/v1"],
        "id":did,
        "verificationMethod":[{"id":kid,"controller":did,"type":"JsonWebKey2020",
            "publicKeyJwk":{"kty":"AKP","alg":"ML-DSA-65","pub":B64.encode(current)}}],
        "authentication":[kid],"assertionMethod":[kid]
    });
    Ok(
        json!({"did":did,"version":events.len(),"head":head,"next":next,"document":document,"keys":keys}),
    )
}

fn signer(seed: &[u8; 32]) -> Result<SigningKey<MlDsa65>, String> {
    if *seed == [0; 32] {
        return Err("Invalid signing seed".into());
    }
    let material = Zeroizing::new(Seed::from(*seed));
    Ok(SigningKey::from_seed(&material))
}
fn encode_key(key: &SigningKey<MlDsa65>) -> Public {
    key.verifying_key().encode().into()
}
pub fn public(seed: &[u8; 32]) -> Result<Public, String> {
    Ok(encode_key(&signer(seed)?))
}
fn signed(key: &SigningKey<MlDsa65>, raw: String) -> Result<Value, String> {
    let signature: Signature<MlDsa65> = key
        .try_sign(raw.as_bytes())
        .map_err(|_| "Event signing failed")?;
    Ok(json!({"raw":raw,"sig":B64.encode(signature.encode())}))
}
/// Use an independently generated random seed and a separately held next key.
pub fn create(seed: &[u8; 32], next_public: &Public) -> Result<Value, String> {
    let key = signer(seed)?;
    let current = encode_key(&key);
    if current == *next_public || !next_public.iter().any(|b| *b != 0) {
        return Err("Invalid next key".into());
    }
    let (raw, aid) = render(None, &current, &commitment(next_public));
    Ok(json!({"profile":PROFILE,"did":format!("{PREFIX}{aid}"),"events":[signed(&key,raw)?]}))
}
/// The signing seed must open the prior event's commitment. Check the trusted
/// head before calling this function and avoid signing alternate successors.
pub fn rotate(bundle: &Value, seed: &[u8; 32], next_public: &Public) -> Result<Value, String> {
    let state = verify(bundle)?;
    let key = signer(seed)?;
    let current = encode_key(&key);
    if state["next"] != commitment(&current) {
        return Err("Unexpected rotation key".into());
    }
    if !next_public.iter().any(|b| *b != 0)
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
        &field(&state, "did")?[PREFIX.len()..],
        events.len(),
        field(&state, "head")?,
        &current,
        next_public,
    );
    events.push(signed(&key, raw)?);
    Ok(result)
}
