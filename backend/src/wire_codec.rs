//! Restricted canonical JSON for new wire profiles only. Existing signed bytes
//! retain their original codecs. Callers select the expected profile from policy.
use serde_json::Value;
use sha2::{Digest, Sha256};

const INVALID: &str = "Invalid canonical wire document";

fn canonical(v: &Value, depth: usize, out: &mut String) -> Result<(), &'static str> {
    if depth > 64 {
        return Err(INVALID);
    }
    match v {
        Value::Object(obj) => {
            out.push('{');
            let mut keys: Vec<_> = obj.keys().collect();
            keys.sort_unstable_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            for (i, key) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(key).map_err(|_| INVALID)?);
                out.push(':');
                canonical(&obj[key], depth + 1, out)?;
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                canonical(item, depth + 1, out)?;
            }
            out.push(']');
        }
        Value::Number(n) => {
            let i = n
                .as_i64()
                .filter(|i| i.unsigned_abs() <= 9_007_199_254_740_991)
                .ok_or(INVALID)?;
            out.push_str(&i.to_string());
        }
        _ => out.push_str(&serde_json::to_string(v).map_err(|_| INVALID)?),
    }
    Ok(())
}

/// Hash only an exact, canonical object. Byte equality excludes duplicate names
/// even if the decoder collapsed two equivalent escaped spellings.
pub fn wire_digest(profile: &str, raw: &[u8]) -> Result<String, &'static str> {
    if raw.len() > 1_048_576 || profile.len() > 128 {
        return Err(INVALID);
    }
    let (name, version) = profile.split_once('/').ok_or(INVALID)?;
    if !name.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-'))
        || version.is_empty()
        || version.starts_with('0')
        || !version.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(INVALID);
    }
    let v: Value = serde_json::from_slice(raw).map_err(|_| INVALID)?;
    if !v.is_object() || v.get("profile").is_some_and(|p| p != profile) {
        return Err(INVALID);
    }
    let mut encoded = String::with_capacity(raw.len());
    canonical(&v, 0, &mut encoded)?;
    if encoded.as_bytes() != raw {
        return Err(INVALID);
    }
    let hash = Sha256::new()
        .chain_update(profile.as_bytes())
        .chain_update([0u8])
        .chain_update(raw)
        .finalize();
    Ok(format!("sha256:{}", hex::encode(hash)))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shared_wire_vectors() {
        let cases: Value =
            serde_json::from_str(include_str!("../../contracts/portable-vectors.json")).unwrap();
        for c in cases.as_array().unwrap() {
            let input = hex::decode(c["hex"].as_str().unwrap()).unwrap();
            let got = wire_digest(c["profile"].as_str().unwrap(), &input);
            assert_eq!(got.as_deref().ok(), c["digest"].as_str(), "{}", c["name"]);
        }
    }
}
