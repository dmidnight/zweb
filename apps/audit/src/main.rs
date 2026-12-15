mod graph;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature, Verifier, VerifyingKey};
use serde::{
    de::{Error, MapAccess, SeqAccess, Visitor},
    Deserialize, Deserializer,
};
use serde_json::{json, Value as V};
use sha2::{Digest, Sha256};
use std::{collections::HashSet, env, fmt, fs::File, io::Read};
use time::{format_description::well_known::Rfc3339, macros::format_description, OffsetDateTime};

fn canonical_time(dt: OffsetDateTime) -> String {
    if dt.offset().is_utc() {
        dt.format(format_description!(
            "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]Z"
        ))
        .unwrap()
    } else {
        dt.format(format_description!(
            "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3][offset_hour sign:mandatory]:[offset_minute]"
        )).unwrap()
    }
}

struct Strict(V);
struct Decode;
impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(Decode)
    }
}
impl<'de> Visitor<'de> for Decode {
    type Value = Strict;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("strict JSON")
    }
    fn visit_unit<E>(self) -> Result<Strict, E> {
        Ok(Strict(V::Null))
    }
    fn visit_str<E>(self, s: &str) -> Result<Strict, E> {
        Ok(Strict(V::from(s)))
    }
    fn visit_bool<E>(self, x: bool) -> Result<Strict, E> {
        Ok(Strict(V::from(x)))
    }
    fn visit_i64<E: Error>(self, x: i64) -> Result<Strict, E> {
        self.visit_f64(x as f64)
    }
    fn visit_u64<E: Error>(self, x: u64) -> Result<Strict, E> {
        self.visit_f64(x as f64)
    }
    fn visit_f64<E: Error>(self, x: f64) -> Result<Strict, E> {
        if x.abs() >= 9007199254740992. {
            return Err(E::custom("unsafe number"));
        }
        Ok(Strict(if x.fract() == 0. {
            json!(x as i64)
        } else {
            json!(x)
        }))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Strict, A::Error> {
        let mut out = vec![];
        while let Some(Strict(x)) = a.next_element()? {
            out.push(x)
        }
        Ok(Strict(V::Array(out)))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Strict, A::Error> {
        let mut out = serde_json::Map::new();
        while let Some(k) = m.next_key::<String>()? {
            if out.contains_key(&k) {
                return Err(A::Error::custom("duplicate property"));
            }
            out.insert(k, m.next_value::<Strict>()?.0);
        }
        Ok(Strict(V::Object(out)))
    }
}

fn canonical(v: &V) -> String {
    match v {
        V::Array(a) => format!(
            "[{}]",
            a.iter().map(canonical).collect::<Vec<_>>().join(",")
        ),
        V::Object(m) => {
            let mut keys = m.keys().collect::<Vec<_>>();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            format!(
                "{{{}}}",
                keys.into_iter()
                    .map(|k| format!("{}:{}", json!(k), canonical(&m[k])))
                    .collect::<Vec<_>>()
                    .join(",")
            )
        }
        V::Number(n) if n.is_f64() => {
            let x = n.as_f64().unwrap();
            if x.abs() < 1e-6 {
                format!("{x:e}")
            } else {
                x.to_string()
            }
        }
        _ => v.to_string(),
    }
}
fn hash(v: &V) -> String {
    format!("sha256:{:x}", Sha256::digest(canonical(v)))
}
fn text(v: &V) -> &str {
    v.as_str().filter(|s| !s.is_empty()).expect("expected text")
}
fn bytes(v: &V, n: usize) -> Vec<u8> {
    let encoded = text(v);
    assert_eq!(encoded.len(), (n * 8).div_ceil(6), "wrong encoded length");
    let data = B64.decode(encoded).expect("bad base64url");
    assert!(data.len() == n, "wrong key or signature length");
    data
}
fn key(v: &V) -> VerifyingKey<MlDsa65> {
    assert!(
        v.as_object().is_some_and(|jwk| jwk.len() == 3)
            && v["kty"] == "AKP"
            && v["alg"] == "ML-DSA-65",
        "invalid ML-DSA-65 public key"
    );
    let raw = bytes(&v["pub"], 1952);
    assert!(raw.iter().any(|b| *b != 0), "zero public key");
    let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(raw.as_slice()).expect("bad key");
    VerifyingKey::decode(&encoded)
}
fn verify(key: &VerifyingKey<MlDsa65>, v: &V, sig: &V) {
    let raw = bytes(sig, 3309);
    let proof = Signature::<MlDsa65>::try_from(raw.as_slice()).expect("invalid signature");
    key.verify(canonical(v).as_bytes(), &proof)
        .expect("signature mismatch")
}
fn audit(b: &V, pin: &str, head: Option<&str>) -> V {
    assert!(
        b["profile"] == "web5-local/1" && b["state"].is_object(),
        "invalid profile or state"
    );
    for k in b.as_object().unwrap().keys() {
        assert!(
            matches!(
                k.as_str(),
                "profile"
                    | "realm"
                    | "state"
                    | "head"
                    | "seal"
                    | "keyHistory"
                    | "witness"
                    | "publicKey"
                    | "events"
            ),
            "unknown unsigned field"
        )
    }
    let realm = text(&b["realm"]);
    assert!(hash(&b["publicKey"]) == pin, "root mismatch");
    // A decoded ML-DSA key includes a large expanded matrix. Keep only the
    // active one, even for exports containing many certified rotations.
    let mut signer = key(&b["publicKey"]);
    let mut signer_id = pin;
    let mut seen_keys = HashSet::from([pin]);
    let successors = if let Some(h) = b.get("keyHistory") {
        let chain = h.as_array().expect("missing key history");
        assert!(
            !chain.is_empty() && chain[0] == json!({"kid":pin, "publicKey":b["publicKey"]}),
            "missing root"
        );
        &chain[1..]
    } else {
        &[][..]
    };
    let mut successors = successors.iter();
    let events = b["events"].as_array().expect("missing events");
    let mut previous = V::Null;
    let mut seen = HashSet::new();
    for (i, e) in events.iter().enumerate() {
        let body = &e["body"];
        assert!(
            e.as_object().unwrap().len() == 3
                && body["seq"] == i + 1
                && body["realm"] == realm
                && body.get("previous") == Some(&previous),
            "broken chain"
        );
        assert!(
            seen.insert(text(&body["id"])) && body["command"].is_object(),
            "duplicate or malformed event"
        );
        text(&body["actor"]);
        let d = text(&body["stateDigest"]);
        assert!(
            d.len() == 71
                && d.starts_with("sha256:")
                && d[7..]
                    .bytes()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
            "bad commitment"
        );
        let ts = text(&body["time"]);
        assert!(
            canonical_time(OffsetDateTime::parse(ts, &Rfc3339).unwrap()) == ts,
            "noncanonical time"
        );
        let kid = body.get("signingKid").map(text).unwrap_or(pin);
        while signer_id != kid {
            assert!(!seen_keys.contains(kid), "rolled back signer");
            let entry = successors.next().expect("unknown signer");
            let next_id = text(&entry["kid"]);
            let jwk = &entry["publicKey"];
            assert!(
                entry.as_object().is_some_and(|obj| obj.len() == 3)
                    && hash(jwk) == next_id
                    && seen_keys.insert(next_id),
                "bad rotation key"
            );
            let cert = json!({"type":"web5.rotate.v1","purpose":"journal","previousKid":signer_id,"kid":next_id,"publicKey":jwk});
            let tr = &entry["transition"];
            assert!(
                tr.as_object().is_some_and(|obj| obj.len() == 2) && tr["body"] == cert,
                "invalid rotation"
            );
            verify(&signer, &cert, &tr["signature"]);
            signer = key(jwk);
            signer_id = next_id;
        }
        verify(&signer, body, &e["signature"]);
        previous = json!(hash(body));
        assert!(previous == e["digest"], "digest mismatch");
    }
    assert!(
        successors.len() == 0 && b["head"] == previous,
        "invalid head"
    );
    if let Some(h) = head {
        assert!(previous == h, "checkpoint mismatch")
    }
    assert!(
        events.last().expect("empty history")["body"]["stateDigest"] == hash(&b["state"]),
        "snapshot mismatch"
    );
    let mut summary =
        json!({"realm":realm,"profile":b["profile"],"head":previous,"count":events.len()});
    verify(&signer, &summary, &b["seal"]);
    summary["root"] = json!(pin);
    summary["checkpointCompared"] = json!(head.is_some());
    summary["verified"] = json!("journal integrity and final snapshot only");
    summary
}
fn main() {
    // Invalid input must never produce a positive report, even for a malformed nested value.
    std::panic::set_hook(Box::new(|why| {
        let msg = why
            .payload()
            .downcast_ref::<&str>()
            .copied()
            .unwrap_or("malformed data or invalid proof");
        eprintln!("Verification failed: {msg}");
    }));
    if std::panic::catch_unwind(run).is_err() {
        std::process::exit(1)
    }
}
fn run() {
    let args = env::args().skip(1).collect::<Vec<_>>();
    if !(2..=3).contains(&args.len()) {
        eprintln!(
            "web5-audit export.json trustedRoot [trustedHead] | web5-audit gates vectors.json"
        );
        std::process::exit(2)
    }
    let gates = args[0] == "gates";
    let mut input = Vec::new();
    let mut f = File::open(&args[gates as usize])
        .expect("input unavailable")
        .take((64 << 20) + 1);
    f.read_to_end(&mut input).unwrap();
    assert!(input.len() <= 64 << 20, "oversized input");
    let data = serde_json::from_slice::<Strict>(&input)
        .expect("invalid JSON")
        .0;
    let out = if gates {
        V::Array(
            data.as_array()
                .unwrap()
                .iter()
                .map(graph::evaluate)
                .collect(),
        )
    } else {
        audit(&data, &args[1], args.get(2).map(String::as_str))
    };
    println!("{out}");
}
#[test]
fn rejects_ambiguous_or_noncanonical_journal_keys() {
    let raw = B64.encode([1; 1952]);
    let mut ambiguous = raw.clone();
    // The same decoded bytes with a nonzero unused bit in the final sextet.
    assert_eq!(ambiguous.pop(), Some('E'));
    ambiguous.push('F');
    for invalid in [
        json!({"kty":"EC","crv":"P-256","x":"AA","y":"AA"}),
        json!({"kty":"AKP","alg":"ML-DSA-44","pub":raw}),
        json!({"kty":"AKP","alg":"ML-DSA-65","pub":raw,"priv":"unexpected"}),
        json!({"kty":"AKP","alg":"ML-DSA-65","pub":raw,"x":"unexpected"}),
        json!({"kty":"AKP","alg":"ML-DSA-65","pub":B64.encode([0;1952])}),
        json!({"kty":"AKP","alg":"ML-DSA-65","pub":ambiguous}),
        json!({"kty":"AKP","alg":"ML-DSA-65","pub":format!("{raw}=")}),
        json!({"kty":"AKP","alg":"ML-DSA-65","pub":B64.encode([1;1951])}),
    ] {
        assert!(std::panic::catch_unwind(|| key(&invalid)).is_err());
    }
}

#[test]
fn invalid_json() {
    for s in [
        r#"{"a":1,"\u0061":2}"#,
        r#""\ud800""#,
        r#""\ud800\u0000""#,
        "true false",
        "9007199254740992",
    ] {
        assert!(serde_json::from_str::<Strict>(s).is_err())
    }
}

#[test]
fn journal_time_retains_offset_and_exact_milliseconds() {
    for stamp in [
        "2024-02-29T23:59:59.001Z",
        "2024-02-29T00:00:00.000-05:00",
        "1969-12-31T23:59:59.999+01:30",
    ] {
        assert_eq!(
            canonical_time(OffsetDateTime::parse(stamp, &Rfc3339).unwrap()),
            stamp
        );
    }
}
