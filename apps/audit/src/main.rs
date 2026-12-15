mod graph;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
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
    let data = B64.decode(text(v)).expect("bad base64url");
    assert!(data.len() == n, "wrong key or signature length");
    data
}
fn key(v: &V) -> VerifyingKey {
    assert!(
        v["kty"] == "EC" && v["crv"] == "P-256" && v.get("d").is_none(),
        "invalid public key"
    );
    VerifyingKey::from_sec1_bytes(&[vec![4], bytes(&v["x"], 32), bytes(&v["y"], 32)].concat())
        .expect("invalid curve point")
}
fn verify(key: &VerifyingKey, v: &V, sig: &V) {
    key.verify(
        canonical(v).as_bytes(),
        &Signature::from_slice(&bytes(sig, 64)).expect("invalid signature"),
    )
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
    let mut keys = vec![(pin, key(&b["publicKey"]))];
    if let Some(h) = b.get("keyHistory") {
        let chain = h.as_array().expect("missing key history");
        assert!(
            !chain.is_empty() && chain[0]["kid"] == pin && chain[0]["publicKey"] == b["publicKey"],
            "missing root"
        );
        for entry in &chain[1..] {
            let kid = text(&entry["kid"]);
            let jwk = &entry["publicKey"];
            assert!(
                hash(jwk) == kid && !keys.iter().any(|k| k.0 == kid),
                "bad rotation key"
            );
            let prev = keys.last().unwrap();
            let cert = json!({"type":"web5.rotate.v1","purpose":"journal","previousKid":prev.0,"kid":kid,"publicKey":jwk});
            let tr = &entry["transition"];
            assert!(tr["body"] == cert, "invalid rotation");
            verify(&prev.1, &cert, &tr["signature"]);
            keys.push((kid, key(jwk)));
        }
    }
    let events = b["events"].as_array().expect("missing events");
    let mut previous = V::Null;
    let mut generation = 0;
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
        generation += keys[generation..]
            .iter()
            .position(|k| k.0 == kid)
            .expect("unknown or rolled back signer");
        verify(&keys[generation].1, body, &e["signature"]);
        previous = json!(hash(body));
        assert!(previous == e["digest"], "digest mismatch");
    }
    assert!(
        generation + 1 == keys.len() && b["head"] == previous,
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
    verify(&keys[generation].1, &summary, &b["seal"]);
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
