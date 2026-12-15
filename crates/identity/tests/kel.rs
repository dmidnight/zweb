use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use web5_identity::*;

fn public(n: u8) -> [u8; 32] {
    SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes()
}
fn external() -> Value {
    serde_json::from_str(include_str!("../fixtures/keripy.json")).unwrap()
}

#[test]
fn keripy_roundtrip() {
    let reference = external();
    let first = create(&[1; 32], &public(2)).unwrap();
    let second = rotate(&first, &[2; 32], &public(3)).unwrap();
    assert_eq!(second, reference);
    let state = verify(&reference).unwrap();
    assert_eq!(state["version"], 2);
    assert_eq!(state["did"], first["did"]);
    assert_eq!(
        state["keys"],
        json!([B64.encode(public(1)), B64.encode(public(2))])
    );
    assert_eq!(
        state["document"]["verificationMethod"][0]["publicKeyJwk"]["x"],
        B64.encode(public(2))
    );
    assert_eq!(
        state["head"],
        "IMNLya3M7pywGdRLEIp-VC2S4DYW_4BDDqedOBLtyHN4"
    );
    let third = rotate(&reference, &[3; 32], &public(4)).unwrap();
    assert_eq!(verify(&third).unwrap()["version"], 3);
}

#[test]
fn typescript_inception() {
    let zero = create(&[0; 32], &public(1)).unwrap();
    assert_eq!(
        zero["did"],
        "did:keri:ID4EwtGbzItv7OF2ihvpdy80Ld5HBLM3kHg3FAWicJhv"
    );
    assert_eq!(
        zero["events"][0]["sig"],
        "Pv00iz8qH3UNLV6uBMLl_S6jCMqNLMeYrYz6437sAHhMv7oSH0dFlftC1pNI6LH_iNWl4_J73nhoyvjlUn9UAw"
    );
}

#[test]
fn rejects_malformed_and_ambiguous() {
    let reference = external();
    for (pointer, value) in [
        ("/profile", json!("other")),
        (
            "/did",
            json!(format!("{}#extra", reference["did"].as_str().unwrap())),
        ),
        ("/events/1/sig", reference["events"][0]["sig"].clone()),
        (
            "/events/0/raw",
            json!(format!(
                "{} ",
                reference["events"][0]["raw"].as_str().unwrap()
            )),
        ),
        ("/events", json!([])),
        ("/events", Value::Array(vec![Value::Null; MAX_EVENTS + 1])),
    ] {
        let mut bad = reference.clone();
        *bad.pointer_mut(pointer).unwrap() = value;
        assert!(verify(&bad).is_err(), "{pointer}");
    }
    let mut extra = reference;
    extra["events"][1]["injected"] = json!(true);
    assert!(verify(&extra).is_err());
}

#[test]
fn refuses_uncommitted_keys_and_reuse_even_if_signed() {
    let reference = external();
    assert!(create(&[1; 32], &public(1)).is_err());
    assert!(create(&[1; 32], &[0; 32]).is_err());
    assert!(rotate(&reference, &[4; 32], &public(5)).is_err());
    assert!(rotate(&reference, &[3; 32], &public(1)).is_err());
    let aid = &reference["did"].as_str().unwrap()[9..];
    for (key, next, seq, prior) in [
        (4, 3, 1, aid),
        (2, 1, 1, aid),
        (2, 3, 2, aid),
        (2, 3, 1, "IABXiQPAr0ONpcdGkRcVJU-NHzZlT612W0O0VxxQgBMT"),
    ] {
        let mut bad = reference.clone();
        let raw = rotation(aid, seq, prior, &public(key), &public(next));
        let signature = SigningKey::from_bytes(&[key; 32]).sign(raw.as_bytes());
        let sig = B64.encode(signature.to_bytes());
        assert!(verify_signature(
            &B64.encode(public(key)),
            raw.as_bytes(),
            &sig
        ));
        bad["events"][1] = json!({"raw":raw,"sig":sig});
        assert!(verify(&bad).is_err());
    }
}
