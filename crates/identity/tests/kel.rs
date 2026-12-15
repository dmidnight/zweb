use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ml_dsa::{MlDsa65, Seed, Signature, Signer, SigningKey};
use serde_json::{Value, json};
use web5_identity::*;

fn key(n: u8) -> Public {
    public(&[n; 32]).unwrap()
}
fn signature(n: u8, message: &[u8]) -> String {
    let signature: Signature<MlDsa65> = SigningKey::from_seed(&Seed::from([n; 32])).sign(message);
    B64.encode(signature.encode())
}
fn fixture() -> Value {
    serde_json::from_str(include_str!("../fixtures/solo.json")).unwrap()
}

#[test]
fn typescript_roundtrip() {
    let reference = fixture();
    let first = create(&[1; 32], &key(2)).unwrap();
    let second = rotate(&first, &[2; 32], &key(3)).unwrap();
    assert_eq!(second, reference);
    let state = verify(&reference).unwrap();
    assert_eq!(state["version"], 2);
    assert_eq!(state["did"], first["did"]);
    assert!(valid_did(first["did"].as_str().unwrap()));
    assert_eq!(
        state["keys"],
        json!([B64.encode(key(1)), B64.encode(key(2))])
    );
    assert_eq!(
        state["document"]["verificationMethod"][0]["publicKeyJwk"],
        json!({"alg":"ML-DSA-65","kty":"AKP","pub":B64.encode(key(2))})
    );
    assert_eq!(
        state["document"]["authentication"][0],
        format!(
            "{}#IB9YAzlF8xnD_yhniQ3PdsntMVxfvizAEgnjOlbZnGR8",
            state["did"].as_str().unwrap()
        )
    );
    assert_eq!(
        state["head"],
        "IDZFRl3pCGWlB-nEsMdxeJdmQkH1ORVH2d1mJu_BiAwC"
    );
    let third = rotate(&reference, &[3; 32], &key(4)).unwrap();
    assert_eq!(verify(&third).unwrap()["version"], 3);
}

#[test]
fn rejects_malformed_and_ambiguous() {
    let reference = fixture();
    for (pointer, value) in [
        ("/profile", json!("other")),
        (
            "/did",
            json!(format!("{}#extra", reference["did"].as_str().unwrap())),
        ),
        ("/events/1/sig", reference["events"][0]["sig"].clone()),
        ("/events/0/sig", json!(B64.encode([0; 64]))),
        ("/events/0/sig", json!(B64.encode([0; 3309]))),
        (
            "/events/0/sig",
            json!(format!(
                "{}=",
                reference["events"][0]["sig"].as_str().unwrap()
            )),
        ),
        (
            "/events/0/raw",
            json!(format!(
                "{} ",
                reference["events"][0]["raw"].as_str().unwrap()
            )),
        ),
        ("/events/0/raw", json!("x".repeat(4097))),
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
    assert!(!valid_digest(&format!("I_{}", "a".repeat(42))));
    assert!(!valid_did(&format!("{PREFIX}I_{}", "a".repeat(42))));
    assert!(!valid_did(&format!("{PREFIX}I{}=", "a".repeat(42))));
}

#[test]
fn refuses_uncommitted_keys_and_reuse_even_if_signed() {
    let reference = fixture();
    assert!(create(&[0; 32], &key(1)).is_err());
    assert!(create(&[1; 32], &key(1)).is_err());
    assert!(create(&[1; 32], &[0; 1952]).is_err());
    assert!(rotate(&reference, &[4; 32], &key(5)).is_err());
    assert!(rotate(&reference, &[3; 32], &key(1)).is_err());
    let aid = &reference["did"].as_str().unwrap()[PREFIX.len()..];
    for (n, next, seq, prior) in [
        (4, 3, 1, aid),
        (2, 1, 1, aid),
        (2, 3, 2, aid),
        (2, 3, 1, "IABXiQPAr0ONpcdGkRcVJU-NHzZlT612W0O0VxxQgBMT"),
    ] {
        let mut bad = reference.clone();
        let raw = rotation(aid, seq, prior, &key(n), &key(next));
        let sig = signature(n, raw.as_bytes());
        assert!(verify_signature(&B64.encode(key(n)), raw.as_bytes(), &sig));
        bad["events"][1] = json!({"raw":raw,"sig":sig});
        assert!(verify(&bad).is_err());
    }
}

#[test]
fn full_history_fits_transport_and_rejects_overflow() {
    let mut history = fixture();
    let aid = history["did"].as_str().unwrap()[PREFIX.len()..].to_owned();
    let mut head = verify(&history).unwrap()["head"]
        .as_str()
        .unwrap()
        .to_owned();
    for i in 2..MAX_EVENTS {
        let signer = (i + 1) as u8;
        let raw = rotation(&aid, i, &head, &key(signer), &key(signer + 1));
        head = serde_json::from_str::<Value>(&raw).unwrap()["d"]
            .as_str()
            .unwrap()
            .to_owned();
        let sig = signature(signer, raw.as_bytes());
        history["events"]
            .as_array_mut()
            .unwrap()
            .push(json!({"raw":raw,"sig":sig}));
    }
    assert_eq!(verify(&history).unwrap()["head"], head);
    // The ordinary HTTP endpoint limits the complete update to 1 MiB.
    let update = json!({
        "approvalId":"x".repeat(43),
        "previous":head,
        "published":true,
        "proof":"x".repeat(SIGNATURE_CHARS),
        "bundle":history
    });
    assert!(serde_json::to_vec(&update).unwrap().len() < 1 << 20);
    assert_eq!(
        rotate(&history, &[129; 32], &key(130)).unwrap_err(),
        "History full"
    );
}
