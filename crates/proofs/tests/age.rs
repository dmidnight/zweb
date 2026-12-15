use serde_json::{json, Value as V};
fn call(v: V) -> V {
    let raw = zweb_proofs::execute(&v.to_string()).unwrap_or_else(|_| panic!("{} failed", v["op"]));
    serde_json::from_str(&raw).unwrap()
}
fn reject(v: V) {
    assert!(
        zweb_proofs::execute(&v.to_string()).is_err(),
        "{} should fail",
        v["op"]
    )
}
#[test]
fn proof_bound_to_policy_and_secret() {
    let k = call(json!({"op":"keygen"}));
    let pk = &k["publicKey"];
    let nonce = call(json!({"op":"offer"}))["nonce"].clone();
    let b = call(json!({"op":"blind","publicKey":pk,"keyProof":k["keyProof"],"nonce":nonce}));
    let issue = json!({"op":"issue","publicKey":pk,"privateKey":k["privateKey"],"nonce":nonce,"request":b["request"],"today":"2026-01-01","birthDate":"2008-01-01","validUntil":"2026-01-15"});
    let mut rogue = issue.clone();
    rogue["request"]["blind"]["hidden_attributes"] = json!(["birth_date", "master_secret"]);
    reject(rogue);
    let c = call(json!({"op":"accept","publicKey":pk,"state":b["state"],"issued":call(issue)}));
    let now = 1767225600;
    let policy = json!({"audience":"https://example.org","nonce":"ab".repeat(32),"age":18,"purpose":"Restricted access","issuedAt":now,"expiresAt":now+120});
    let prove = json!({"op":"prove","publicKey":pk,"credential":c,"policy":policy,"now":now});
    let p = call(prove.clone());
    assert_ne!(p, call(prove.clone()));
    assert!(!p.to_string().contains("2008-01-01"));
    let verify = json!({"op":"verify","publicKey":pk,"policy":policy,"presentation":p,"now":now});
    assert_eq!(call(verify.clone()), json!({"valid":true}));
    for (k, x) in [
        ("nonce", json!("cd".repeat(32))),
        ("audience", json!("https://other.org")),
        ("purpose", json!("other")),
        ("age", json!(21)),
    ] {
        let mut t = verify.clone();
        t["policy"][k] = x;
        reject(t);
    }
    let mut t = verify.clone();
    t["now"] = json!(now + 120);
    reject(t);
    let mut t = verify;
    t["presentation"]["proofs"] = json!([]);
    reject(t);
    let mut t = prove.clone();
    t["policy"]["age"] = json!(21);
    reject(t);
    let mut t = prove.clone();
    t["credential"]["birthDate"] = json!("1990-01-01");
    reject(t);
    let mut t = prove;
    let later = now + 16 * 86400;
    t["now"] = json!(later);
    t["policy"]["issuedAt"] = json!(later);
    t["policy"]["expiresAt"] = json!(later + 120);
    reject(t);
}
