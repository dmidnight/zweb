//! A spend instruction records organizational consent, never custody. Handed-off
//! instructions remain encumbered until independently reconciled, even after expiry.
use crate::{common::*, orchard, zebra};
use std::collections::HashSet;
const DAY: i64 = 86_400_000;
const MAX: i64 = 2_100_000_000_000_000;
const TABLE: &str = "treasurySpends";

fn amount(v: &V) -> Result<i64> {
    let s = text(v);
    let n = s.parse::<i64>().unwrap_or(-1);
    require(
        (1..=MAX).contains(&n) && s == n.to_string(),
        "Use a positive integer decimal zatoshi string.",
    )?;
    Ok(n)
}
fn bound(package: &V) -> Result<i64> {
    let cost = amount(&package["amount"])? + amount(&package["maxFee"])?;
    require(cost <= MAX, "Amount plus fee exceeds monetary range.")?;
    Ok(cost)
}
fn identifier(x: &str) -> bool {
    x.len() == 64
        && x.bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}
fn missing() -> Error {
    err(404, "Spend instruction not found.")
}
fn row<'a>(db: &'a V, realm: &str, id: &str) -> Result<&'a V> {
    find(&db[TABLE], "id", id)
        .filter(|s| s["package"]["realm"] == realm)
        .ok_or_else(missing)
}
fn live(s: &V, time: i64) -> bool {
    matches!(text(&s["status"]), "pending" | "approved")
        && parse_time(&s["package"]["expiresAt"]) > time
}
fn exposure(s: &V, time: i64) -> Result<i64> {
    match text(&s["status"]) {
        "cancelled" => Ok(0),
        "pending" | "approved" if !live(s, time) => Ok(0),
        "settled" if parse_time(&s["settledAt"]) <= time - DAY => Ok(0),
        "settled" => Ok(amount(&s["package"]["amount"])? + amount(&s["receipt"]["fee"])?),
        "pending" | "approved" | "exported" => bound(&s["package"]),
        _ => Err(err(409, "Reconcile unknown treasury instructions.")),
    }
}

use crate::{governance::actors_at, treasury};
use std::io::Read;
use std::os::unix::fs::PermissionsExt;

pub(crate) fn observer() -> Option<V> {
    let file = PathBuf::from(std::env::var_os("ZWEB_OBSERVER_JWK_FILE")?);
    let m = std::fs::symlink_metadata(&file).ok()?;
    if !file.is_absolute() || !m.is_file() || m.permissions().mode() & 0o022 != 0 || m.len() > 2048
    {
        return None;
    }
    let mut bytes = Vec::new();
    std::fs::File::open(file)
        .ok()?
        .take(2049)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > 2048 {
        return None;
    }
    let k: V = serde_json::from_slice(&bytes).ok()?;
    if k != public_jwk(&k) || k["kty"] != "EC" || k["crv"] != "P-256" {
        return None;
    }
    let mut raw = vec![4];
    for coord in ["x", "y"] {
        let b = unb64(text(&k[coord])).ok()?;
        if b.len() != 32 || k[coord] != b64(&b) {
            return None;
        }
        raw.extend(b);
    }
    p256::ecdsa::VerifyingKey::from_sec1_bytes(&raw).ok()?;
    Some(k)
}
pub fn observer_ready() -> bool {
    observer().is_some()
}

fn officer(db: &V, vault: &V, user: &str) -> bool {
    let Some(book) = find(&db["organizations"], "realm", text(&vault["realm"])) else {
        return false;
    };
    let people = actors_at(&book["state"]["governance"], &now());
    find(&people, "id", user).is_some_and(|p| {
        p["kind"] == "person"
            && (has(&p["roles"], "owner")
                || has(&vault["signers"], user)
                    && ["board", "director", "custodian"]
                        .iter()
                        .any(|role| has(&p["roles"], role)))
    })
}
fn view(s: &V, time: i64) -> V {
    let mut v = omit(
        s,
        &["proofs", "handoffProof", "reconcileProof", "cancelProof"],
    );
    if matches!(text(&s["status"]), "pending" | "approved") && !live(s, time) {
        v["status"] = json!("expired")
    }
    v
}
pub fn payments(db: &V, user: &str) -> Vec<V> {
    let time = millis();
    arr(&db[TABLE])
        .iter()
        .rev()
        .filter(|s| {
            let p = &s["package"];
            treasury::vault(db, text(&p["realm"]), text(&p["vault"]))
                .is_ok_and(|v| officer(db, v, user))
        })
        .map(|s| view(s, time))
        .collect()
}
fn budget(db: &V, vault: &V, p: &V, time: i64) -> Result<()> {
    let mut remaining = amount(&vault["dailyLimit"])?;
    for s in arr(&db[TABLE]).iter().filter(|s| {
        s["package"]["realm"] == p["realm"]
            && s["package"]["vault"] == p["vault"]
            && s["id"] != p["id"]
    }) {
        remaining = remaining
            .checked_sub(exposure(s, time)?)
            .ok_or_else(|| err(409, "Spending policy exceeded."))?;
    }
    check(
        bound(p)? <= remaining,
        409,
        "Insufficient rolling vault allowance including fees and reservations.",
    )
}

fn proposal(v: &V, f: &V, time: i64) -> Result<V> {
    let reason = text(&f["reason"]);
    let until = parse_time(&f["expiresAt"]);
    let height = num(&f["expiryHeight"]);
    require(
        !reason.is_empty()
            && reason == reason.trim()
            && reason.chars().count() <= 240
            && !reason.chars().any(|c| {
                c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}')
            }),
        "Enter a reason (1–240 characters).",
    )?;
    require(
        time < until && until <= time + DAY && (3_428_143..=i32::MAX as i64).contains(&height),
        "Choose a future expiry within 24 hours and a valid block height.",
    )?;
    require(
        orchard::valid_address(text(&f["recipient"])),
        "Use a mainnet shielded receiver.",
    )?;
    let p = json!({"id":uuid(),"profile":"zweb.vault.payment/1","realm":v["realm"],"vault":v["id"],
 "vaultFingerprint":v["receiver"],"groupKey":v["groupKey"],"policyDigest":v["digest"],
 "recipient":f["recipient"],"amount":f["amount"],"maxFee":f["maxFee"],"reason":reason,
 "expiryHeight":height,"expiresAt":iso(until),"network":"zcash:mainnet","asset":"ZEC","threshold":v["threshold"]});
    bound(&p)?;
    Ok(p)
}
fn matched<'a>(db: &'a V, v: &V, f: &V) -> Result<&'a V> {
    let s = row(db, text(&v["realm"]), text(&f["id"]))?;
    let p = &s["package"];
    check(
        p["id"] == s["id"]
            && s["digest"] == f["digest"]
            && s["digest"] == hash(p)
            && p["vault"] == v["id"]
            && p["policyDigest"] == v["digest"]
            && p["vaultFingerprint"] == v["receiver"]
            && p["groupKey"] == v["groupKey"]
            && p["threshold"] == v["threshold"],
        409,
        "Payment or vault terms changed.",
    )?;
    Ok(s)
}
fn eligible(db: &V, v: &V, user: &str, s: &V) -> Result<()> {
    check(
        treasury::is_signer(db, v, user),
        403,
        "Current vault signer required.",
    )?;
    if s["migration"].is_string() {
        let next = treasury::sweep_target(db, v, &s["package"]["recipient"])?;
        check(s["migration"] == next["id"], 409, "Replacement changed.")
    } else {
        check(treasury::active(db, v), 403, "Active vault required.")
    }
}
fn quorum(db: &V, v: &V, s: &V) -> Result<bool> {
    let ids = arr(&s["approvals"]);
    let mut controls = HashSet::new();
    let book = find(&db["organizations"], "realm", text(&v["realm"])).ok_or_else(missing)?;
    let people = actors_at(&book["state"]["governance"], &now());
    for a in ids {
        eligible(db, v, text(a), s)?;
        let person = find(&people, "id", text(a)).ok_or_else(missing)?;
        let control = text(&person["controller"]);
        check(
            !control.is_empty() && controls.insert(control),
            409,
            "A different controller must approve.",
        )?;
    }
    Ok(num(&v["threshold"]) >= 2 && ids.len() as i64 >= num(&v["threshold"]))
}

pub(crate) fn evidence(s: &V, f: &V) -> Result<V> {
    let tx = text(&f["transaction"]);
    require(
        identifier(tx) && amount(&f["fee"])? <= amount(&s["package"]["maxFee"])?,
        "Invalid transaction or fee.",
    )?;
    let receipt = json!({"profile":"zweb.vault.settlement/1","digest":s["digest"],"transaction":tx,"fee":f["fee"]});
    check(
        verify_es256(
            &s["observer"],
            canonical(&receipt).as_bytes(),
            text(&f["signature"]),
        ),
        403,
        "Independent observer signature required.",
    )?;
    Ok(receipt)
}
fn finality(db: &V, s: &mut V, f: &V, chain: &V, now_ms: i64) -> Result<()> {
    let receipt = evidence(s, f)?;
    check(
        s["status"] == "exported"
            && chain["transaction"] == receipt["transaction"]
            && identifier(text(&chain["blockHash"]))
            && num(&chain["height"]) > num(&s["handoffHeight"])
            && num(&chain["height"]) <= num(&s["package"]["expiryHeight"])
            && num(&chain["confirmations"]) >= 10,
        409,
        "Confirmed spend outside approval window.",
    )?;
    check(
        !arr(&db[TABLE])
            .iter()
            .any(|v| v["receipt"]["transaction"] == receipt["transaction"]),
        409,
        "Spend already reconciled.",
    )?;
    s["receipt"] = merge(&receipt, &json!({"chain":chain,"signature":f["signature"]}));
    s["status"] = json!("settled");
    s["settledAt"] = json!(iso(now_ms));
    Ok(())
}
fn fields(op: &str, f: &V) -> Result<()> {
    let keys: &[&str] = match op {
        "propose" => &[
            "realm",
            "vaultId",
            "recipient",
            "amount",
            "maxFee",
            "reason",
            "expiryHeight",
            "expiresAt",
        ],
        "approve" | "cancel" | "handoff" => &["realm", "vaultId", "id", "digest"],
        "reconcile" => &[
            "realm",
            "vaultId",
            "id",
            "digest",
            "transaction",
            "fee",
            "signature",
        ],
        _ => return Err(missing()),
    };
    require(
        f.as_object()
            .is_some_and(|m| m.len() == keys.len() && keys.iter().all(|k| m.contains_key(*k))),
        "Unexpected spend fields.",
    )
}
pub fn handle(r: &Request, op: &str) -> Result<V> {
    let f = &r.input;
    fields(op, f)?;
    let realm = text(&f["realm"]);
    let id = text(&f["vaultId"]);
    let user = text(&r.user["id"]);
    // Authenticate and preflight expensive remote observations on a read snapshot.
    // A second authorization inside the writer transaction consumes the approval.
    let chain = if matches!(op, "handoff" | "reconcile") {
        let mut db = r.store.read()?;
        r.authorize(&mut db)?;
        let v = treasury::vault(&db, realm, id)?;
        check(officer(&db, v, user), 403, "Officer required.")?;
        let s = matched(&db, v, f)?;
        if op == "handoff" {
            eligible(&db, v, user, s)?;
            check(
                s["status"] == "approved" && live(s, millis()) && quorum(&db, v, s)?,
                409,
                "A live approved payment is required.",
            )?;
            json!({"tip":zebra::chain_tip()?,"observer":observer().ok_or_else(||err(503,"Set a trusted observer before handoff."))?})
        } else {
            check(s["status"] == "exported", 409, "No unreconciled handoff.")?;
            evidence(s, f)?;
            zebra::confirmed_spend(text(&f["transaction"]))?
        }
    } else {
        V::Null
    };
    r.store.update(|db| {
        let proof = r.authorize(db)?;
        commit(db, user, op, f, proof, &chain)
    })
}
fn commit(db: &mut V, user: &str, op: &str, f: &V, proof: V, chain: &V) -> Result<V> {
    let realm = text(&f["realm"]);
    let id = text(&f["vaultId"]);
    let time = millis();
    let v = treasury::vault(db, realm, id)?;
    check(officer(db, v, user), 403, "Officer required.")?;
    let s = if op == "propose" {
        check(
            treasury::is_signer(db, v, user),
            403,
            "Current signer required.",
        )?;
        let p = proposal(v, f, time)?;
        budget(db, v, &p, time)?;
        let mut row = json!({"id":p["id"],"package":p,"digest":hash(&p),"createdAt":iso(time),"proposer":user,"status":"pending","approvals":[user],"proofs":[proof]});
        if !treasury::active(db, v) {
            let next = treasury::sweep_target(db, v, &p["recipient"])?;
            row["migration"] = next["id"].clone();
        }
        row
    } else {
        let mut s = matched(db, v, f)?.clone();
        match op {
            "cancel" => {
                check(
                    matches!(text(&s["status"]), "pending" | "approved"),
                    409,
                    "Only unexported requests can be cancelled.",
                )?;
                s["status"] = json!("cancelled");
                s["cancelledAt"] = json!(iso(time));
                s["cancelProof"] = proof;
            }
            "approve" | "handoff" => {
                eligible(db, v, user, &s)?;
                check(live(&s, time), 409, "Instruction expired or closed.")?;
                budget(db, v, &s["package"], time)?;
                if op == "approve" {
                    check(
                        s["status"] == "pending" && !has(&s["approvals"], user),
                        409,
                        "Already approved or closed.",
                    )?;
                    push(&mut s["approvals"], json!(user));
                    push(&mut s["proofs"], proof);
                    if quorum(db, v, &s)? {
                        s["status"] = json!("approved")
                    }
                } else {
                    check(
                        s["status"] == "approved" && quorum(db, v, &s)?,
                        409,
                        "Quorum required.",
                    )?;
                    let tip = num(&chain["tip"]);
                    let height = num(&s["package"]["expiryHeight"]);
                    check(
                        tip < height && height <= tip + 1440,
                        409,
                        "Choose a block expiry within 1440 blocks of the current tip.",
                    )?;
                    if s["migration"].is_string() {
                        let next = treasury::sweep_target(db, v, &s["package"]["recipient"])?;
                        check(
                            next["closureObserver"] == chain["observer"],
                            409,
                            "Review changed observer.",
                        )?;
                    }
                    s["status"] = json!("exported");
                    s["observer"] = chain["observer"].clone();
                    s["handoffHeight"] = chain["tip"].clone();
                    s["exportedAt"] = json!(iso(time));
                    s["handoffProof"] = proof;
                }
            }
            "reconcile" => {
                finality(db, &mut s, f, chain, time)?;
                s["reconcileProof"] = proof;
            }
            _ => return Err(missing()),
        }
        s
    };
    let out = view(&s, time);
    if op == "propose" {
        push(&mut db[TABLE], s)
    } else {
        let stored = db[TABLE]
            .as_array_mut()
            .and_then(|a| a.iter_mut().find(|v| v["id"] == s["id"]))
            .ok_or_else(missing)?;
        *stored = s;
    }
    Ok(json!({"spend":out}))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn vault() -> V {
        json!({"id":"v","realm":"r","receiver":"01".repeat(32),"groupKey":"42".repeat(32),"digest":"sha256:binding","threshold":2,"dailyLimit":"1000"})
    }
    fn input(at: i64) -> V {
        json!({"realm":"r","vaultId":"v","amount":"650","maxFee":"50","reason":"Infrastructure",
 "recipient":"u1p09xfn8mkr59jkwv0newkt84fhl65yfun53sa0jwdjq25f9dfl3r08fxtpf8np0cvsmnukzknmt398yr7lm77lk2sq3lfg8wp5852c2x",
 "expiryHeight":4_000_020,"expiresAt":iso(at+60000)})
    }
    #[test]
    fn proposal_binding_and_rejection() {
        let time = millis();
        let f = input(time);
        let v = vault();
        fields("propose", &f).unwrap();
        let p = proposal(&v, &f, time).unwrap();
        assert_eq!(p["vaultFingerprint"], v["receiver"]);
        assert_eq!(p["policyDigest"], v["digest"]);
        assert_eq!(bound(&p).unwrap(), 700);
        for (key, value) in [
            ("amount", json!("0650")),
            ("maxFee", json!(20)),
            ("recipient", json!("not_a_destination")),
            ("expiryHeight", json!(-1)),
            ("expiresAt", json!(iso(time))),
            ("amount", json!(MAX.to_string())),
        ] {
            let mut bad = f.clone();
            bad[key] = value;
            assert!(proposal(&v, &bad, time).is_err())
        }
        let d = json!({"id":p["id"],"digest":hash(&p)});
        let mut db = json!({"treasurySpends":[merge(&d,&json!({"package":p}))]});
        matched(&db, &v, &d).unwrap();
        db[TABLE][0]["package"]["amount"] = json!("42");
        assert!(matched(&db, &v, &d).is_err());
    }
    #[test]
    fn unresolved_handoff_blocks_budget_indefinitely() {
        let t = millis();
        let v = vault();
        let p = proposal(&v, &input(t), t).unwrap();
        let mut db = json!({"treasurySpends":[{"id":"another","package":p,"status":"approved"}]});
        assert!(budget(&db, &v, &p, t).is_err());
        budget(&db, &v, &p, t + 60000).unwrap();
        db[TABLE][0]["status"] = json!("exported");
        assert!(budget(&db, &v, &p, t + DAY * 10).is_err());
        db[TABLE][0]["status"] = json!("settled");
        db[TABLE][0]["settledAt"] = json!(iso(t));
        db[TABLE][0]["receipt"] = json!({"fee":"40"});
        assert!(budget(&db, &v, &p, t + DAY - 1).is_err());
        budget(&db, &v, &p, t + DAY).unwrap();
    }
    #[test]
    fn independent_observer_signature_and_chain_are_both_required() {
        let t = millis();
        let p = proposal(&vault(), &input(t), t).unwrap();
        let k = gen_jwk();
        let digest = hash(&p);
        let mut s = json!({"status":"exported","package":p,"digest":digest,"observer":public_jwk(&k),"handoffHeight":4_000_000});
        let tx = "ab".repeat(32);
        let body = json!({"profile":"zweb.vault.settlement/1","digest":digest,"transaction":tx,"fee":"23"});
        let sig = sign_es256(&k, canonical(&body).as_bytes()).unwrap();
        let f = json!({"transaction":tx,"fee":"23","signature":sig});
        let chain = json!({"height":4_000_001,"blockHash":"cd".repeat(32),"transaction":tx,"confirmations":10});
        let db = json!({});
        for bad in [
            json!({"transaction":"ef".repeat(32)}),
            json!({"fee":"24"}),
            json!({"signature":"invalid"}),
        ] {
            assert!(finality(&db, &mut s, &merge(&f, &bad), &chain, t).is_err());
        }
        for bad in [
            json!({"confirmations":9}),
            json!({"height":4_000_000}),
            json!({"height":4_000_021}),
        ] {
            assert!(finality(&db, &mut s, &f, &merge(&chain, &bad), t).is_err());
        }
        let mut replay = s.clone();
        finality(&db, &mut s, &f, &chain, t).unwrap();
        assert!(finality(&json!({"treasurySpends":[s]}), &mut replay, &f, &chain, t).is_err());
        assert_eq!(s["status"], "settled");
    }
    #[test]
    fn officer_quorum_succession_and_handoff_are_atomic() {
        let people = json!([{"id":"a","kind":"person","roles":["owner"],"controller":"first"},{"id":"b","kind":"person","roles":["custodian"],"controller":"second"}]);
        let roster = json!([{"user":"a","role":"owner","epoch":0,"controller":"first"},{"user":"b","role":"custodian","epoch":0,"controller":"second"}]);
        let v = merge(
            &vault(),
            &json!({"status":"active","constitution":1,"appointments":roster,"signers":["a","b"]}),
        );
        let mut db = json!({"providerVaults":[v],"organizations":[{"realm":"r","state":{"governance":{"formed":true,"actors":people,"version":1}}}]});
        let submit = |db: &mut V, user: &str, op: &str, f: &V| {
            commit(
                db,
                user,
                op,
                f,
                json!({"passkey":user}),
                &json!({"tip":4_000_000,"observer":public_jwk(&gen_jwk())}),
            )
        };
        let body = input(millis());
        let s = submit(&mut db, "a", "propose", &body).unwrap()["spend"].clone();
        let action = json!({"realm":"r","vaultId":"v","id":s["id"],"digest":s["digest"]});
        assert!(submit(&mut db, "a", "approve", &action).is_err());
        assert!(submit(&mut db, "b", "handoff", &action).is_err());
        assert!(submit(&mut db, "b", "propose", &body).is_err());
        assert!(payments(&db, "unrelated").is_empty());
        assert_eq!(
            submit(&mut db, "b", "approve", &action).unwrap()["spend"]["status"],
            "approved"
        );
        let mut stale = db.clone();
        stale["organizations"][0]["state"]["governance"]["epochs"]
            [canonical(&json!(["b", "custodian"]))] = json!(1);
        assert!(submit(&mut stale, "a", "handoff", &action).is_err());
        submit(&mut stale, "a", "cancel", &action).unwrap();
        let export = submit(&mut db, "a", "handoff", &action).unwrap();
        assert_eq!(export["spend"]["status"], "exported");
        assert_eq!(export["spend"]["package"], s["package"]);
        assert!(export["spend"].get("proofs").is_none());
        assert!(submit(&mut db, "a", "handoff", &action).is_err());
        assert!(submit(&mut db, "b", "cancel", &action).is_err());
    }
}
