//! Public catalog entries are a projection. Never publish application rows,
//! approvals, order data, contact openings or holder identifiers.
use crate::{
    common::*,
    contact, custody,
    dcx::{self, Issuer},
    governance::actors_at,
    marketpay,
    network::Network,
};
use subtle::ConstantTimeEq;
const DAY: i64 = 86_400_000;
const OFFERS: &str = "marketListings";
const APPS: &str = "marketApplications";
const CREDS: &str = "marketCredentials";
const CHANNELS: [&str; 4] = [
    "EmailReceipt",
    "SmsReceipt",
    "WhatsAppReceipt",
    "PostalReceipt",
];

fn missing() -> Error {
    err(404, "Marketplace item unavailable.")
}
fn item<'a>(db: &'a V, table: &str, id: &str) -> Result<&'a V> {
    find(&db[table], "id", id).ok_or_else(missing)
}
fn change<'a>(db: &'a mut V, table: &str, id: &str) -> Result<&'a mut V> {
    db[table]
        .as_array_mut()
        .and_then(|rows| rows.iter_mut().find(|v| v["id"] == id))
        .ok_or_else(missing)
}
fn owners(db: &V, user: &str) -> Vec<V> {
    let t = now();
    arr(&db["organizations"])
        .iter()
        .filter_map(|book| {
            let g = &book["state"]["governance"];
            let people = actors_at(g, &t);
            find(&people, "id", user)
                .filter(|a| a["kind"] == "person" && has(&a["roles"], "owner"))
                .map(|_| json!({"realm":book["realm"],"name":g["name"]}))
        })
        .collect()
}
fn owns(orgs: &[V], listing: &V) -> bool {
    orgs.iter().any(|o| o["realm"] == listing["realm"])
}
fn threshold(kind: &str) -> Option<i64> {
    match kind {
        "AgeAtLeast18" => Some(18),
        "AgeAtLeast21" => Some(21),
        "AgeAtLeast25" => Some(25),
        "AgeAtLeast65" => Some(65),
        _ => None,
    }
}
fn age_fresh(a: &V, at: i64) -> bool {
    let verified = parse_time(&a["evidence"]["verifiedAt"]);
    verified > 0 && verified <= at && at - verified < 300_000 && verified / DAY == at / DAY
}
fn age_ready(a: &V, o: &V, at: i64) -> bool {
    let Some(age) = threshold(text(&a["credentialType"])) else {
        return true;
    };
    let evidence = &a["evidence"];
    age_fresh(a, at)
        && evidence["method"] == "zweb.age.cl.v1"
        && evidence["age"] == age
        && evidence["issuerPin"] == o["ageIssuer"]
        && crate::marketage::pin().is_some_and(|pin| o["ageIssuer"] == pin)
}
fn needs_age(a: &V) -> bool {
    a["status"] == "proof" || (a["status"] == "eligible" && !age_fresh(a, millis()))
}
pub fn age_policy(db: &V, user: &str, id: &str) -> Result<(i64, String)> {
    let a = applicant(db, user, id)?;
    let o = &item(db, OFFERS, text(&a["offerId"]))?["offer"];
    let age = threshold(text(&o["credentialType"])).ok_or_else(missing)?;
    check(
        (active(o) || a["paidAwaitingProof"] == true)
            && needs_age(a)
            && a["credentialType"] == o["credentialType"],
        409,
        "Proof no longer required.",
    )?;
    Ok((age, text(&o["ageIssuer"]).to_owned()))
}
pub fn age_verified(db: &mut V, user: &str, id: &str, evidence: &V) -> Result<V> {
    let (age, pin) = age_policy(db, user, id)?;
    check(
        evidence["method"] == "zweb.age.cl.v1"
            && evidence["age"] == age
            && evidence["issuerPin"] == pin,
        409,
        "Age proof policy changed.",
    )?;
    let a = change(db, APPS, id)?;
    a["status"] = json!("eligible");
    a["evidence"] = evidence.clone();
    Ok(json!({"status":"eligible"}))
}
fn kind_ok(s: &str) -> bool {
    (3..=64).contains(&s.len())
        && s.as_bytes()[0].is_ascii_uppercase()
        && s.bytes().all(|c| c.is_ascii_alphanumeric())
        && !matches!(
            s,
            "VerifiableCredential"
                | "PasskeyEnrollmentCredential"
                | "ActiveEnrollmentCredential"
                | "MarketStatus"
        )
}
fn clean(x: &V, max: usize) -> bool {
    x.as_str().is_some_and(|s| {
        !s.is_empty()
            && s == s.trim()
            && s.chars().count() <= max
            && !s.chars().any(|c| {
                c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}')
            })
    })
}
fn terms(v: &V) -> bool {
    kind_ok(text(&v["credentialType"]))
        && clean(&v["title"], 100)
        && clean(&v["description"], 600)
        && text(&v["amount"])
            .parse::<u64>()
            .is_ok_and(|n| n <= 2_100_000_000_000_000 && v["amount"] == n.to_string())
}
fn destination(db: &V, f: &V) -> Result<Option<V>> {
    if f["amount"] == "0" {
        require(
            f.get("vaultId").is_none(),
            "Free offers cannot route payments.",
        )?;
        Ok(None)
    } else {
        require(f["vaultId"].is_string(), "Select a provider revenue vault.")?;
        crate::treasury::beneficiary(db, text(&f["realm"]), text(&f["vaultId"])).map(Some)
    }
}
fn routable(db: &V, o: &V) -> bool {
    if o["amount"] == "0" {
        return o.get("beneficiary").is_none();
    }
    crate::treasury::beneficiary(db, text(&o["realm"]), text(&o["beneficiary"]["id"]))
        .is_ok_and(|b| b == o["beneficiary"])
}
pub fn payee(db: &V, id: &str) -> Result<String> {
    let a = item(db, APPS, id)?;
    let o = &item(db, OFFERS, text(&a["offerId"]))?["offer"];
    check(
        a["amount"] != "0"
            && a["amount"] == o["amount"]
            && a["beneficiary"] == o["beneficiary"]
            && routable(db, o),
        409,
        "Provider vault unavailable or changed.",
    )?;
    Ok(text(&a["beneficiary"]["receiver"]).to_owned())
}
fn active(v: &V) -> bool {
    v["status"] == "active" && parse_time(&v["expiresAt"]) > millis()
}
pub fn signable(v: &V) -> bool {
    let origin = text(&v["origin"]);
    let key = &v["key"];
    let count = num(&v["ratingCount"]);
    let sum = num(&v["ratingSum"]);
    let start = parse_time(&v["createdAt"]);
    let paid = v["amount"] != "0";
    let b = &v["beneficiary"];
    if paid
        && !(b.as_object().is_some_and(|o| o.len() == 2)
            && uuid::Uuid::parse_str(text(&b["id"])).is_ok()
            && crate::orchard::valid_vault(text(&b["receiver"])))
    {
        return false;
    }
    let names = [
        "id",
        "realm",
        "organization",
        "title",
        "description",
        "credentialType",
        "amount",
        "origin",
        "createdAt",
        "expiresAt",
        "status",
        "ratingCount",
        "ratingSum",
        "key",
    ];
    let age = threshold(text(&v["credentialType"])).is_some();
    let pin = text(&v["ageIssuer"]);
    if age
        && !pin
            .strip_prefix("sha256:")
            .is_some_and(|s| s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit()))
    {
        return false;
    }
    v.as_object().is_some_and(|o| {
        o.len() == names.len() + usize::from(age) + usize::from(paid)
            && names.iter().all(|k| o.contains_key(*k))
    }) && terms(v)
        && active(v)
        && clean(&v["realm"], 256)
        && clean(&v["organization"], 256)
        && uuid::Uuid::parse_str(text(&v["id"])).is_ok()
        && start <= millis() + 60_000
        && start > 0
        && parse_time(&v["expiresAt"]) == start + 30 * DAY
        && v["ratingCount"].is_i64()
        && v["ratingSum"].is_i64()
        && (0..=1_000_000).contains(&count)
        && (count..=count * 5).contains(&sum)
        && origin.len() <= 512
        && url::Url::parse(origin).is_ok_and(|u| {
            u.origin().ascii_serialization() == origin
                && (u.scheme() == "https"
                    || u.scheme() == "http"
                        && matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")))
        })
        && key.as_object().is_some_and(|o| o.len() == 7)
        && key["kty"] == "EC"
        && key["crv"] == "P-256"
        && key["use"] == "sig"
        && key["alg"] == "ES256"
        && key["kid"]
            == format!(
                "{origin}/api/dcx/jwks#{}",
                b64(&sha256(
                    format!("{}.{}", text(&key["x"]), text(&key["y"])).as_bytes()
                ))
            )
}
fn verify(v: &V) -> bool {
    let body = omit(v, &["signature"]);
    signable(&body)
        && verify_es256(
            &body["key"],
            canonical(&body).as_bytes(),
            text(&v["signature"]),
        )
}
fn sign(issuer: &Issuer, data: &str) -> Result<String> {
    let sig = if let Some(k) = issuer.signing.as_str() {
        custody::sign_bytes("dcx", data.as_bytes(), k)?
    } else {
        sign_es256(&issuer.signing, data.as_bytes())?
    };
    check(
        arr(&issuer.keys)
            .last()
            .is_some_and(|k| verify_es256(k, data.as_bytes(), &sig)),
        503,
        "Invalid issuer signature.",
    )?;
    Ok(sig)
}
fn resign(row: &mut V, issuer: &Issuer) -> Result<()> {
    let mut body = omit(&row["offer"], &["signature"]);
    body["key"] = arr(&issuer.keys).last().ok_or_else(missing)?.clone();
    require(
        signable(&body) && body["origin"] == issuer.origin,
        "Invalid offer metadata.",
    )?;
    body["signature"] = json!(sign(issuer, &canonical(&body))?);
    row["offer"] = body;
    Ok(())
}
pub fn catalog(db: &V) -> Vec<V> {
    arr(&db[OFFERS])
        .iter()
        .map(|r| &r["offer"])
        .filter(|o| active(o) && routable(db, o))
        .take(256)
        .cloned()
        .collect()
}
pub fn public(r: &Request) -> Result<V> {
    let db = r.store.read()?;
    if r.path == "/api/market/catalog" {
        return Ok(json!({"offers":catalog(&db)}));
    }
    let id = r
        .path
        .strip_prefix("/api/market/status/")
        .ok_or_else(missing)?;
    let c = item(&db, CREDS, id)?;
    Ok(json!({"id":id,"revoked":c["revoked"]}))
}
pub fn search(r: &Request, node: Option<&Network>) -> Result<V> {
    if r.path == "/api/market/discover" {
        let secret = std::env::var("ZWEB_DISCOVERY_TOKEN").unwrap_or_default();
        let value = r
            .header("authorization")
            .strip_prefix("Bearer ")
            .unwrap_or_default();
        check(
            secret.len() >= 32
                && bool::from(sha256(secret.as_bytes()).ct_eq(&sha256(value.as_bytes()))),
            403,
            "Unauthorized discovery client.",
        )?;
    }
    let db = r.store.read()?;
    if r.path == "/api/market/search" {
        let session = crate::auth::session(&db, r);
        let expected = r.header("x-web5-user");
        check(
            session["id"].is_string() && (expected.is_empty() || session["id"] == expected),
            401,
            "Sign in again.",
        )?;
    }
    let kind = text(&r.input["credentialType"]);
    require(
        r.input["credentialType"].is_string() && (kind.is_empty() || kind_ok(kind)),
        "Invalid credential type.",
    )?;
    let matches = |v: &V| kind.is_empty() || v["credentialType"] == kind;
    let mut offers: Vec<_> = catalog(&db).into_iter().filter(&matches).collect();
    drop(db);
    let mut warning = None;
    match node.map(|n| n.offers(kind)) {
        None => warning = Some("Discovery is disabled. Showing local offers."),
        Some(Err(_)) => warning = Some("Peer search unavailable. Showing local offers."),
        Some(Ok(remote)) => {
            let mut seen = std::collections::HashSet::new();
            for v in remote.into_iter().take(512) {
                if v["origin"] != r.origin
                    && matches(&v)
                    && verify(&v)
                    && seen.insert((v["origin"].clone(), v["id"].clone()))
                {
                    offers.push(v)
                }
                if seen.len() >= 128 {
                    break;
                }
            }
        }
    }
    Ok(json!({"offers":offers,"warning":warning}))
}
fn status(db: &V, user: &str) -> V {
    let orgs = owners(db, user);
    let listings: Vec<_> = arr(&db[OFFERS])
        .iter()
        .filter(|r| owns(&orgs, &r["offer"]))
        .map(|row| {
            let mut o = row["offer"].clone();
            if o["status"] == "active" && !active(&o) {
                o["status"] = json!("expired");
                o["signature"] = V::Null
            }
            o
        })
        .collect();
    let apps: Vec<_> = arr(&db[APPS])
        .iter()
        .filter_map(|a| {
            let mine = a["owner"] == user;
            let review = !mine && owns(&orgs, a);
            (mine || review).then(|| {
                merge(
                    &omit(
                        a,
                        &[
                            "owner",
                            "evidence",
                            "approval",
                            "reviewProof",
                            "rating",
                            "ratingProof",
                            "revocationProof",
                        ],
                    ),
                    &json!({"mine":mine,"canReview":review,"rated":a["rating"].is_number(),
                        "status":if threshold(text(&a["credentialType"])).is_some() && needs_age(a) {json!("proof")} else {a["status"].clone()}}),
                )
            })
        })
        .collect();
    let mut seen = std::collections::HashSet::new();
    let orders: Vec<_> = arr(&db["marketOrders"])
        .iter()
        .rev()
        .filter(|r| {
            r["owner"] == user
                && seen.insert((text(&r["kind"]), text(&r["id"])))
                && r["order"]["status"] != "paid"
        })
        .map(|r| json!({"kind":r["kind"],"id":r["id"],"order":r["order"]}))
        .collect();
    let creds: Vec<_> = arr(&db[CREDS])
        .iter()
        .filter(|c| c["owner"] == user)
        .map(|c| omit(c, &["owner"]))
        .collect();
    json!({"vaults":crate::treasury::summaries(db,user),"ageIssuer":crate::marketage::pin(),"listingZats":marketpay::price(),"payments":marketpay::configured(),"delivery":contact::configured(),"organizations":orgs,"listings":listings,"applications":apps,"orders":orders,"credentials":creds})
}
fn applicant<'a>(db: &'a V, user: &str, id: &str) -> Result<&'a V> {
    let a = item(db, APPS, id)?;
    check(a["owner"] == user, 404, "Application unavailable.")?;
    Ok(a)
}
pub fn contact_type(db: &V, user: &str, id: &str) -> Result<String> {
    let a = applicant(db, user, id)?;
    let kind = text(&a["credentialType"]);
    check(
        a["status"] == "challenge"
            && CHANNELS.contains(&kind)
            && active(&item(db, OFFERS, text(&a["offerId"]))?["offer"]),
        409,
        "Challenge unavailable.",
    )?;
    Ok(kind.into())
}
pub fn received(db: &mut V, user: &str, id: &str, evidence: &V) -> Result<V> {
    require(
        evidence["channel"] == contact_type(db, user, id)?,
        "Wrong channel.",
    )?;
    let a = change(db, APPS, id)?;
    a["evidence"] = evidence.clone();
    a["status"] = json!("eligible");
    Ok(json!({"status":"eligible"}))
}
fn issue(db: &mut V, user: &str, id: &str, issuer: &Issuer) -> Result<V> {
    let a = applicant(db, user, id)?;
    check(
        a["status"] == "eligible",
        409,
        "Application is not eligible.",
    )?;
    let kind = text(&a["credentialType"]);
    let time = millis();
    if threshold(kind).is_some() {
        let o = &item(db, OFFERS, text(&a["offerId"]))?["offer"];
        check(
            age_ready(a, o, time),
            409,
            "Refresh age proof or check issuer status.",
        )?;
    }
    let start = iso(time);
    let until = iso(time + 30 * DAY);
    let cid = uuid();
    let origin = &issuer.origin;
    let key = arr(&issuer.keys).last().ok_or_else(missing)?;
    let header = json!({"typ":"vc+jwt","alg":"ES256","kid":key["kid"]});
    let mut body = json!({
 "@context":["https://www.w3.org/ns/credentials/v2",{"@vocab":format!("{origin}/api/market/vocabulary#")}],
 "type":["VerifiableCredential",kind],"id":format!("urn:uuid:{cid}"),"issuer":origin,"validFrom":start,"validUntil":until,
 "credentialSubject":{"id":a["subject"],"organization":a["organization"],"realm":a["realm"],"offerId":a["offerId"],"evidence":a["evidence"]},
 "credentialStatus":{"id":format!("{origin}/api/market/status/{cid}"),"type":"MarketStatus"}});
    if let Some(b) = a.get("beneficiary") {
        body["credentialSubject"]["beneficiary"] = b.clone();
    }
    let unsigned = format!(
        "{}.{}",
        b64(header.to_string().as_bytes()),
        b64(body.to_string().as_bytes())
    );
    let jwt = format!("{}.{}", unsigned, sign(issuer, &unsigned)?);
    let credential = json!({"id":cid,"applicationId":id,"credentialType":kind,"organization":a["organization"],"issuedAt":start,"expiresAt":until,"jwt":jwt,"revoked":false});
    push(&mut db[CREDS], merge(&credential, &json!({"owner":user})));
    let app = change(db, APPS, id)?;
    app["status"] = json!("issued");
    if let Some(row) = app.as_object_mut() {
        row.remove("paidAwaitingProof");
    }
    Ok(credential)
}
fn settle_purchase(db: &mut V, user: &str, id: &str, receipt: &V, issuer: &Issuer) -> Result<()> {
    let a = applicant(db, user, id)?;
    check(
        a["status"] == "eligible"
            && a["paidAwaitingProof"] != true
            && a["amount"] == receipt["amount"]
            && a["amount"] != "0",
        409,
        "Invalid issuance settlement.",
    )?;
    // A transfer can confirm after the proof expires. Credit it once,
    // keep the order paid, and require a new proof before issuance.
    let hold = threshold(text(&a["credentialType"])).is_some()
        && !age_ready(
            a,
            &item(db, OFFERS, text(&a["offerId"]))?["offer"],
            millis(),
        );
    let beneficiary = a["beneficiary"].clone();
    crate::treasury::income(db, &beneficiary, id, receipt)?;
    if hold {
        let a = change(db, APPS, id)?;
        a["status"] = json!("proof");
        a["paidAwaitingProof"] = json!(true);
        return Ok(());
    }
    issue(db, user, id, issuer)?;
    Ok(())
}
pub fn settled(
    r: &Request,
    db: &mut V,
    kind: &str,
    id: &str,
    receipt: &V,
    issuer: &Issuer,
) -> Result<()> {
    let user = text(&r.user["id"]);
    match kind {
        "listing" => {
            let row = change(db, OFFERS, id)?;
            check(
                row["owner"] == user
                    && row["fee"] == receipt["amount"]
                    && row["offer"]["status"] == "draft",
                409,
                "Invalid listing settlement.",
            )?;
            // Owner authorized this exact publication before funding. Do not silently
            // discard a confirmed transfer if leadership changes during settlement.
            let at = millis();
            row["offer"]["status"] = json!("active");
            row["offer"]["createdAt"] = json!(iso(at));
            row["offer"]["expiresAt"] = json!(iso(at + 30 * DAY));
            resign(row, issuer)
        }
        "purchase" => settle_purchase(db, user, id, receipt, issuer),
        _ => Err(missing()),
    }
}
fn mutate(
    r: &Request,
    db: &mut V,
    op: &str,
    issuer: Option<&Issuer>,
    quote: Option<&marketpay::Quote>,
) -> Result<V> {
    let proof = r.authorize(db)?;
    let user = text(&r.user["id"]);
    let orgs = owners(db, user);
    let f = &r.input;
    let id = text(&f["id"]);
    let app = text(&f["applicationId"]);
    let q = || quote.ok_or_else(|| err(409, "A new invoice is required."));
    let key = || issuer.ok_or_else(|| err(503, "Missing issuer."));
    match op {
        "publish" => {
            let org = orgs
                .iter()
                .find(|o| o["realm"] == f["realm"])
                .ok_or_else(missing)?;
            require(
                terms(f) && clean(&org["name"], 256) && clean(&org["realm"], 256),
                "Invalid name, description, credential type or price.",
            )?;
            check(
                !CHANNELS.contains(&text(&f["credentialType"])) || contact::configured(),
                503,
                "No contact delivery configured.",
            )?;
            let fee =
                marketpay::price().ok_or_else(|| err(503, "Listing payments are disabled."))?;
            let rows = arr(&db[OFFERS]);
            let live = |v: &&V| {
                active(&v["offer"])
                    || v["offer"]["status"] == "draft"
                        && parse_time(&v["offer"]["createdAt"]) > millis() - DAY
            };
            check(
                rows.iter().filter(live).count() < 256
                    && rows
                        .iter()
                        .filter(live)
                        .filter(|v| v["offer"]["realm"] == org["realm"])
                        .count()
                        < 32,
                429,
                "Listing limit reached.",
            )?;
            let id = uuid();
            let mut offer = json!({"id":id,"origin":r.origin,"realm":org["realm"],"organization":org["name"],"title":f["title"],"description":f["description"],"credentialType":f["credentialType"],"amount":f["amount"],"createdAt":now(),"expiresAt":null,"status":"draft","ratingCount":0,"ratingSum":0,"key":null,"signature":null});
            if let Some(b) = destination(db, f)? {
                offer["beneficiary"] = b;
            }
            if threshold(text(&f["credentialType"])).is_some() {
                offer["ageIssuer"] = json!(crate::marketage::pin()
                    .ok_or_else(|| err(503, "No trusted age issuer configured."))?);
            }
            push(
                &mut db[OFFERS],
                json!({"id":id,"owner":user,"fee":fee,"offer":offer,"approval":proof}),
            );
            let order = marketpay::order(r, db, "listing", &id, &fee, q()?)?;
            Ok(json!({"id":id,"order":order}))
        }
        "withdraw" => {
            let row = change(db, OFFERS, id)?;
            check(
                owns(&orgs, &row["offer"]) && active(&row["offer"]),
                403,
                "Only an owner may withdraw an active listing.",
            )?;
            row["offer"]["status"] = json!("withdrawn");
            row["offer"]["signature"] = V::Null;
            row["withdrawal"] = proof;
            Ok(json!({"withdrawn":true}))
        }
        "apply" => {
            let o = &item(db, OFFERS, text(&f["offerId"]))?["offer"];
            check(
                active(o) && routable(db, o) && o["origin"] == r.origin && !owns(&orgs, o),
                409,
                "Choose another issuer's active offer.",
            )?;
            let age = threshold(text(&o["credentialType"])).is_some();
            if age {
                check(
                    crate::marketage::pin().is_some_and(|pin| o["ageIssuer"] == pin),
                    409,
                    "Age issuer unavailable.",
                )?;
            }
            let channel = CHANNELS.contains(&text(&o["credentialType"]));
            require(
                f.get("reference").is_none() || !channel && !age && clean(&f["reference"], 128),
                "Invalid reference.",
            )?;
            let rows = arr(&db[APPS]);
            check(
                !rows
                    .iter()
                    .any(|a| a["owner"] == user && a["offerId"] == o["id"]),
                409,
                "Already applied.",
            )?;
            check(
                rows.iter()
                    .filter(|a| a["owner"] == user && parse_time(&a["createdAt"]) > millis() - DAY)
                    .count()
                    < 32,
                429,
                "Application limit reached.",
            )?;
            let subject = format!(
                "urn:sha256:{}",
                b64(&sha256(
                    canonical(&json!([
                        "zweb.market.subject.v1",
                        r.origin,
                        o["realm"],
                        user
                    ]))
                    .as_bytes()
                ))
            );
            let mut a = json!({"id":uuid(),"subject":subject,"offerId":o["id"],"realm":o["realm"],"organization":o["organization"],"title":o["title"],"credentialType":o["credentialType"],"amount":o["amount"],"reference":f["reference"],"createdAt":now(),"status":if channel{"challenge"}else if age{"proof"}else{"review"}});
            if let Some(b) = o.get("beneficiary") {
                a["beneficiary"] = b.clone();
            }
            push(
                &mut db[APPS],
                merge(&a, &json!({"owner":user,"approval":proof})),
            );
            Ok(
                json!({"application":merge(&a,&json!({"mine":true,"canReview":false,"rated":false}))}),
            )
        }
        "review" | "revoke" => {
            let a = change(db, APPS, app)?;
            check(
                owns(&orgs, a) && a["owner"] != user,
                403,
                "Independent owner required.",
            )?;
            if op == "review" {
                check(
                    a["status"] == "review"
                        && f["approve"].is_boolean()
                        && !CHANNELS.contains(&text(&a["credentialType"])),
                    409,
                    "Manual review unavailable.",
                )?;
                a["status"] = json!(if f["approve"] == true {
                    "eligible"
                } else {
                    "rejected"
                });
                a["reviewProof"] = proof;
                a["evidence"] = json!({"method":"organization-review","verifiedAt":now()});
            } else {
                check(a["status"] == "issued", 409, "Not issued.")?;
                a["status"] = json!("revoked");
                a["revocationProof"] = proof;
                let c = db[CREDS]
                    .as_array_mut()
                    .and_then(|cs| cs.iter_mut().find(|c| c["applicationId"] == app))
                    .ok_or_else(missing)?;
                c["revoked"] = json!(true);
            }
            Ok(json!({"ok":true}))
        }
        "claim" | "retry" => {
            let (kind, id) = if op == "claim" {
                ("purchase", app)
            } else {
                (text(&f["kind"]), id)
            };
            let amount = match kind {
                "listing" => {
                    let row = item(db, OFFERS, id)?;
                    check(
                        row["owner"] == user
                            && owns(&orgs, &row["offer"])
                            && row["offer"]["status"] == "draft"
                            && parse_time(&row["offer"]["createdAt"]) > millis() - DAY,
                        409,
                        "Draft unavailable.",
                    )?;
                    text(&row["fee"]).to_owned()
                }
                "purchase" => {
                    let a = applicant(db, user, id)?;
                    let o = &item(db, OFFERS, text(&a["offerId"]))?["offer"];
                    check(
                        (active(o) || a["paidAwaitingProof"] == true)
                            && a["status"] == "eligible"
                            && o["amount"] == a["amount"],
                        409,
                        "Eligible application and active offer required.",
                    )?;
                    check(
                        age_ready(a, o, millis()),
                        409,
                        "Refresh age proof or check issuer status.",
                    )?;
                    if a["amount"] == "0" || a["paidAwaitingProof"] == true {
                        return Ok(json!({"credential":issue(db,user,id,key()?)?}));
                    }
                    text(&a["amount"]).to_owned()
                }
                _ => return Err(missing()),
            };
            let order = marketpay::order(r, db, kind, id, &amount, q()?)?;
            Ok(json!({"order":order}))
        }
        "rate" => {
            let stars = num(&f["stars"]);
            require((1..=5).contains(&stars), "Choose 1 through 5 stars.")?;
            let a = applicant(db, user, app)?;
            check(
                a["status"] == "issued" && a["rating"].is_null() && !owns(&orgs, a),
                409,
                "A completed, unrated application is required.",
            )?;
            let oid = text(&a["offerId"]).to_owned();
            let a = change(db, APPS, app)?;
            a["rating"] = json!(stars);
            a["ratingProof"] = proof;
            let row = change(db, OFFERS, &oid)?;
            check(active(&row["offer"]), 409, "Listing no longer active.")?;
            for (field, n) in [("ratingSum", stars), ("ratingCount", 1)] {
                row["offer"][field] = json!(num(&row["offer"][field]) + n)
            }
            resign(row, key()?)?;
            Ok(json!({"ok":true}))
        }
        _ => Err(missing()),
    }
}
pub fn handle(r: &mut Request) -> Result<V> {
    let op = r.path.strip_prefix("/api/market/").ok_or_else(missing)?;
    if op.starts_with("pay/") {
        return marketpay::pay(r);
    }
    let mut db = r.store.read()?;
    let user = r.check_user(&db)?;
    let uid = text(&user["id"]);
    match op {
        "status" => return Ok(status(&db, uid)),
        "catalog" => return Ok(json!({"offers":catalog(&db)})),
        "correct" => return marketpay::correct(r),
        "age/request" => return crate::marketage::request(r),
        "age/confirm" => return crate::marketage::confirm(r),
        "contact/start" => return contact::start(r),
        "contact/confirm" => return contact::confirm(r),
        _ => {}
    }
    // Check approval against a disposable snapshot before any expensive
    // receiver call. The commit consumes it under the writer lock.
    r.authorize(&mut db)?;
    let mut route = None;
    let paid = match op {
        "publish" => {
            check(
                owners(&db, uid)
                    .iter()
                    .any(|o| o["realm"] == r.input["realm"]),
                403,
                "Owner required.",
            )?;
            require(terms(&r.input), "Invalid listing terms.")?;
            destination(&db, &r.input)?;
            check(marketpay::price().is_some(), 503, "Publishing is disabled.")?;
            true
        }
        "retry" if r.input["kind"] == "listing" => {
            let row = item(&db, OFFERS, text(&r.input["id"]))?;
            check(
                row["owner"] == uid
                    && owns(&owners(&db, uid), &row["offer"])
                    && row["offer"]["status"] == "draft"
                    && routable(&db, &row["offer"]),
                409,
                "Draft unavailable.",
            )?;
            true
        }
        "claim" | "retry" => {
            let id = if op == "claim" {
                &r.input["applicationId"]
            } else {
                &r.input["id"]
            };
            let a = applicant(&db, uid, text(id))?;
            check(
                a["status"] == "eligible"
                    && (a["paidAwaitingProof"] == true
                        || active(&item(&db, OFFERS, text(&a["offerId"]))?["offer"])),
                409,
                "Eligible application and active offer required.",
            )?;
            let o = &item(&db, OFFERS, text(&a["offerId"]))?["offer"];
            check(
                age_ready(a, o, millis()),
                409,
                "Refresh age proof or check issuer status.",
            )?;
            if a["amount"] != "0" && a["paidAwaitingProof"] != true {
                route = Some(payee(&db, text(id))?);
            }
            a["amount"] != "0" && a["paidAwaitingProof"] != true
        }
        _ => false,
    };
    drop(db);
    let quote = if paid {
        Some(marketpay::prepare(route.as_deref())?)
    } else {
        None
    };
    let issuer = if op == "rate" || op == "claim" && !paid {
        Some(dcx::issuer_key(&r.store, &r.origin)?)
    } else {
        None
    };
    r.store
        .update(|db| mutate(r, db, op, issuer.as_ref(), quote.as_ref()))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn issuer() -> Issuer {
        let signing = gen_jwk();
        let origin = "https://issuer.example".to_string();
        let mut key = public_jwk(&signing);
        key["kid"] = json!(format!(
            "{origin}/api/dcx/jwks#{}",
            b64(&sha256(
                format!("{}.{}", text(&key["x"]), text(&key["y"])).as_bytes()
            ))
        ));
        key["alg"] = json!("ES256");
        key["use"] = json!("sig");
        Issuer {
            origin,
            keys: json!([key]),
            signing,
        }
    }
    fn listing() -> V {
        let t = millis();
        json!({"owner":"secret","fee":"4000","offer":{"id":uuid(),"origin":"https://issuer.example","realm":"realm","organization":"University","title":"Degree","description":"Student records","credentialType":"Degree","amount":"0","createdAt":iso(t),"expiresAt":iso(t+30*DAY),"ratingCount":0,"ratingSum":0,"status":"active"}})
    }
    #[test]
    fn projection_and_signature_bind_all_terms() {
        let key = issuer();
        let mut row = listing();
        resign(&mut row, &key).unwrap();
        let db = json!({"marketListings":[row,{"offer":{"status":"draft"}},{"offer":{"status":"withdrawn"}}]});
        let public = catalog(&db);
        assert_eq!(public.len(), 1);
        let o = &public[0];
        assert!(verify(o));
        assert!(!o.to_string().contains("secret"));
        for (field, value) in [
            ("amount", json!("1")),
            ("ratingCount", json!(9)),
            ("title", json!("Altered")),
            ("extra", json!("unknown")),
            ("expiresAt", json!(iso(1))),
            ("origin", json!("https://other.example")),
        ] {
            let mut changed = o.clone();
            changed[field] = value;
            assert!(!verify(&changed));
        }
    }
    #[test]
    fn proof_and_contact_guards_never_cross_applications() {
        let mut row = listing();
        row["id"] = json!("offer");
        row["offer"]["credentialType"] = json!("AgeAtLeast18");
        assert!(resign(&mut row, &issuer()).is_err());
        let pin = hash(&json!("trusted"));
        row["offer"]["ageIssuer"] = json!(pin);
        resign(&mut row, &issuer()).unwrap();
        assert!(verify(&row["offer"]));
        let mut db = json!({"marketListings":[row],"marketApplications":[{"id":"a","owner":"holder","offerId":"offer","credentialType":"AgeAtLeast18","status":"proof"}]});
        assert!(contact_type(&db, "holder", "a").is_err());
        assert!(age_policy(&db, "other", "a").is_err());
        let mut ev = json!({"method":"zweb.age.cl.v1","issuerPin":pin,"age":21,"verifiedAt":now()});
        assert!(age_verified(&mut db, "holder", "a", &ev).is_err());
        ev["age"] = json!(18);
        age_verified(&mut db, "holder", "a", &ev).unwrap();
        assert!(age_verified(&mut db, "holder", "a", &ev).is_err());
    }
    #[test]
    fn age_eligibility_closes_at_five_minutes_or_utc_midnight() {
        let verified = DAY + 1000;
        let mut a = json!({"evidence":{"verifiedAt":iso(verified)}});
        assert!(age_fresh(&a, verified + 299_999));
        assert!(!age_fresh(&a, verified + 300_000));
        assert!(!age_fresh(&a, verified - 1));
        a["evidence"]["verifiedAt"] = json!(iso(2 * DAY - 1));
        assert!(!age_fresh(&a, 2 * DAY));
        assert!(!age_fresh(&V::Null, verified));
    }
    #[test]
    fn settled_age_purchase_keeps_paid_credit_when_proof_is_stale() {
        let mut db = json!({
            "providerVaults":[{"id":"vault","receiver":"receiver"}],
            "marketListings":[{"id":"offer","offer":{"credentialType":"AgeAtLeast18",
                "status":"expired","ageIssuer":"source"}}],
            "marketApplications":[{"id":"a","owner":"holder","offerId":"offer",
                "credentialType":"AgeAtLeast18","amount":"50","status":"eligible",
                "beneficiary":{"id":"vault","receiver":"receiver"},
                "evidence":{"verifiedAt":iso(millis()-301_000)}}]
        });
        let receipt = json!({"market":{"id":"a","kind":"purchase","vault":"receiver"},
            "transaction":"tx","invoice":"i","amount":"50"});
        let signer = issuer();
        settle_purchase(&mut db, "holder", "a", &receipt, &signer).unwrap();
        assert!(settle_purchase(&mut db, "holder", "a", &receipt, &signer).is_err());
        assert_eq!(arr(&db["vaultRevenue"]).len(), 1);
        assert!(arr(&db[CREDS]).is_empty());
        assert_eq!(db[APPS][0]["paidAwaitingProof"], true);
        assert_eq!(
            age_policy(&db, "holder", "a").unwrap(),
            (18, "source".to_owned())
        );
        assert!(age_policy(&db, "other", "a").is_err());
        assert!(issue(&mut db, "holder", "a", &signer).is_err());
    }
    #[test]
    fn orders_only_show_latest_for_each_owned_resource() {
        let db = json!({"marketOrders":[{"kind":"listing","owner":"u","id":"one","order":{"status":"open"}},{"kind":"listing","owner":"u","id":"one","order":{"status":"paid"}},{"owner":"other","kind":"purchase","order":{"status":"open"}}]});
        assert_eq!(status(&db, "u")["orders"], json!([]));
    }
}
