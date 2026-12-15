//! A fixed anonymous age-predicate profile. Keep issuer, wallet and verifier
//! operations in separate trust domains. See README for the caller contract.
use anoncreds_clsignatures::*;
use serde::{Deserialize, Serialize};
use serde_json::{from_value, json, Value as V};
use sha2::{Digest, Sha256};
use time::{Date, OffsetDateTime};
struct Reject;
type R<T> = Result<T, Reject>;
impl From<anoncreds_clsignatures::Error> for Reject {
    fn from(_: anoncreds_clsignatures::Error) -> Self {
        Reject
    }
}
impl From<serde_json::Error> for Reject {
    fn from(_: serde_json::Error) -> Self {
        Reject
    }
}
const SECRET: &str = "master_secret";
const DOB: &str = "birth_date";
const END: &str = "valid_until";
fn schemas() -> R<(CredentialSchema, NonCredentialSchema)> {
    let mut attrs = Issuer::new_credential_schema_builder()?;
    attrs.add_attr(DOB)?;
    attrs.add_attr(END)?;
    let mut hidden = NonCredentialSchemaBuilder::new()?;
    hidden.add_attr(SECRET)?;
    Ok((attrs.finalize()?, hidden.finalize()?))
}
fn keygen() -> R<V> {
    let (s, h) = schemas()?;
    let (pk, sk, proof) = Issuer::new_credential_def(&s, &h, false)?;
    Ok(json!({"publicKey":pk,"privateKey":sk,"keyProof":proof}))
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
pub fn execute(input: &str) -> Result<String, String> {
    if input.len() > 96 * 1024 {
        return Err("oversized proof command".into());
    }
    std::panic::catch_unwind(|| -> R<String> {
        let v: V = serde_json::from_str(input)?;
        let result = match v["op"].as_str() {
            Some("keygen") => keygen()?,
            Some("offer") => json!({"nonce":new_nonce()?}),
            _ => run(&v)?,
        };
        Ok(serde_json::to_string(&result)?)
    })
    .map_err(|_| "invalid proof input".to_string())?
    .map_err(|_| "proof operation rejected".to_string())
}
fn check(valid: bool) -> R<()> {
    if valid {
        Ok(())
    } else {
        Err(Reject)
    }
}
fn date(d: Date) -> R<i32> {
    check((1800..=9999).contains(&d.year()))?;
    Ok(d.year() * 10000 + d.month() as i32 * 100 + d.day() as i32)
}
fn read_date(value: &V) -> R<Date> {
    // time also accepts ordinal arrays. This profile only accepts YYYY-MM-DD.
    check(value.as_str().is_some_and(|s| s.len() == 10))?;
    let parsed: Date = from_value(value.clone())?;
    check(json!(parsed) == *value)?;
    Ok(parsed)
}
fn cutoff_date(today: Date, age: u32) -> R<Date> {
    let year = today
        .year()
        .checked_sub(i32::try_from(age).map_err(|_| Reject)?)
        .ok_or(Reject)?;
    // Match the profile's month-end clamping for a leap-day challenge.
    let day = today.day().min(today.month().length(year));
    Date::from_calendar_date(year, today.month(), day).map_err(|_| Reject)
}
fn known(birth: Date, until: Date) -> R<CredentialValues> {
    let mut b = Issuer::new_credential_values_builder()?;
    b.add_dec_known(DOB, &date(birth)?.to_string())?;
    b.add_dec_known(END, &date(until)?.to_string())?;
    Ok(b.finalize()?)
}
fn hidden(secret: &LinkSecret) -> R<CredentialValues> {
    let mut b = CredentialValuesBuilder::new()?;
    b.add_value_hidden(SECRET, secret.as_ref())?;
    Ok(b.finalize()?)
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Policy {
    audience: String,
    nonce: String,
    purpose: String,
    age: u32,
    issued_at: i64,
    expires_at: i64,
}
fn challenge(policy: Policy, now: i64, key: &CredentialPublicKey) -> R<(SubProofRequest, Nonce)> {
    let p = &policy;
    let origin = &p.audience;
    check(
        origin.len() <= 256
            && !origin.contains(['?', '#', '@', '\\'])
            && origin.is_ascii()
            && origin.split('/').count() == 3
            && !origin.ends_with('/')
            && !origin.bytes().any(|c| c <= 32 || c == 127)
            && (origin.starts_with("https://")
                || matches!(
                    origin.split(':').nth(1),
                    Some("//localhost" | "//127.0.0.1")
                ) && origin.starts_with("http://")),
    )?;
    check(
        !p.purpose.trim().is_empty()
            && p.purpose.len() <= 256
            && !p.purpose.chars().any(char::is_control),
    )?;
    check(
        p.nonce.len() == 64
            && p.nonce
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
    )?;
    check(
        matches!(p.age, 18 | 21 | 25 | 65)
            && p.issued_at <= now
            && now < p.expires_at
            && p.expires_at
                .checked_sub(p.issued_at)
                .is_some_and(|x| x <= 300),
    )?;
    let utc_date = |seconds| {
        OffsetDateTime::from_unix_timestamp(seconds)
            .map(|dt| dt.date())
            .map_err(|_| Reject)
    };
    let today = utc_date(now)?;
    check(today == utc_date(p.issued_at)?)?;
    let cutoff = cutoff_date(today, p.age)?;
    let mut req = Verifier::new_sub_proof_request_builder()?;
    req.add_predicate(DOB, "LE", date(cutoff)?)?;
    req.add_predicate(END, "GE", date(today)?)?;
    // Flatten the unordered CL key maps through sorted serde_json object keys.
    let mut transcript = json!(["zweb.age.cl.v1", key, p]);
    transcript.sort_all_objects();
    let hash = Sha256::digest(serde_json::to_vec(&transcript)?);
    Ok((req.finalize()?, Nonce::from_bytes(&hash)?))
}
fn run(v: &V) -> R<V> {
    let pk: CredentialPublicKey = from_value(v["publicKey"].clone())?;
    match v["op"].as_str() {
        Some("blind") => {
            let secret = Prover::new_link_secret()?;
            let (blind, factors, proof) = Prover::blind_credential_secrets(
                &pk,
                &from_value(v["keyProof"].clone())?,
                &hidden(&secret)?,
                &from_value(v["nonce"].clone())?,
            )?;
            Ok(
                json!({"request":{"blind":blind,"proof":proof},"state":{"secret":secret,"factors":factors}}),
            )
        }
        Some("issue") => {
            let birth = read_date(&v["birthDate"])?;
            let until = read_date(&v["validUntil"])?;
            let today: Date = read_date(&v["today"])?;
            check(birth <= today && today <= until && (until - today).whole_days() < 31)?;
            let request = &v["request"];
            let blind = &request["blind"];
            check(
                blind["hidden_attributes"] == json!([SECRET])
                    && blind["committed_attributes"] == json!({})
                    && blind["ur"].is_null(),
            )?;
            let nonce = new_nonce()?;
            let (sig, proof) = Issuer::sign_credential(
                &nonce.to_dec()?,
                &from_value(blind.clone())?,
                &from_value(request["proof"].clone())?,
                &from_value(v["nonce"].clone())?,
                &nonce,
                &known(birth, until)?,
                &pk,
                &from_value(v["privateKey"].clone())?,
            )?;
            Ok(
                json!({"signature":sig,"signatureProof":proof,"issuanceNonce":nonce,"birthDate":birth,"validUntil":until}),
            )
        }
        Some("accept") => {
            let i = &v["issued"];
            let birth = read_date(&i["birthDate"])?;
            let until = read_date(&i["validUntil"])?;
            let state = &v["state"];
            let secret = from_value(state["secret"].clone())?;
            let values = known(birth, until)?.merge(&hidden(&secret)?)?;
            let mut signature = from_value(i["signature"].clone())?;
            Prover::process_credential_signature(
                &mut signature,
                &values,
                &from_value(i["signatureProof"].clone())?,
                &from_value(state["factors"].clone())?,
                &pk,
                &from_value(i["issuanceNonce"].clone())?,
                None,
                None,
                None,
            )?;
            Ok(json!({"signature":signature,"secret":secret,"birthDate":birth,"validUntil":until}))
        }
        Some(op @ ("prove" | "verify")) => {
            let (schema, hidden_schema) = schemas()?;
            let (req, nonce) = challenge(
                from_value(v["policy"].clone())?,
                from_value(v["now"].clone())?,
                &pk,
            )?;
            let proof: Proof = if op == "prove" {
                let c = &v["credential"];
                let values = known(read_date(&c["birthDate"])?, read_date(&c["validUntil"])?)?
                    .merge(&hidden(&from_value(c["secret"].clone())?)?)?;
                let mut b = Prover::new_proof_builder()?;
                b.add_sub_proof_request(
                    &req,
                    &schema,
                    &hidden_schema,
                    &from_value(c["signature"].clone())?,
                    &values,
                    &pk,
                    None,
                    None,
                )?;
                b.finalize(&nonce)?
            } else {
                let proof: Proof = from_value(v["presentation"].clone())?;
                check(json!(proof) == v["presentation"])?;
                proof
            };
            check(
                proof.proofs.len() == 1
                    && proof.proofs[0].revealed_attrs()?.is_empty()
                    && proof.proofs[0].predicates().len() == 2,
            )?;
            let mut verifier = Verifier::new_proof_verifier()?;
            verifier.add_sub_proof_request(&req, &schema, &hidden_schema, &pk, None, None)?;
            check(verifier.verify(&proof, &nonce)?)?;
            if op == "prove" {
                Ok(json!(proof))
            } else {
                Ok(json!({"valid":true}))
            }
        }
        _ => Err(Reject),
    }
}

#[cfg(test)]
mod date_tests {
    use super::*;

    #[test]
    fn age_cutoff_uses_calendar_years_and_canonical_dates() {
        let day: Date = from_value(json!("2028-02-29")).unwrap();
        assert_eq!(json!(day), "2028-02-29");
        assert_eq!(cutoff_date(day, 18).and_then(date).ok(), Some(20100228));
        let march: Date = from_value(json!("2028-03-01")).unwrap();
        assert_eq!(cutoff_date(march, 18).and_then(date).ok(), Some(20100301));
        assert!(read_date(&json!("2010-02-29")).is_err());
        assert!(read_date(&json!([2028, 60])).is_err());
        assert_eq!(read_date(&json!("2028-02-29")).ok(), Some(day));
    }
}
