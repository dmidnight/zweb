//! OpenID4VCI pre-authorized grant and OpenID4VP direct_post, restricted to
//! holder-bound ML-DSA-65 JWT enrollment credentials from pinned HTTPS issuers.
use crate::{common::*, custody};
use rand::Rng;
use std::{env, io::Read, time::Duration};
use url::{Url, form_urlencoded::Serializer};
const KIND: &str = "PasskeyEnrollmentCredential";
const FORMAT: &str = "jwt_vc_json";
const WIRE: &str = "/api/openid/wire/";
const META: &str = "/.well-known/openid-credential-issuer";
const GRANT: &str = "urn:ietf:params:oauth:grant-type:pre-authorized_code";
const PRE: &str = "pre-authorized_code";
const PROFILE: &str = "https://www.w3.org/2018/credentials/v1";
fn seconds() -> i64 {
    millis() / 1000
}
fn invalid() -> Error {
    err(422, "Invalid OpenID exchange.")
}
fn valid(s: &str) -> bool {
    s.len() == 43 && unb64(s).is_ok_and(|b| b.len() == 32)
}
fn https(s: &str) -> bool {
    Url::parse(s).is_ok_and(|u| u.scheme() == "https" && u.origin().ascii_serialization() == s)
}
fn key(v: &V) -> Result<V> {
    require(
        valid_ml_dsa(v) && *v == public_jwk(v),
        "Unsupported public key.",
    )?;
    Ok(v.clone())
}
// RFC 9964 §6 and RFC 7638. Only alg, kty, pub belong in the thumbprint.
// The operator pin is the same digest rendered as sha256:<lowercase hex>.
fn kid(k: &V) -> String {
    b64(&sha256(canonical(&public_jwk(k)).as_bytes()))
}
fn encode(v: &V) -> String {
    b64(canonical(v).as_bytes())
}
fn decode(s: &str) -> Result<V> {
    let v: V = serde_json::from_slice(&unb64(s)?).map_err(|_| invalid())?;
    // This profile uses a single encoding, including for did:jwk. Reject
    // duplicate members and ambiguous headers before verifying claims.
    require(
        v.is_object() && encode(&v) == s,
        "Noncanonical OpenID object.",
    )?;
    Ok(v)
}
fn did(k: &V) -> String {
    format!("did:jwk:{}", encode(k))
}
#[derive(Clone, Copy)]
enum Kind {
    HolderProof,
    Token,
    Status,
    PresentationCheck,
}
fn header(k: &V, kind: Kind) -> V {
    match kind {
        Kind::HolderProof => json!({"alg":"ML-DSA-65","typ":"openid4vci-proof+jwt","jwk":k}),
        Kind::Token => json!({"alg":"ML-DSA-65","typ":"JWT","kid":kid(k)}),
        Kind::Status => json!({"alg":"ML-DSA-65","typ":"zweb-enrollment-status+jwt","kid":kid(k)}),
        Kind::PresentationCheck => {
            json!({"alg":"ML-DSA-65","typ":"zweb-presentation-check+jwt","kid":kid(k)})
        }
    }
}
struct Signer {
    purpose: String,
    jwk: V,
    private: Option<V>,
    kid: String,
}
impl Signer {
    fn new(s: &Store, purpose: &str) -> Result<Self> {
        if custody::enabled() {
            let current = custody::current(purpose)?;
            Ok(Self {
                jwk: key(&current["publicKey"])?,
                kid: text(&current["kid"]).into(),
                private: None,
                purpose: purpose.into(),
            })
        } else {
            let secret = s.read_key(purpose)?;
            Ok(Self {
                jwk: signing_public_jwk(&secret)?,
                kid: String::new(),
                private: Some(secret),
                purpose: purpose.into(),
            })
        }
    }
    fn jwt(&self, claims: &V, kind: Kind) -> Result<String> {
        let body = format!("{}.{}", encode(&header(&self.jwk, kind)), encode(claims));
        let signature = match &self.private {
            Some(secret) => sign_ml_dsa(secret, body.as_bytes())?,
            None => custody::sign_bytes(&self.purpose, body.as_bytes(), &self.kid)?,
        };
        Ok(format!("{body}.{signature}"))
    }
}
fn verified(token: &str, k: &V, kind: Kind) -> Result<V> {
    let (bytes, sig) = token.rsplit_once('.').ok_or_else(invalid)?;
    let (head, payload) = bytes.split_once('.').ok_or_else(invalid)?;
    require(
        valid_ml_dsa(k)
            && *k == public_jwk(k)
            && !payload.contains('.')
            && head == encode(&header(k, kind))
            && verify_ml_dsa(k, bytes.as_bytes(), sig),
        "Signature verification failed.",
    )?;
    decode(payload)
}
fn metadata(origin: &str, k: &V) -> V {
    json!({"credential_issuer":origin,"credential_endpoint":format!("{origin}{WIRE}credential"),"nonce_endpoint":format!("{origin}{WIRE}nonce"),
 "authorization_servers":[origin],"jwks":{"keys":[merge(k,&json!({"kid":kid(k),"use":"sig"}))]},
 "credential_configurations_supported":{(KIND):{"format":FORMAT,"credential_definition":{"type":["VerifiableCredential",KIND]},
 "cryptographic_binding_methods_supported":["jwk"],"credential_signing_alg_values_supported":["ML-DSA-65"],
 "proof_types_supported":{"jwt":{"proof_signing_alg_values_supported":["ML-DSA-65"]}}}}})
}
fn partner_key(origin: &str, pin: &V, md: &V) -> Result<V> {
    let jwk = key(&public_jwk(&md["jwks"]["keys"][0]))?;
    require(
        *pin == hash(&jwk) && *md == metadata(origin, &jwk),
        "Issuer key or metadata changed.",
    )?;
    Ok(jwk)
}
fn own<'a>(db: &'a V, owner: &V, id: &V) -> Result<&'a V> {
    arr(&db["dcx"]["credentials"])
        .iter()
        .filter(|v| v["owner"] == *owner)
        .map(|v| &v["credential"])
        .find(|c| {
            c["id"] == *id
                && c["type"] == KIND
                && c["revokedAt"].is_null()
                && parse_time(&c["expiresAt"]) > millis()
        })
        .ok_or_else(|| err(422, "Enrollment unavailable."))
}
fn form(fields: &[(&str, &str)]) -> String {
    Serializer::new(String::new())
        .extend_pairs(fields.iter().copied())
        .finish()
}
fn offer(origin: &str, code: &str) -> String {
    let obj = format!(
        r#"{{"credential_issuer":{},"credential_configuration_ids":["{KIND}"],"grants":{{"{GRANT}":{{"{PRE}":{},"tx_code":{{"input_mode":"numeric","length":8}}}}}}}}"#,
        json!(origin),
        json!(code)
    );
    format!(
        "openid-credential-offer://?{}",
        form(&[("credential_offer", &obj)])
    )
}
fn presentation(origin: &str, issuer: &str, state: &str, nonce: &str) -> String {
    let uri = format!("{origin}{WIRE}present");
    let q = r#"{"credentials":[{"id":"enrollment","format":"jwt_vc_json","meta":{"type_values":[["PasskeyEnrollmentCredential"]]}}]}"#;
    let md = r#"{"vp_formats_supported":{"jwt_vc_json":{"alg_values":["ML-DSA-65"]}}}"#;
    format!(
        "openid4vp://?{}",
        form(&[
            ("client_id", &format!("redirect_uri:{uri}")),
            ("response_type", "vp_token"),
            ("response_mode", "direct_post"),
            ("response_uri", &uri),
            ("nonce", nonce),
            ("state", state),
            ("dcql_query", q),
            ("client_metadata", md),
            ("web5_issuer", issuer)
        ])
    )
}
struct Context {
    signer: Signer,
    allowed: Vec<String>,
    pins: V,
}
impl Context {
    fn approved(&self, o: &str) -> Result<()> {
        check(
            https(o) && self.allowed.iter().any(|x| x == o),
            403,
            "Unapproved HTTPS partner.",
        )
    }
    fn preview(&self, uri: &str) -> Result<(V, V)> {
        require(uri.len() < 8192, "URI too long.")?;
        let u = Url::parse(uri).map_err(|_| invalid())?;
        let p = V::Object(
            u.query_pairs()
                .map(|(k, v)| (k.into_owned(), json!(v)))
                .collect(),
        );
        if uri.starts_with("openid-credential-offer://") {
            let o: V = serde_json::from_str(text(&p["credential_offer"])).map_err(|_| invalid())?;
            let origin = text(&o["credential_issuer"]);
            let code = text(&o["grants"][GRANT][PRE]);
            self.approved(origin)?;
            require(valid(code) && offer(origin, code) == uri, "Invalid offer.")?;
            return Ok((
                json!({"kind":"offer","issuer":origin,"origin":origin,"type":KIND}),
                json!(code),
            ));
        }
        let origin = Url::parse(text(&p["response_uri"]))
            .map_err(|_| invalid())?
            .origin()
            .ascii_serialization();
        let issuer = text(&p["web5_issuer"]);
        self.approved(&origin)?;
        self.approved(issuer)?;
        let (state, nonce) = (text(&p["state"]), text(&p["nonce"]));
        require(
            valid(state) && valid(nonce) && presentation(&origin, issuer, state, nonce) == uri,
            "Invalid presentation request.",
        )?;
        Ok((
            json!({"kind":"request","origin":origin,"issuer":issuer,"type":KIND}),
            p,
        ))
    }
    fn send(&self, o: &str, path: &str, body: Option<String>, bearer: &str) -> Result<V> {
        self.approved(o)?;
        let fail = || err(502, "OpenID partner unavailable or request rejected.");
        let mut builder = reqwest::blocking::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .https_only(true)
            .timeout(Duration::from_secs(7));
        if let Ok(file) = env::var("WEB5_FEDERATION_CA_FILE")
            && !file.is_empty()
        {
            let pem = std::fs::read(file).map_err(|_| fail())?;
            for cert in reqwest::Certificate::from_pem_bundle(&pem).map_err(|_| fail())? {
                builder = builder.add_root_certificate(cert)
            }
        }
        let client = builder.build().map_err(|_| fail())?;
        let url = format!("{o}{path}");
        let mut req = match body {
            Some(data) => client
                .post(url)
                .header(
                    "content-type",
                    if path.ends_with("token") || path.ends_with("present") {
                        "application/x-www-form-urlencoded"
                    } else {
                        "application/json"
                    },
                )
                .body(data),
            None => client.get(url),
        };
        if !bearer.is_empty() {
            req = req.bearer_auth(bearer)
        }
        let res = req
            .header("accept", "application/json")
            .send()
            .map_err(|_| fail())?;
        if res.status() != 200 {
            return Err(fail());
        }
        let mut bytes = Vec::new();
        res.take(131073)
            .read_to_end(&mut bytes)
            .map_err(|_| fail())?;
        if bytes.len() > 131072 {
            return Err(fail());
        }
        serde_json::from_slice(&bytes).map_err(|_| fail())
    }
    fn issuer_key(&self, r: &Request, o: &str) -> Result<V> {
        self.approved(o)?;
        if r.origin == o {
            return Ok(self.signer.jwk.clone());
        }
        let md = self.send(o, META, None, "")?;
        partner_key(o, &self.pins[o], &md)
    }
    fn validate(&self, r: &Request, o: &str, proof: &str, jwk: &V) -> Result<V> {
        let issuer = self.issuer_key(r, o)?;
        let c = verified(proof, &issuer, Kind::Token)?;
        let source = text(&c["vc"]["credentialStatus"]["id"]);
        let id = source
            .strip_prefix(&format!("{o}{WIRE}status#"))
            .ok_or_else(invalid)?;
        let (n, e) = (num(&c["nbf"]), num(&c["exp"]));
        require(
            c["iss"] == o
                && c["sub"] == did(jwk)
                && c["cnf"]["jwk"] == *jwk
                && n > 0
                && n <= seconds()
                && e > seconds()
                && e - n <= 86400
                && c["vc"]["type"] == json!(["VerifiableCredential", KIND])
                && c["vc"]["@context"] == json!([PROFILE])
                && c["vc"]["credentialSubject"]["id"] == c["sub"]
                && c["vc"]["credentialStatus"]["type"] == "EnrollmentStatus"
                && uuid::Uuid::parse_str(id).is_ok()
                && id.len() == 36,
            "Invalid credential or holder binding.",
        )?;
        if o == r.origin {
            let source = enrollment(&r.store.read()?, id)?;
            require(active(&source), "Enrollment expired or withdrawn.")?;
        } else {
            let nonce = token(32);
            let challenge = json!({"id":id,"nonce":nonce});
            let status = self.send(o, &format!("{WIRE}status"), Some(challenge.to_string()), "")?;
            check_status(&issuer, text(&status["status"]), o, id, &nonce)?;
        }
        Ok(c)
    }
}
fn enrollment(db: &V, id: &str) -> Result<V> {
    arr(&db["dcx"]["credentials"])
        .iter()
        .map(|row| &row["credential"])
        .find(|c| c["id"] == id && c["type"] == KIND)
        .cloned()
        .ok_or_else(invalid)
}
fn active(source: &V) -> bool {
    source["revokedAt"].is_null() && parse_time(&source["expiresAt"]) > millis()
}
fn status(ctx: &Context, r: &Request) -> Result<V> {
    let id = text(&r.input["id"]);
    let nonce = text(&r.input["nonce"]);
    require(
        id.len() == 36 && uuid::Uuid::parse_str(id).is_ok() && valid(nonce),
        "Invalid status request.",
    )?;
    let source = enrollment(&r.store.read()?, id)?;
    let proof = ctx.signer.jwt(
        &json!({"iss":r.origin,"id":id,"nonce":nonce,
        "iat":seconds(),"active":active(&source),"expiresAt":source["expiresAt"]}),
        Kind::Status,
    )?;
    Ok(json!({"status":proof}))
}
fn check_status(issuer: &V, proof: &str, origin: &str, id: &str, nonce: &str) -> Result<()> {
    let claims = verified(proof, issuer, Kind::Status)?;
    require(
        claims["iss"] == origin
            && claims["id"] == id
            && claims["nonce"] == nonce
            && seconds().abs_diff(num(&claims["iat"])) <= 120
            && claims["active"] == true
            && parse_time(&claims["expiresAt"]) > millis(),
        "Enrollment expired, withdrawn or unconfirmed.",
    )
}
fn data(db: &mut V) -> &mut V {
    if db["openid"].is_null() {
        db["openid"] = json!({"offers":[],"requests":[],"imported":[],"consents":[],"nonces":[]})
    }
    &mut db["openid"]
}
fn exchange(db: &mut V, input: &V) -> Result<Option<String>> {
    let row = data(db)["offers"]
        .as_array_mut()
        .and_then(|offers| {
            offers.iter_mut().find(|o| {
                o["code"] == hash(&input[PRE])
                    && o["access"].is_null()
                    && num(&o["exp"]) > seconds()
                    && num(&o["attempts"]) < 3
            })
        })
        .ok_or_else(invalid)?;
    let (owner, source) = (row["owner"].clone(), row["source"].clone());
    row["attempts"] = json!(num(&row["attempts"]) + 1);
    if row["pin"] != hash(&json!([input[PRE], input["tx_code"]])) {
        return Ok(None);
    }
    let access = token(32);
    row["access"] = json!(hash(&json!(access)));
    row["deadline"] = json!(seconds() + 120);
    own(db, &owner, &source)?;
    Ok(Some(access))
}
fn live_grant(row: &V, access: &str) -> bool {
    row["access"] == access && num(&row["deadline"]) > seconds() && row["used"] != true
}
fn issue(ctx: &Context, r: &Request) -> Result<V> {
    let invalid_bearer = || err(401, "Invalid access token.");
    let bearer = r
        .header("authorization")
        .strip_prefix("Bearer ")
        .filter(|s| valid(s))
        .ok_or_else(invalid_bearer)?;
    let access = hash(&json!(bearer));
    let db = r.store.read()?;
    let row = arr(&db["openid"]["offers"])
        .iter()
        .find(|o| live_grant(o, &access))
        .ok_or_else(invalid_bearer)?;
    let source = own(&db, &row["owner"], &row["source"])?;
    let proofs = arr(&r.input["proofs"]["jwt"]);
    require(
        r.input["credential_configuration_id"] == KIND && proofs.len() == 1,
        "Missing credential proof.",
    )?;
    let jwt = text(&proofs[0]);
    let jwk = key(&decode(jwt.split('.').next().ok_or_else(invalid)?)?["jwk"])?;
    let proof = verified(jwt, &jwk, Kind::HolderProof)?;
    require(
        proof["aud"] == r.origin
            && valid(text(&proof["nonce"]))
            && seconds().abs_diff(num(&proof["iat"])) < 120,
        "Invalid nonce or audience.",
    )?;
    let nonce = hash(&proof["nonce"]);
    let valid_nonce = |n: &V| n["hash"] == nonce && num(&n["exp"]) > seconds();
    require(
        arr(&db["openid"]["nonces"]).iter().any(valid_nonce),
        "Expired nonce.",
    )?;
    let iat = seconds();
    let sub = did(&jwk);
    let credential=ctx.signer.jwt(&json!({"iss":r.origin,"sub":sub,"iat":iat,"nbf":iat,
 "exp":(iat+86400).min(parse_time(&source["expiresAt"])/1000),"jti":format!("urn:uuid:{}",uuid()),"cnf":{"jwk":jwk},
 "vc":{"@context":[PROFILE],"type":["VerifiableCredential",KIND],"credentialSubject":{"id":sub},
 "credentialStatus":{"id":format!("{}{WIRE}status#{}",r.origin,text(&source["id"])),"type":"EnrollmentStatus"}}}),Kind::Token)?;
    r.store.update(|db| {
        own(db, &row["owner"], &row["source"])?;
        let s = data(db);
        let n = s["nonces"].as_array_mut().ok_or_else(invalid)?;
        n.remove(n.iter().position(valid_nonce).ok_or_else(invalid)?);
        let grant = s["offers"]
            .as_array_mut()
            .and_then(|a| a.iter_mut().find(|o| live_grant(o, &access)))
            .ok_or_else(invalid)?;
        grant["used"] = json!(true);
        grant["digest"] = json!(hash(&json!(credential)));
        Ok(())
    })?;
    Ok(json!({"credentials":[{"credential":credential}]}))
}
fn pending(v: &V, id: &V) -> bool {
    v["id"] == *id && v["verifiedAt"].is_null() && num(&v["exp"]) > seconds()
}
// The redirect_uri request itself is unsigned. Reconstruct it from the
// approved pending record, never from caller-supplied issuer or URI fields.
fn presentation_check(ctx: &Context, r: &Request) -> Result<V> {
    let id = &r.input["state"];
    let nonce = text(&r.input["nonce"]);
    require(
        valid(text(id)) && valid(nonce),
        "Invalid presentation challenge.",
    )?;
    let db = r.store.read()?;
    let request = arr(&db["openid"]["requests"])
        .iter()
        .find(|row| pending(row, id))
        .ok_or_else(invalid)?;
    let uri = presentation(
        &r.origin,
        text(&request["issuer"]),
        text(id),
        text(&request["nonce"]),
    );
    let proof = ctx.signer.jwt(
        &json!({"iss":r.origin,"request":hash(&json!(uri)),"nonce":nonce,
          "iat":seconds(),"exp":request["exp"]}),
        Kind::PresentationCheck,
    )?;
    Ok(json!({"confirmation":proof}))
}
fn check_request(key: &V, proof: &str, origin: &str, uri: &str, nonce: &str) -> Result<()> {
    let c = verified(proof, key, Kind::PresentationCheck)?;
    let iat = num(&c["iat"]);
    let exp = num(&c["exp"]);
    require(
        c["iss"] == origin
            && c["request"] == hash(&json!(uri))
            && c["nonce"] == nonce
            && seconds().abs_diff(iat) <= 120
            && exp > seconds()
            && exp > iat
            && exp - iat <= 300,
        "Verifier did not confirm this presentation request.",
    )
}
fn present(ctx: &Context, r: &Request) -> Result<V> {
    let db = r.store.read()?;
    let id = &r.input["state"];
    let request = arr(&db["openid"]["requests"])
        .iter()
        .find(|row| pending(row, id))
        .ok_or_else(invalid)?;
    let response: V = serde_json::from_str(text(&r.input["vp_token"])).map_err(|_| invalid())?;
    require(
        arr(&response["enrollment"]).len() == 1
            && response.as_object().is_some_and(|v| v.len() == 1),
        "Invalid presentation.",
    )?;
    let token = text(&response["enrollment"][0]);
    let claims = decode(token.split('.').nth(1).ok_or_else(invalid)?)?;
    let holder = text(&claims["iss"]);
    let jwk = key(&decode(
        holder.strip_prefix("did:jwk:").ok_or_else(invalid)?,
    )?)?;
    let p = verified(token, &jwk, Kind::Token)?;
    let (iat, exp) = (num(&p["iat"]), num(&p["exp"]));
    require(
        holder == did(&jwk)
            && p["aud"] == format!("redirect_uri:{}{WIRE}present", r.origin)
            && p["nonce"] == request["nonce"]
            && seconds().abs_diff(iat) <= 120
            && exp > seconds()
            && exp <= iat + 120
            && p["vp"]["type"] == json!(["VerifiablePresentation"])
            && arr(&p["vp"]["verifiableCredential"]).len() == 1,
        "Presentation proof rejected.",
    )?;
    let c = ctx.validate(
        r,
        text(&request["issuer"]),
        text(&p["vp"]["verifiableCredential"][0]),
        &jwk,
    )?;
    r.store.update(|db| {
        let active = data(db)["requests"]
            .as_array_mut()
            .and_then(|rows| rows.iter_mut().find(|v| pending(v, id)))
            .ok_or_else(invalid)?;
        active["verifiedAt"] = json!(now());
        active["digest"] = json!(hash(&response["enrollment"][0]));
        active["subject"] = c["sub"].clone();
        Ok(json!({}))
    })
}
fn external(ctx: &Context, r: &Request, op: &str) -> Result<V> {
    match op {
        "status" => status(ctx, r),
        "confirm" => presentation_check(ctx, r),
        "present" => present(ctx, r),
        "credential" => issue(ctx, r),
        "nonce" => r.store.update(|db| {
            let nonce = token(32);
            let s = data(db);
            if let Some(ns) = s["nonces"].as_array_mut() {
                ns.retain(|n| num(&n["exp"]) > seconds())
            }
            require(arr(&s["nonces"]).len() < 1024, "Nonce limit exceeded.")?;
            push(
                &mut s["nonces"],
                json!({"hash":hash(&json!(nonce)),"exp":seconds()+120}),
            );
            Ok(json!({"c_nonce":nonce}))
        }),
        "token" if r.input["grant_type"] == GRANT && valid(text(&r.input[PRE])) => {
            // Commit the failed PIN attempt even when returning an OAuth error.
            let access = r
                .store
                .update(|db| exchange(db, &r.input))?
                .ok_or_else(invalid)?;
            Ok(json!({"token_type":"Bearer","access_token":access,"expires_in":120}))
        }
        _ => Err(invalid()),
    }
}
fn receive(ctx: &Context, r: &Request, approval: V) -> Result<V> {
    let (preview, code) = ctx.preview(text(&r.input["uri"]))?;
    let tx = text(&r.input["txCode"]);
    require(
        preview["kind"] == "offer" && tx.len() == 8 && tx.bytes().all(|b| b.is_ascii_digit()),
        "Invalid transaction code.",
    )?;
    let o = text(&preview["issuer"]);
    ctx.issuer_key(r, o)?;
    let bearer = ctx.send(
        o,
        &format!("{WIRE}token"),
        Some(form(&[
            ("grant_type", GRANT),
            (PRE, text(&code)),
            ("tx_code", tx),
        ])),
        "",
    )?;
    let access = text(&bearer["access_token"]);
    require(valid(access), "Invalid token response.")?;
    let nonce = ctx.send(o, &format!("{WIRE}nonce"), Some("{}".into()), "")?;
    require(valid(text(&nonce["c_nonce"])), "Invalid nonce response.")?;
    let slot = token(32);
    let holder = Signer::new(&r.store, &format!("openid-holder:{slot}"))?;
    let proof = holder.jwt(
        &json!({"aud":o,"nonce":nonce["c_nonce"],"iat":seconds()}),
        Kind::HolderProof,
    )?;
    let response = ctx.send(
        o,
        &format!("{WIRE}credential"),
        Some(json!({"credential_configuration_id":KIND,"proofs":{"jwt":[proof]}}).to_string()),
        access,
    )?;
    let jwt = text(&response["credentials"][0]["credential"]);
    let c = ctx.validate(r, o, jwt, &holder.jwk)?;
    let record = json!({"id":token(32),"issuer":o,"type":KIND,"expiresAt":iso(num(&c["exp"])*1000),"jwt":jwt});
    r.store.update(|db| {
        push(
            &mut data(db)["imported"],
            json!({"owner":r.user["id"],"slot":slot,"record":record,"approval":approval}),
        );
        Ok(record)
    })
}
fn share(ctx: &Context, r: &Request, state: &V) -> Result<V> {
    let (preview, params) = ctx.preview(text(&r.input["uri"]))?;
    let item = arr(&state["imported"])
        .iter()
        .find(|item| item["owner"] == r.user["id"] && item["record"]["id"] == r.input["id"])
        .ok_or_else(invalid)?;
    require(
        preview["kind"] == "request" && preview["issuer"] == item["record"]["issuer"],
        "Invalid issuer selection.",
    )?;
    // Obtain a live proof from the verifier before disclosing the
    // enrollment to it or contacting the issuer about the holder's status.
    let verifier = text(&preview["origin"]);
    let verifier_key = ctx.issuer_key(r, verifier)?;
    let challenge = token(32);
    let response = ctx.send(
        verifier,
        &format!("{WIRE}confirm"),
        Some(json!({"state":params["state"],"nonce":challenge}).to_string()),
        "",
    )?;
    check_request(
        &verifier_key,
        text(&response["confirmation"]),
        verifier,
        text(&r.input["uri"]),
        &challenge,
    )?;
    let holder = Signer::new(&r.store, &format!("openid-holder:{}", text(&item["slot"])))?;
    let jwt = text(&item["record"]["jwt"]);
    ctx.validate(r, text(&preview["issuer"]), jwt, &holder.jwk)?;
    let iat = seconds();
    let proof=holder.jwt(&json!({"iss":did(&holder.jwk),"nonce":params["nonce"],"aud":params["client_id"],"iat":iat,"exp":iat+60,
  "vp":{"@context":[PROFILE],"type":["VerifiablePresentation"],"verifiableCredential":[jwt]}}),Kind::Token)?;
    let post = form(&[
        ("state", text(&params["state"])),
        ("vp_token", &json!({"enrollment":[proof]}).to_string()),
    ]);
    let response = ctx.send(
        text(&preview["origin"]),
        &format!("{WIRE}present"),
        Some(post),
        "",
    )?;
    require(response == json!({}), "Presentation rejected.")?;
    Ok(json!({"verified":true}))
}
fn listing(ctx: &Context, r: &Request, db: &V) -> V {
    let owner = &r.user["id"];
    let items = |v: &V| {
        arr(v)
            .iter()
            .rev()
            .filter(|x| x["owner"] == *owner)
            .cloned()
            .collect::<Vec<_>>()
    };
    let s = &db["openid"];
    let creds: Vec<_> = items(&db["dcx"]["credentials"])
        .iter()
        .filter_map(|v| own(db, owner, &v["credential"]["id"]).ok())
        .map(|c| json!({"id":c["id"],"type":KIND,"expiresAt":c["expiresAt"]}))
        .collect();
    let imported: Vec<_> = items(&s["imported"])
        .iter()
        .map(|x| x["record"].clone())
        .collect();
    let requests:Vec<_>=items(&s["requests"]).iter().map(|x|{
   let exp=num(&x["exp"]);
   let status=if !x["verifiedAt"].is_null(){"verified"}else if exp>seconds(){"pending"}else{"expired"};
   let mut result=json!({"id":x["id"],"issuer":x["issuer"],"expiresAt":iso(exp*1000),"status":status});
   if status=="verified"{result["verifiedAt"]=x["verifiedAt"].clone();result["subject"]=x["subject"].clone()}
   result
 }).collect();
    json!({"enabled":true,"issuerPin":hash(&ctx.signer.jwk),"allowedOrigins":ctx.allowed,
   "credentials":creds,"imported":imported,"requests":requests})
}
pub fn handle(r: &mut Request) -> Result<V> {
    let origin = r.origin.clone();
    if !https(&origin) {
        if r.path == "/api/openid/list" {
            return Ok(
                json!({"enabled":false,"allowedOrigins":[],"credentials":[],"requests":[],"imported":[]}),
            );
        }
        return Err(err(403, "OpenID requires HTTPS."));
    }
    let configured = env::var("WEB5_OPENID_PINS").unwrap_or_default();
    let pins: V = if configured.is_empty() {
        json!({})
    } else {
        serde_json::from_str(&configured).map_err(|_| err(503, "Invalid issuer configuration."))?
    };
    let mut allowed = vec![origin.clone()];
    for peer in env::var("WEB5_FEDERATION_PEERS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
    {
        if https(peer)
            && !allowed.iter().any(|o| o == peer)
            && text(&pins[peer])
                .strip_prefix("sha256:")
                .is_some_and(|pin| {
                    pin.len() == 64
                        && pin
                            .bytes()
                            .all(|v| v.is_ascii_hexdigit() && !v.is_ascii_uppercase())
                })
        {
            allowed.push(peer.into())
        }
    }
    let ctx = Context {
        signer: Signer::new(&r.store, "openid-issuer")?,
        allowed,
        pins,
    };
    if r.path == META {
        return Ok(metadata(&origin, &ctx.signer.jwk));
    }
    if r.path == "/.well-known/oauth-authorization-server" {
        return Ok(
            json!({"issuer":origin,"token_endpoint":format!("{origin}{WIRE}token"),
    "response_types_supported":[],"grant_types_supported":[GRANT],"token_endpoint_auth_methods_supported":["none"],
    "pre-authorized_grant_anonymous_access_supported":true}),
        );
    }
    let path = r.path.clone();
    if let Some(op) = path.strip_prefix(WIRE) {
        return match external(&ctx, r, op) {
            Ok(value) => Ok(value),
            Err(e) => {
                if e.status == 401 {
                    r.status = 401;
                    r.set_header("WWW-Authenticate", "Bearer error=\"invalid_token\"")?;
                    return Ok(json!({"error":"invalid_token"}));
                }
                r.status = 400;
                let code = match op {
                    "credential" => "invalid_proof",
                    "token" => "invalid_grant",
                    _ => "invalid_request",
                };
                Ok(json!({"error":code}))
            }
        };
    }
    let op = path.strip_prefix("/api/openid/").ok_or_else(invalid)?;
    let db = r.store.read()?;
    let owner = &r.user["id"];
    check(
        !owner.is_null() && r.check_user(&db)?["id"] == *owner,
        401,
        "Sign in again.",
    )?;
    if op == "list" {
        return Ok(listing(&ctx, r, &db));
    }
    if op == "preview" {
        return Ok(ctx.preview(text(&r.input["uri"]))?.0);
    }
    let (result,approval)=r.store.update(|db|{
   check(r.check_user(db)?["id"]==*owner,401,"Sign in again.")?;
   let proof=r.authorize(db)?;
   let exp=seconds()+300;
   push(&mut data(db)["consents"],json!({"owner":owner,"op":op,"at":now(),"proof":proof}));
   let output=match op{
    "offer"=>{
      let source=&r.input["credentialId"];
      own(db,owner,source)?;
      let code=token(32);
      let tx=format!("{:08}",rand::rngs::OsRng.gen_range(0..100000000));
      push(&mut data(db)["offers"],json!({"code":hash(&json!(code)),"pin":hash(&json!([code,tx])),"attempts":0,"source":source,"exp":exp,"owner":owner}));
      json!({"uri":offer(&origin,&code),"txCode":tx,"expiresAt":iso(exp*1000)})
    }
    "request"=>{
      let issuer=text(&r.input["issuer"]);
      ctx.approved(issuer)?;
      let id=token(32);
      let nonce=token(32);
      push(&mut data(db)["requests"],json!({"id":id,"nonce":nonce,"owner":owner,"exp":exp,"issuer":issuer}));
      json!({"uri":presentation(&origin,issuer,&id,&nonce),"expiresAt":iso(exp*1000)})
    }
    "import"|"share"=>V::Null,
    _=>return Err(err(404,"Unknown OpenID endpoint."))
   };
   Ok((output,proof))
 })?;
    if !result.is_null() {
        return Ok(result);
    }
    if op == "import" {
        receive(&ctx, r, approval)
    } else {
        share(&ctx, r, &db["openid"])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn context() -> Context {
        let private = gen_jwk();
        Context {
            signer: Signer {
                purpose: "openid-issuer".into(),
                kid: String::new(),
                jwk: public_jwk(&private),
                private: Some(private),
            },
            allowed: vec![
                "https://issuer.example".into(),
                "https://verifier.example".into(),
            ],
            pins: json!({}),
        }
    }
    #[test]
    fn strict_uris() {
        let ctx = context();
        let code = token(32);
        let issuer = "https://issuer.example";
        let uri = offer(issuer, &code);
        assert_eq!(ctx.preview(&uri).unwrap().1, code);
        assert!(ctx.preview(&(uri + "&extra=x")).is_err());
        assert!(
            ctx.preview(&offer("https://unknown.example", &code))
                .is_err()
        );
        let link = presentation("https://verifier.example", issuer, &token(32), &token(32));
        assert_eq!(ctx.preview(&link).unwrap().0["issuer"], issuer);
        assert!(
            ctx.preview(&link.replace("direct_post", "fragment"))
                .is_err()
        );
    }
    #[test]
    fn proof_binds_key_and_type() {
        let ctx = context();
        let other = context();
        let claims = json!({"nonce":token(32),"iat":seconds(),"aud":"https://issuer.example"});
        let proof = ctx.signer.jwt(&claims, Kind::HolderProof).unwrap();
        assert_eq!(
            verified(&proof, &ctx.signer.jwk, Kind::HolderProof).unwrap(),
            claims
        );
        assert!(verified(&proof, &ctx.signer.jwk, Kind::Token).is_err());
        assert!(verified(&proof, &other.signer.jwk, Kind::HolderProof).is_err());
        assert!(verified(&proof, &ctx.signer.jwk, Kind::Status).is_err());
        assert!(verified(&format!("{proof}="), &ctx.signer.jwk, Kind::HolderProof).is_err());
        assert!(decode(&b64(br#"{"alg":"ES256","alg":"ML-DSA-65"}"#)).is_err());
        let mut unexpected = header(&ctx.signer.jwk, Kind::HolderProof);
        unexpected["alg"] = json!("ES256");
        let body = format!("{}.{}", encode(&unexpected), encode(&claims));
        let sig = sign_ml_dsa(ctx.signer.private.as_ref().unwrap(), body.as_bytes()).unwrap();
        assert!(verified(&format!("{body}.{sig}"), &ctx.signer.jwk, Kind::HolderProof).is_err());
    }
    #[test]
    fn issuer_metadata_pins_only_the_canonical_akp_and_suite() -> Result<()> {
        let issuer = "https://issuer.example";
        let public = context().signer.jwk;
        let raw = format!(
            r#"{{"alg":"ML-DSA-65","kty":"AKP","pub":{}}}"#,
            public["pub"]
        );
        let fingerprint = sha256(raw.as_bytes());
        let pin = json!(format!("sha256:{}", hex::encode(&fingerprint)));
        let advertised = metadata(issuer, &public);
        assert_eq!(advertised["jwks"]["keys"][0]["kid"], b64(&fingerprint));
        assert_eq!(partner_key(issuer, &pin, &advertised)?, public);
        assert!(partner_key(issuer, &json!(hash(&context().signer.jwk)), &advertised).is_err());
        for field in ["priv", "kid", "pub", "use", "alg"] {
            let mut changed = advertised.clone();
            changed["jwks"]["keys"][0][field] = json!("changed");
            assert!(partner_key(issuer, &pin, &changed).is_err());
        }
        let mut changed = advertised.clone();
        changed["credential_configurations_supported"][KIND]["credential_signing_alg_values_supported"] =
            json!(["ML-DSA-65", "ES256"]);
        assert!(partner_key(issuer, &pin, &changed).is_err());
        let mut changed = advertised;
        changed["credential_configurations_supported"][KIND]["proof_types_supported"]["jwt"]["proof_signing_alg_values_supported"] =
            json!(["ES256"]);
        assert!(partner_key(issuer, &pin, &changed).is_err());
        Ok(())
    }
    #[test]
    fn one_time_code_and_pin_limit() {
        let code = token(32);
        let mut db = json!({"dcx":{"credentials":[{"owner":"alice","credential":{"type":KIND,"id":"source","expiresAt":iso(millis()+3600000)}}]}});
        push(
            &mut data(&mut db)["offers"],
            json!({"owner":"alice","source":"source","code":hash(&json!(code)),"pin":hash(&json!([code,"00000012"])),"attempts":0,"exp":seconds()+300}),
        );
        let mut locked = db.clone();
        let correct = json!({(PRE):code,"tx_code":"00000012"});
        for _ in 0..3 {
            assert!(
                exchange(&mut locked, &json!({(PRE):code,"tx_code":"00000000"}))
                    .unwrap()
                    .is_none()
            )
        }
        assert!(exchange(&mut locked, &correct).is_err());
        let access = exchange(&mut db, &correct).unwrap().unwrap();
        assert!(live_grant(
            &db["openid"]["offers"][0],
            &hash(&json!(access))
        ));
        assert!(exchange(&mut db, &correct).is_err());
    }

    #[test]
    fn issue_present_and_reject_replay() -> Result<()> {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("store"), "", "")?;
        let ctx = context();
        let holder = context();
        let origin = "https://issuer.example";
        let source = uuid();
        let access = token(32);
        let nonce = token(32);
        let state = token(32);
        let challenge = token(32);
        store.update(|db|{
    *db=json!({"dcx":{"credentials":[{"owner":"alice","credential":{"id":source,"type":KIND,"expiresAt":iso(millis()+600000)}}]}});
    let s=data(db);
    push(&mut s["offers"],json!({"source":source,"owner":"alice","access":hash(&json!(access)),"deadline":seconds()+120}));
    push(&mut s["nonces"],json!({"hash":hash(&json!(nonce)),"exp":seconds()+120}));
    push(&mut s["requests"],json!({"id":state,"nonce":challenge,"issuer":origin,"exp":seconds()+120}));
    Ok(())
  })?;
        let proof = holder.signer.jwt(
            &json!({"aud":origin,"nonce":nonce,"iat":seconds()}),
            Kind::HolderProof,
        )?;
        let mut r = Request {
            store,
            origin: origin.into(),
            input: json!({"credential_configuration_id":KIND,"proofs":{"jwt":[proof]}}),
            path: String::new(),
            user: V::Null,
            data_dir: dir.path().into(),
            ip: String::new(),
            headers: Default::default(),
            approval_id: String::new(),
            digest: String::new(),
            status: 200,
            response_headers: Default::default(),
        };
        r.headers
            .insert("authorization", format!("Bearer {access}").parse().unwrap());
        let credential = issue(&ctx, &r)?["credentials"][0]["credential"].clone();
        assert!(issue(&ctx, &r).is_err());
        r.input = json!({"id":source,"nonce":nonce});
        let result = external(&ctx, &r, "status")?;
        let signed_status = text(&result["status"]);
        let jwk = &ctx.signer.jwk;
        check_status(jwk, signed_status, origin, &source, &nonce)?;
        assert!(verified(signed_status, jwk, Kind::Token).is_err());
        assert!(check_status(jwk, signed_status, origin, &source, &token(32)).is_err());
        assert!(check_status(jwk, signed_status, origin, &uuid(), &nonce).is_err());
        assert!(
            check_status(jwk, signed_status, "https://other.example", &source, &nonce).is_err()
        );
        assert!(check_status(&holder.signer.jwk, signed_status, origin, &source, &nonce).is_err());
        let uri = presentation(origin, origin, &state, &challenge);
        let fresh = token(32);
        r.input = json!({"state":state,"nonce":fresh});
        let receipt = external(&ctx, &r, "confirm")?;
        let confirmation = text(&receipt["confirmation"]);
        check_request(jwk, confirmation, origin, &uri, &fresh)?;
        let changed = presentation(origin, "https://other.example", &state, &challenge);
        assert!(check_request(jwk, confirmation, origin, &changed, &fresh).is_err());
        assert!(check_request(jwk, confirmation, origin, &uri, &token(32)).is_err());
        assert!(check_request(jwk, signed_status, origin, &uri, &fresh).is_err());
        assert!(check_request(&holder.signer.jwk, confirmation, origin, &uri, &fresh).is_err());
        let presentation = |aud: &str| {
            holder.signer.jwt(&json!({"iss":did(&holder.signer.jwk),"aud":aud,"nonce":challenge,
    "iat":seconds(),"exp":seconds()+60,"vp":{"type":["VerifiablePresentation"],"verifiableCredential":[credential]}}),Kind::Token)
        };
        r.input = json!({"state":state,"vp_token":json!({"enrollment":[presentation("wrong")?]}).to_string()});
        assert!(present(&ctx, &r).is_err());
        r.input["vp_token"] = json!(
            json!({"enrollment":[presentation(&format!("redirect_uri:{origin}{WIRE}present"))?]})
                .to_string()
        );
        assert!(present(&ctx, &r).is_ok());
        assert!(present(&ctx, &r).is_err());
        r.input = json!({"state":state,"nonce":token(32)});
        assert!(external(&ctx, &r, "confirm").is_err());
        r.store.update(|db| {
            db["dcx"]["credentials"][0]["credential"]["revokedAt"] = json!(now());
            Ok(())
        })?;
        r.input = json!({"id":source,"nonce":nonce});
        let withdrawn = external(&ctx, &r, "status")?;
        assert!(check_status(jwk, text(&withdrawn["status"]), origin, &source, &nonce).is_err());
        assert!(
            ctx.validate(&r, origin, text(&credential), &holder.signer.jwk)
                .is_err()
        );
        Ok(())
    }
}
