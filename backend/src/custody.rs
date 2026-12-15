//! Isolated signing service. Keep the legacy encrypted vault, client pin,
//! key transitions, and authenticated HTTP envelopes byte-compatible.
use crate::common::*;
use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Router,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hmac::{Hmac, Mac};
use std::{
    collections::HashMap,
    env, fs,
    io::{Read, Write},
    os::unix::{
        fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        net::UnixStream,
    },
    sync::{Arc, Mutex},
    time::Duration,
};
const LIMIT: usize = 2 * 1024 * 1024;
const PROFILE: &str = "web5.custody.v1";
fn unavailable<T>(_: T) -> Error {
    err(
        503,
        "Signing service unavailable or rejected this operation.",
    )
}
fn ok(v: bool) -> Result<()> {
    check(v, 503, "Custody request rejected")
}
fn var(k: &str) -> String {
    env::var(k).unwrap_or_default()
}
pub fn enabled() -> bool {
    [
        "WEB5_CUSTODY_URL",
        "WEB5_CUSTODY_SOCKET",
        "WEB5_CUSTODY_PIN_FILE",
    ]
    .iter()
    .any(|k| !var(k).is_empty())
        || var("WEB5_REQUIRE_CUSTODY") == "1"
}
fn pin_path() -> Result<PathBuf> {
    let file = var("WEB5_CUSTODY_PIN_FILE");
    if !file.is_empty() {
        return Ok(file.into());
    }
    let path = PathBuf::from(var("WEB5_CUSTODY_SOCKET"));
    Ok(path
        .parent()
        .ok_or_else(|| unavailable(()))?
        .join("client.json"))
}
fn digest(data: &[u8]) -> String {
    hex::encode(sha256(data))
}
fn mac(token: &str, bytes: &[u8]) -> Result<Hmac<sha2::Sha256>> {
    let mut h = Hmac::<sha2::Sha256>::new_from_slice(token.as_bytes()).map_err(unavailable)?;
    h.update(bytes);
    Ok(h)
}
fn json_bytes(data: &[u8]) -> Result<V> {
    serde_json::from_slice(data).map_err(unavailable)
}
fn decode32(v: &V) -> Result<[u8; 32]> {
    unb64(text(v))?.try_into().map_err(unavailable)
}
fn directory(path: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(path)
        .map_err(unavailable)?;
    let m = fs::symlink_metadata(path).map_err(unavailable)?;
    ok(m.is_dir() && m.mode() & 0o077 == 0)
}
fn read_pin(path: &Path) -> Result<V> {
    let m = fs::symlink_metadata(path).map_err(unavailable)?;
    ok(m.is_file() && m.mode() & 0o077 == 0 && m.len() < 4096)?;
    let pin = json_bytes(&fs::read(path).map_err(unavailable)?)?;
    ok(pin["identity"]["kty"] == "OKP" && pin["identity"]["crv"] == "Ed25519")?;
    decode32(&pin["token"])?;
    Ok(pin)
}
fn purpose_allowed(p: &str) -> bool {
    let valid = |id: &str| {
        id.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
    };
    match p.split_once(':') {
        Some(("identity", id)) => identity_slot(id),
        Some(("openid-holder", id)) => id.len() == 43 && valid(id),
        Some(("federation-root" | "federation-transport", id)) => {
            (1..=96).contains(&id.len()) && valid(id)
        }
        _ => matches!(p, "journal" | "dcx" | "openid-issuer" | "dwn-receipt"),
    }
}
fn identity_slot(slot: &str) -> bool {
    slot.len() == 43 && unb64(slot).is_ok_and(|bytes| bytes.len() == 32)
}
fn identity_kid(kid: &str) -> bool {
    let Some((host, tail)) = kid
        .strip_prefix("did:web:")
        .and_then(|id| id.split_once(":identities:"))
    else {
        return false;
    };
    let Some((alias, version)) = tail.split_once("#key-") else {
        return false;
    };
    !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'%'))
        && identity_slot(alias)
        && version
            .parse::<u64>()
            .is_ok_and(|n| n > 0 && n.to_string() == version)
}
fn sha256_id(id: &str) -> bool {
    id.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}
fn validate(p: &str, bytes: &[u8]) -> Result<()> {
    ok(purpose_allowed(p))?;
    if p == "dcx" && bytes.starts_with(b"{") {
        let msg = json_bytes(bytes)?;
        return ok(crate::market::signable(&msg) && canonical(&msg).as_bytes() == bytes);
    }
    if p == "dwn-receipt" {
        let msg = json_bytes(bytes)?;
        let origin = text(&msg["origin"]);
        return ok(msg.as_object().is_some_and(|o| o.len() == 9)
            && msg["profile"] == "zweb.storage/1"
            && url::Url::parse(origin).is_ok_and(|u| {
                u.origin().ascii_serialization() == origin
                    && (u.scheme() == "https"
                        || u.scheme() == "http" && u.host_str() == Some("localhost"))
            })
            && identity_slot(text(&msg["account"]))
            && sha256_id(text(&msg["id"]))
            && ["seq", "bytes"]
                .iter()
                .all(|field| msg[*field].as_u64().is_some_and(|n| n > 0))
            && ["createdAt", "at"]
                .iter()
                .all(|field| parse_time(&msg[*field]) > 0)
            && msg["deleted"].is_boolean()
            && canonical(&msg).as_bytes() == bytes);
    }
    if p == "journal" {
        let msg = json_bytes(bytes)?;
        let event = num(&msg["seq"]) > 0
            && !text(&msg["command"]["type"]).is_empty()
            && matches!(
                text(&msg["proof"]["type"]),
                "web5.approve.v1" | "web5.machine.v1"
            )
            && msg["stateDigest"].is_string();
        let seal = msg["profile"].is_string() && msg["head"].is_string() && msg["count"].is_u64();
        return ok(msg["type"] != "web5.rotate.v1"
            && msg["realm"].is_string()
            && (event || seal)
            && canonical(&msg).as_bytes() == bytes);
    }
    let raw = std::str::from_utf8(bytes).map_err(unavailable)?;
    let (hdr, claims) = raw.split_once('.').ok_or_else(|| unavailable(()))?;
    let h = json_bytes(&unb64(hdr)?)?;
    let c = json_bytes(&unb64(claims)?)?;
    ok(h["alg"] == "ES256")?;
    let typ = text(&h["typ"]);
    if p == "openid-issuer" {
        return ok(typ == "JWT" && has(&c["vc"]["type"], "PasskeyEnrollmentCredential"));
    }
    if p.starts_with("openid-holder:") {
        ok(c["vc"].is_null())?;
        return ok(match typ {
            "openid4vci-proof+jwt" => {
                !text(&c["nonce"]).is_empty() && !text(&c["aud"]).is_empty() && c["vp"].is_null()
            }
            "JWT" => has(&c["vp"]["type"], "VerifiablePresentation"),
            _ => false,
        });
    }
    ok(h["kid"].is_string())?;
    if p == "dcx" {
        return ok(typ == "vc+jwt"
            && has(&c["type"], "VerifiableCredential")
            && c["issuer"].is_string()
            && !text(&c["credentialSubject"]["id"]).is_empty());
    }
    let kind = text(&c["kind"]);
    if p.starts_with("identity:") {
        let digest = text(&c["digest"]);
        return ok(identity_kid(text(&h["kid"]))
            && matches!(kind, "proof" | "successor")
            && sha256_id(digest)
            && h == json!({"alg":"ES256","typ":"web5-identity+jws","kid":h["kid"]})
            && c == json!({"protocol":"web5.identity/1","kind":kind,"digest":digest})
            && hdr == b64(canonical(&h).as_bytes())
            && claims == b64(canonical(&c).as_bytes()));
    }
    ok(typ == "web5-federation+jws"
        && c["protocol"] == "web5.federation/1"
        && if p.starts_with("federation-root:") {
            matches!(kind, "binding" | "directory" | "receipt")
        } else {
            matches!(kind, "successor" | "proof" | "delivery" | "status")
        })
}
fn transition(p: &str, previous: &V, next: &V) -> V {
    json!({"type":"web5.rotate.v1","purpose":p,"previousKid":previous["kid"],"kid":next["kid"],"publicKey":next["publicKey"]})
}
fn replace(ring: &mut V, p: &str) -> Result<V> {
    let secret = gen_jwk();
    let public = public_jwk(&secret);
    let mut next = json!({"publicKey":public,"kid":hash(&public)});
    if let Some(previous) = arr(&ring["history"]).last() {
        let body = transition(p, previous, &next);
        next["transition"] = json!({"body":body,"signature":sign_es256(&ring["secret"],canonical(&body).as_bytes())?});
    }
    ring["secret"] = secret;
    push(&mut ring["history"], next.clone());
    Ok(next)
}
fn dispatch(data: &mut V, input: &V) -> Result<V> {
    let p = text(&input["purpose"]);
    ok(purpose_allowed(p) && data["profile"] == PROFILE)?;
    let ring = &mut data["rings"][p];
    if ring.is_null() {
        replace(ring, p)?;
    }
    let last = arr(&ring["history"])
        .last()
        .ok_or_else(|| unavailable(()))?;
    let mut key = json!({"publicKey":last["publicKey"],"kid":last["kid"]});
    match text(&input["op"]) {
        "current" => Ok(key),
        "keys" => Ok(ring["history"].clone()),
        "sign" => {
            ok(input.get("expectedKid").is_none() || input["expectedKid"] == last["kid"])?;
            let bytes = unb64(text(&input["bytes"]))?;
            validate(p, &bytes)?;
            key["signature"] = sign_es256(&ring["secret"], &bytes).map(V::String)?;
            Ok(key)
        }
        _ => Err(unavailable(())),
    }
}
fn vault_dir() -> Result<PathBuf> {
    let d = var("WEB5_CUSTODY_DIR");
    ok(!d.is_empty())?;
    directory(Path::new(&d))?;
    Ok(d.into())
}
fn vault() -> Result<Store> {
    let key = var("WEB5_CUSTODY_STORE_KEY");
    ok(!key.is_empty() || var("WEB5_STORE_KEY").is_empty())?;
    Store::open(&vault_dir()?, "", &key)
}
pub fn rotate(purpose: &str, expected_kid: &str) -> Result<V> {
    ok(matches!(purpose, "journal" | "dcx") && !expected_kid.is_empty())?;
    vault()?.update(|db| {
        ok(db["profile"] == PROFILE)?;
        let ring = &mut db["rings"][purpose];
        ok(arr(&ring["history"])
            .last()
            .is_some_and(|k| k["kid"] == expected_kid))?;
        replace(ring, purpose)
    })
}

struct Service {
    store: Store,
    identity: SigningKey,
    token: String,
    seen: Mutex<HashMap<String, i64>>,
}
impl Service {
    fn init(store: Store, file: &Path) -> Result<Self> {
        let (identity,secret)=store.update(|db|{
    if db.is_null(){
      ok(!file.exists())?;
      let mut seed=zeroize::Zeroizing::new([0u8;32]);
      rand::RngCore::try_fill_bytes(&mut rand::rngs::OsRng,seed.as_mut()).map_err(unavailable)?;
      let sk=SigningKey::from_bytes(&seed);
      *db=json!({"profile":PROFILE,"rings":{},"token":token(32),"identity":{"kty":"OKP","crv":"Ed25519","d":b64(&sk.to_bytes()),"x":b64(&sk.verifying_key().to_bytes())}});
    }
    ok(db["profile"]==PROFILE)?;
    let sk=SigningKey::from_bytes(&decode32(&db["identity"]["d"])?);
    ok(sk.verifying_key().to_bytes()==decode32(&db["identity"]["x"])?)?;
    decode32(&db["token"])?;
    Ok((sk,text(&db["token"]).to_owned()))
  })?;
        let pin = json!({"identity":{"kty":"OKP","crv":"Ed25519","x":b64(&identity.verifying_key().to_bytes())},"token":secret});
        if !file.exists() {
            let mut f = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(file)
                .map_err(unavailable)?;
            f.write_all(pin.to_string().as_bytes())
                .map_err(unavailable)?;
            f.sync_all().map_err(unavailable)?;
        }
        ok(read_pin(file)? == pin)?;
        Ok(Self {
            store,
            identity,
            token: secret,
            seen: Mutex::default(),
        })
    }
    fn reply(&self, auth: &str, data: &[u8]) -> Result<(String, String)> {
        mac(&self.token, data)?
            .verify_slice(&unb64(auth)?)
            .map_err(unavailable)?;
        let input = json_bytes(data)?;
        let time = millis();
        let ts = input["time"].as_i64().ok_or_else(|| unavailable(()))?;
        ok(ts.abs_diff(time) <= 30000)?;
        decode32(&input["nonce"])?;
        let nonce = text(&input["nonce"]);
        {
            let mut seen = self.seen.lock().map_err(unavailable)?;
            seen.retain(|_, until| *until >= time);
            ok(seen.len() < 10000 && !seen.contains_key(nonce))?;
            seen.insert(nonce.to_owned(), ts + 30000);
        }
        let result = self.store.update(|db| dispatch(db, &input))?;
        let envelope = json!({"request":digest(data),"result":result}).to_string();
        ok(envelope.len() <= LIMIT)?;
        let proof = self.identity.sign(envelope.as_bytes());
        Ok((b64(&proof.to_bytes()), envelope))
    }
}

async fn endpoint(
    State(service): State<Arc<Service>>,
    headers: HeaderMap,
    data: Bytes,
) -> Response {
    let auth = headers
        .get("x-web5-auth")
        .and_then(|h| h.to_str().ok())
        .unwrap_or("")
        .to_owned();
    match tokio::task::spawn_blocking(move || service.reply(&auth, &data)).await {
        Ok(Ok((proof, body))) => (
            [
                ("content-type", "application/json"),
                ("x-web5-proof", proof.as_str()),
            ],
            body,
        )
            .into_response(),
        _ => StatusCode::FORBIDDEN.into_response(),
    }
}
fn router(service: Service) -> Router {
    Router::new()
        .route("/v1/custody", post(endpoint))
        .layer(DefaultBodyLimit::max(LIMIT))
        .with_state(Arc::new(service))
}
pub fn serve() -> Result<()> {
    let socket = PathBuf::from(var("WEB5_CUSTODY_SOCKET"));
    let parent = socket.parent().ok_or_else(|| unavailable(()))?;
    directory(parent)?;
    let dir = vault_dir()?;
    ok(fs::canonicalize(parent).map_err(unavailable)?
        != fs::canonicalize(&dir).map_err(unavailable)?)?;
    let file = pin_path()?;
    ok(!file.exists() || dir.join("realm.sqlite").is_file())?;
    if let Ok(prior) = fs::symlink_metadata(&socket) {
        ok(prior.file_type().is_socket()
            && UnixStream::connect(&socket)
                .is_err_and(|e| e.kind() == std::io::ErrorKind::ConnectionRefused))?;
        ok(fs::symlink_metadata(&socket).map_err(unavailable)?.ino() == prior.ino())?;
        fs::remove_file(&socket).map_err(unavailable)?;
    }
    let service = Service::init(vault()?, &file)?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(unavailable)?
        .block_on(async {
            let listener = tokio::net::UnixListener::bind(&socket).map_err(unavailable)?;
            fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).map_err(unavailable)?;
            axum::serve(listener, router(service))
                .await
                .map_err(unavailable)
        })
}

struct Client {
    socket: String,
    url: String,
    pin: V,
}
impl Client {
    fn new() -> Result<Self> {
        Ok(Self {
            socket: var("WEB5_CUSTODY_SOCKET"),
            url: var("WEB5_CUSTODY_URL"),
            pin: read_pin(&pin_path()?)?,
        })
    }
    fn call(&self, payload: V) -> Result<V> {
        let mut request = payload;
        request["nonce"] = V::String(token(32));
        request["time"] = json!(millis());
        let data = request.to_string().into_bytes();
        ok(data.len() <= LIMIT)?;
        let tag = b64(&mac(text(&self.pin["token"]), &data)?
            .finalize()
            .into_bytes());
        let mut builder = reqwest::blocking::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(Duration::from_secs(8));
        let base = if self.socket.is_empty() {
            let url = url::Url::parse(&self.url).map_err(unavailable)?;
            ok(url.scheme() == "https" && url.origin().ascii_serialization() == self.url)?;
            self.url.as_str()
        } else {
            ok(self.url.is_empty())?;
            builder = builder.unix_socket(PathBuf::from(&self.socket));
            "http://localhost"
        };
        let proof_key = VerifyingKey::from_bytes(&decode32(&self.pin["identity"]["x"])?)
            .map_err(unavailable)?;
        let response = builder
            .build()
            .map_err(unavailable)?
            .post(format!("{base}/v1/custody"))
            .header("Content-Type", "application/json")
            .header("X-Web5-Auth", tag)
            .body(data.clone())
            .send()
            .map_err(unavailable)?;
        ok(response.status() == 200)?;
        let proof = response
            .headers()
            .get("x-web5-proof")
            .and_then(|h| h.to_str().ok())
            .ok_or_else(|| unavailable(()))?;
        let sig = Signature::from_slice(&unb64(proof)?).map_err(unavailable)?;
        let mut body = vec![];
        response
            .take((LIMIT + 1) as u64)
            .read_to_end(&mut body)
            .map_err(unavailable)?;
        ok(body.len() <= LIMIT)?;
        proof_key.verify_strict(&body, &sig).map_err(unavailable)?;
        let mut reply = json_bytes(&body)?;
        ok(reply["request"] == digest(&data))?;
        let result = reply["result"].take();
        let keys = if result.is_array() {
            arr(&result)
        } else {
            std::slice::from_ref(&result)
        };
        ok(!keys.is_empty())?;
        for key in keys {
            let public = &key["publicKey"];
            ok(public["crv"] == "P-256"
                && public["kty"] == "EC"
                && public.get("d").is_none()
                && key["kid"] == hash(public))?;
        }
        Ok(result)
    }
    fn history(&self, p: &str) -> Result<V> {
        let result = self.call(json!({"op":"keys","purpose":p}))?;
        ok(result.is_array() && result[0].get("transition").is_none())?;
        for pair in arr(&result).windows(2) {
            let body = transition(p, &pair[0], &pair[1]);
            let proof = &pair[1]["transition"];
            ok(proof["body"] == body
                && verify_es256(
                    &pair[0]["publicKey"],
                    canonical(&body).as_bytes(),
                    text(&proof["signature"]),
                ))?;
        }
        Ok(result)
    }
    fn sign(&self, p: &str, bytes: &[u8], kid: &str) -> Result<String> {
        ok(!kid.is_empty())?;
        let res =
            self.call(json!({"op":"sign","purpose":p,"bytes":b64(bytes),"expectedKid":kid}))?;
        let sig = text(&res["signature"]);
        ok(kid == text(&res["kid"]) && verify_es256(&res["publicKey"], bytes, sig))?;
        Ok(sig.to_string())
    }
}
pub fn current(purpose: &str) -> Result<V> {
    Client::new()?.call(json!({"op":"current","purpose":purpose}))
}
pub fn history(purpose: &str) -> Result<V> {
    Client::new()?.history(purpose)
}
pub fn sign_bytes(purpose: &str, bytes: &[u8], kid: &str) -> Result<String> {
    Client::new()?.sign(purpose, bytes, kid)
}
pub fn health() -> Result<()> {
    current("journal").map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preserves_existing_pin_and_rejects_replacement() -> Result<()> {
        let temp = tempfile::tempdir().map_err(unavailable)?;
        let pin = temp.path().join("client.json");
        let vault = temp.path().join("private");
        let store = Store::open(&vault, "", "")?;
        let sk = SigningKey::from_bytes(&[7; 32]);
        let x = b64(&sk.verifying_key().to_bytes());
        let token = b64(&[9; 32]);
        let data = json!({"profile":PROFILE,"token":token,"identity":{"crv":"Ed25519","d":b64(&sk.to_bytes()),"x":x,"kty":"OKP"},"rings":{}});
        store.update(|db| {
            *db = data;
            Ok(())
        })?;
        let original = format!(
            r#"{{"identity":{{"crv":"Ed25519","x":"{x}","kty":"OKP"}},"token":"{token}"}}"#
        );
        fs::OpenOptions::new()
            .create_new(true)
            .mode(0o600)
            .write(true)
            .open(&pin)
            .map_err(unavailable)?
            .write_all(original.as_bytes())
            .map_err(unavailable)?;
        let service = Service::init(store.clone(), &pin)?;
        assert_eq!(fs::read_to_string(&pin).map_err(unavailable)?, original);
        assert_eq!(service.identity.verifying_key(), sk.verifying_key());
        fs::write(&pin, original.replace(&token, &b64(&[8; 32]))).map_err(unavailable)?;
        assert!(Service::init(store, &pin).is_err());
        Ok(())
    }
    #[test]
    fn storage_receipt_scope() -> Result<()> {
        let mut db = json!({"profile":PROFILE});
        let purpose = "dwn-receipt";
        let key = dispatch(&mut db, &json!({"op":"current","purpose":purpose}))?;
        let receipt = json!({"profile":"zweb.storage/1","origin":"https://store.example",
            "account":token(32),"id":hash(&key),"seq":1,"bytes":44,"createdAt":now(),"deleted":false,"at":now()});
        for change in [
            json!({}),
            json!({"origin":"http://localhost:4180","deleted":true,"seq":2}),
        ] {
            let bytes = canonical(&merge(&receipt, &change));
            let out = dispatch(
                &mut db,
                &json!({"op":"sign","purpose":purpose,"expectedKid":key["kid"],"bytes":b64(bytes.as_bytes())}),
            )?;
            assert!(verify_es256(
                &key["publicKey"],
                bytes.as_bytes(),
                text(&out["signature"])
            ));
            assert!(validate("journal", bytes.as_bytes()).is_err());
            assert!(validate(purpose, format!(" {bytes}").as_bytes()).is_err());
        }
        for change in [
            json!({"profile":"web5.rotate.v1"}),
            json!({"extra":true}),
            json!({"account":"bad"}),
            json!({"id":"sha256:abc"}),
            json!({"origin":"https://store.example/spoof"}),
            json!({"bytes":0}),
            json!({"seq":1.5}),
            json!({"createdAt":null}),
            json!({"deleted":"false"}),
            json!({"at":"yesterday"}),
        ] {
            assert!(validate(purpose, canonical(&merge(&receipt, &change)).as_bytes()).is_err());
        }
        Ok(())
    }
    #[test]
    fn identity_signing_scope() -> Result<()> {
        let purpose = format!("identity:{}", token(32));
        let mut db = json!({"profile":PROFILE});
        let key = dispatch(&mut db, &json!({"op":"current","purpose":purpose}))?;
        assert!(key["publicKey"].get("d").is_none());
        assert!(!purpose_allowed("identity:abc"));
        let kid = format!("did:web:localhost%3A4180:identities:{}#key-1", token(32));
        let header = json!({"alg":"ES256","typ":"web5-identity+jws","kid":kid});
        let claims = json!({"protocol":"web5.identity/1","kind":"proof","digest":hash(&key)});
        let msg = |h: &V, c: &V| {
            format!(
                "{}.{}",
                b64(canonical(h).as_bytes()),
                b64(canonical(c).as_bytes())
            )
        };
        for kind in ["proof", "successor"] {
            let bytes = msg(&header, &merge(&claims, &json!({"kind":kind})));
            let req = json!({"op":"sign","purpose":purpose,"bytes":b64(bytes.as_bytes()),"expectedKid":key["kid"]});
            let result = dispatch(&mut db, &req)?;
            assert!(verify_es256(
                &key["publicKey"],
                bytes.as_bytes(),
                text(&result["signature"])
            ));
            assert!(validate("federation-transport:a", bytes.as_bytes()).is_err());
        }
        for change in [
            json!({"kind":"delivery"}),
            json!({"digest":"sha256:abc"}),
            json!({"protocol":"web5.federation/1"}),
            json!({"vc":{}}),
        ] {
            assert!(validate(&purpose, msg(&header, &merge(&claims, &change)).as_bytes()).is_err());
        }
        for change in [
            json!({"kid":"did:web:bad#key-1"}),
            json!({"typ":"web5-federation+jws"}),
            json!({"alg":"none"}),
        ] {
            assert!(validate(&purpose, msg(&merge(&header, &change), &claims).as_bytes()).is_err());
        }
        Ok(())
    }
    #[test]
    fn scoped_keys() {
        let jws = |header: V, payload: V| {
            format!(
                "{}.{}",
                b64(header.to_string().as_bytes()),
                b64(payload.to_string().as_bytes())
            )
        };
        let token = jws(
            json!({"alg":"ES256","typ":"JWT"}),
            json!({"vc":{"type":["PasskeyEnrollmentCredential"]}}),
        );
        let holder = format!("openid-holder:{}", "p".repeat(43));
        assert!(validate("openid-issuer", token.as_bytes()).is_ok());
        assert!(validate(&holder, token.as_bytes()).is_err());
        let proof = jws(
            json!({"alg":"ES256","typ":"openid4vci-proof+jwt"}),
            json!({"nonce":"x","aud":"https://issuer.invalid"}),
        );
        assert!(validate(&holder, proof.as_bytes()).is_ok());
        assert!(validate("openid-issuer", proof.as_bytes()).is_err());
        let cert = jws(
            json!({"alg":"ES256","typ":"vc+jwt","kid":"k"}),
            json!({"type":["VerifiableCredential"],"issuer":"issuer","credentialSubject":{"id":"user"}}),
        );
        assert!(validate("dcx", cert.as_bytes()).is_ok());
        assert!(validate("journal", cert.as_bytes()).is_err());
        let binding = jws(
            json!({"alg":"ES256","typ":"web5-federation+jws","kid":"k"}),
            json!({"protocol":"web5.federation/1","kind":"binding"}),
        );
        assert!(validate("federation-root:a", binding.as_bytes()).is_ok());
        assert!(validate("federation-transport:a", binding.as_bytes()).is_err());
    }
    #[test]
    fn authenticated_socket_and_rotation() -> Result<()> {
        let temp = tempfile::tempdir_in("/tmp").map_err(unavailable)?;
        let socket = temp.path().join("s");
        let pin = temp.path().join("client.json");
        let store = Store::open(&temp.path().join("vault"), "", "")?;
        let service = Service::init(store.clone(), &pin)?;
        let req = json!({"op":"current","purpose":"journal","time":millis(),"nonce":token(32)})
            .to_string();
        let bytes = req.as_bytes();
        let tag = b64(&mac(&service.token, bytes)?.finalize().into_bytes());
        assert!(service.reply(&tag, bytes).is_ok());
        assert!(service.reply(&tag, bytes).is_err());
        let reopened = Service::init(store.clone(), &pin)?;
        let listener = std::os::unix::net::UnixListener::bind(&socket).map_err(unavailable)?;
        listener.set_nonblocking(true).map_err(unavailable)?;
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let handle = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    axum::serve(
                        tokio::net::UnixListener::from_std(listener).unwrap(),
                        router(reopened),
                    )
                    .with_graceful_shutdown(async {
                        let _ = rx.await;
                    })
                    .await
                    .unwrap();
                });
        });
        let mut client = Client {
            socket: socket.to_string_lossy().into_owned(),
            url: String::new(),
            pin: read_pin(&pin)?,
        };
        let first = client.history("journal")?;
        let msg = canonical(&json!({"realm":"r","head":"h","count":1,"profile":"web5-local/1"}));
        let kid = text(&first[0]["kid"]);
        client.sign("journal", msg.as_bytes(), kid)?;
        let second = store.update(|db| replace(&mut db["rings"]["journal"], "journal"))?;
        assert!(client.sign("journal", msg.as_bytes(), kid).is_err());
        client.sign("journal", msg.as_bytes(), text(&second["kid"]))?;
        assert_eq!(client.history("journal")?, json!([first[0], second]));
        client.pin["identity"]["x"] = json!(token(32));
        assert!(client.history("journal").is_err());
        let _ = tx.send(());
        handle.join().unwrap();
        Ok(())
    }
}
