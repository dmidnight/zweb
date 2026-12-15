//! An opt-in web DID for the wallet, independent of login credentials and
//! pairwise delivery keys. The private rotation log is never published.
use crate::{auth, common::*, custody};

const CREATE: &str = "/api/identity/create";
const ROTATE: &str = "/api/identity/rotate";
const MAX_KEYS: usize = 128;

fn integrity(ok: bool) -> Result<()> {
    check(ok, 503, "Wallet identity history could not be verified.")
}
fn valid_alias(s: &str) -> bool {
    s.len() == 43 && unb64(s).is_ok_and(|x| x.len() == 32 && b64(&x) == s)
}
fn address(origin: &str, alias: &str) -> Result<(String, bool)> {
    let parsed = url::Url::parse(origin).map_err(|_| err(422, "Invalid wallet origin."))?;
    let local = parsed.host_str() == Some("localhost");
    require(
        valid_alias(alias)
            && parsed.origin().ascii_serialization() == origin
            && parsed.domain().is_some()
            && (parsed.scheme() == "https" || local && parsed.scheme() == "http"),
        "A DNS name and HTTPS are required outside localhost.",
    )?;
    let authority = parsed[url::Position::BeforeHost..url::Position::AfterPort].replace(':', "%3A");
    Ok((format!("did:web:{authority}:identities:{alias}"), local))
}

fn signing_input(kid: &V, kind: &str, statement: &V) -> String {
    let h = json!({"alg":"ML-DSA-65","typ":"web5-identity+jws","kid":kid});
    let c = json!({"protocol":"web5.identity/1","kind":kind,"digest":hash(statement)});
    format!(
        "{}.{}",
        b64(canonical(&h).as_bytes()),
        b64(canonical(&c).as_bytes())
    )
}
struct Signer {
    purpose: String,
    public: V,
    local: Option<V>,
    kid: String,
}
impl Signer {
    fn load(store: &Store, slot: &str) -> Result<Self> {
        integrity(valid_alias(slot))?;
        let purpose = format!("identity:{slot}");
        if custody::enabled() {
            let k = custody::current(&purpose)?;
            integrity(valid_ml_dsa(&k["publicKey"]))?;
            Ok(Self {
                purpose,
                public: public_jwk(&k["publicKey"]),
                local: None,
                kid: text(&k["kid"]).into(),
            })
        } else {
            let key = store.read_key(&purpose)?;
            Ok(Self {
                purpose,
                public: signing_public_jwk(&key)?,
                local: Some(key),
                kid: String::new(),
            })
        }
    }
    fn sign(&self, kid: &V, kind: &str, statement: &V) -> Result<String> {
        let input = signing_input(kid, kind, statement);
        let sig = match &self.local {
            Some(key) => sign_ml_dsa(key, input.as_bytes())?,
            None => custody::sign_bytes(&self.purpose, input.as_bytes(), &self.kid)?,
        };
        Ok(format!("{input}.{sig}"))
    }
}
fn verify(signer: &V, kind: &str, statement: &V, proof: &V) -> Result<()> {
    let input = signing_input(&signer["kid"], kind, statement);
    integrity(text(proof).rsplit_once('.').is_some_and(|(body, sig)| {
        body == input && verify_ml_dsa(&signer["publicKeyJwk"], body.as_bytes(), sig)
    }))
}

fn document(did: &str, row: &V) -> V {
    let kid = &row["kid"];
    json!({
        "@context":["https://www.w3.org/ns/did/v1","https://w3id.org/security/suites/jws-2020/v1"],
        "id":did,
        "verificationMethod":[{"id":kid,"type":"JsonWebKey2020","controller":did,"publicKeyJwk":public_jwk(&row["publicKeyJwk"])}],
        "authentication":[kid],"assertionMethod":[kid]
    })
}
fn view(record: &V, origin: &str) -> Result<V> {
    if record.is_null() {
        return Ok(V::Null);
    }
    check(
        record["origin"] == origin,
        409,
        "The wallet DID belongs to a different origin.",
    )?;
    let alias = text(&record["alias"]);
    let (did, local) = address(origin, alias)?;
    let history = arr(&record["history"]);
    integrity((1..=MAX_KEYS).contains(&history.len()) && record["version"] == history.len())?;
    let mut prior: Option<&V> = None;
    for (i, row) in history.iter().enumerate() {
        let version = i + 1;
        let key = &row["publicKeyJwk"];
        let statement = omit(row, &["proof", "successor"]);
        integrity(
            row.as_object().is_some_and(|o| o.len() == 8)
                && row["did"] == did
                && row["version"] == version
                && row["kid"] == format!("{did}#key-{version}")
                && row["previous"] == json!(prior.map(hash))
                && valid_ml_dsa(key)
                && key == &public_jwk(key)
                && parse_time(&row["at"]) > 0
                && !history[..i].iter().any(|v| v["publicKeyJwk"] == *key),
        )?;
        verify(row, "proof", &statement, &row["proof"])?;
        if let Some(previous) = prior {
            verify(previous, "successor", &statement, &row["successor"])?;
        } else {
            integrity(row["successor"].is_null())?;
        }
        prior = Some(row);
    }
    let doc = document(&did, &history[history.len() - 1]);
    Ok(
        json!({"did":did,"url":format!("{origin}/identities/{alias}/did.json"),"local":local,
        "version":history.len(),"document":doc,"history":history}),
    )
}
pub fn public(store: &Store, origin: &str, alias: &str) -> Result<V> {
    check(valid_alias(alias), 404, "Unknown DID.")?;
    let db = store.read()?;
    let record = find(&db["identities"], "alias", alias)
        .filter(|r| r["origin"] == origin)
        .ok_or_else(|| err(404, "Unknown DID."))?;
    Ok(view(record, origin)?["document"].take())
}

fn prepare(store: &Store, origin: &str, prior: &V, user: &V) -> Result<V> {
    let mut history = arr(&prior["history"]).to_vec();
    require(
        history.len() < MAX_KEYS,
        "Wallet identity history limit reached.",
    )?;
    let version = history.len() + 1;
    let alias = prior["alias"]
        .as_str()
        .map(String::from)
        .unwrap_or_else(|| token(32));
    let (did, _) = address(origin, &alias)?;
    let slot = token(32);
    let signer = Signer::load(store, &slot)?;
    let statement = json!({"did":did,"version":version,"at":now(),"kid":format!("{did}#key-{version}"),
        "publicKeyJwk":signer.public,"previous":history.last().map(hash)});
    let proof = signer.sign(&statement["kid"], "proof", &statement)?;
    let successor = if let Some(previous) = history.last() {
        let old = Signer::load(store, text(&prior["slot"]))?;
        integrity(old.public == previous["publicKeyJwk"])?;
        Some(old.sign(&previous["kid"], "successor", &statement)?)
    } else {
        None
    };
    history.push(merge(
        &statement,
        &json!({"proof":proof,"successor":successor}),
    ));
    Ok(
        json!({"userId":user,"origin":origin,"alias":alias,"version":version,"history":history,"slot":slot,"approvals":prior["approvals"]}),
    )
}

fn mine<'a>(db: &'a V, user: &V) -> &'a V {
    find(&db["identities"], "userId", text(user)).unwrap_or(&V::Null)
}
pub fn handle(r: &mut Request) -> Result<V> {
    let mut snapshot = r.store.read()?;
    if r.user.is_null() {
        r.user = auth::session(&snapshot, r)
    }
    let user = r.check_user(&snapshot)?["id"].clone();
    let prior = mine(&snapshot, &user).clone();
    let current = view(&prior, &r.origin)?;
    if r.path == "/api/identity" {
        return Ok(json!({"identity":current}));
    }
    check(
        matches!(r.path.as_str(), CREATE | ROTATE),
        404,
        "Unknown identity endpoint.",
    )?;
    let version = num(&current["version"]);
    require(
        r.input.as_object().is_some_and(|o| o.len() == 1) && r.input["version"].is_u64(),
        "Expected only an identity version.",
    )?;
    check(
        (r.path == CREATE) == prior.is_null() && r.input["version"] == version,
        409,
        "Wallet identity changed. Refresh before continuing.",
    )?;
    r.digest = hash(&json!(["web5.identity.v1", r.path, r.origin, version]));
    // Signing may use an isolated process or the same encrypted database.
    // Avoid nested transactions and repeat the session and version checks on commit.
    r.authorize(&mut snapshot)?;
    let mut next = prepare(&r.store, &r.origin, &prior, &user)?;
    let identity = view(&next, &r.origin)?;
    r.store.update(|db| {
        check(
            mine(db, &user) == &prior,
            409,
            "Wallet identity changed. Refresh before continuing.",
        )?;
        let approval = r.authorize(db)?;
        push(&mut next["approvals"], approval);
        if prior.is_null() {
            integrity(find(&db["identities"], "alias", text(&next["alias"])).is_none())?;
            push(&mut db["identities"], next);
        } else {
            let item = db["identities"]
                .as_array_mut()
                .and_then(|a| a.iter_mut().find(|x| x["userId"] == user))
                .ok_or_else(|| err(409, "Wallet identity changed."))?;
            *item = next;
        }
        Ok(json!({"identity":identity}))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn authority_and_path_are_bound() {
        let alias = token(32);
        assert_eq!(
            address("http://localhost:4180", &alias).unwrap(),
            (format!("did:web:localhost%3A4180:identities:{alias}"), true)
        );
        assert_eq!(
            address("https://wallet.test", &alias).unwrap(),
            (format!("did:web:wallet.test:identities:{alias}"), false)
        );
        for origin in [
            "http://wallet.test",
            "https://wallet.test/path",
            "https://wallet.test@evil.test",
            "https://127.0.0.1",
        ] {
            assert!(address(origin, &alias).is_err());
        }
        assert!(address("https://wallet.test", "../").is_err());
    }

    #[test]
    fn approval_and_successor_proofs_guard_rotation() -> Result<()> {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("wallet"), "", "")?;
        let cookie = token(32);
        let session = hex::encode(sha256(cookie.as_bytes()));
        let user = token(32);
        let origin = "http://localhost:4180";
        let mut r = Request {
            path: "/api/identity".into(),
            input: json!({}),
            user: V::Null,
            origin: origin.into(),
            data_dir: dir.path().into(),
            store,
            headers: Default::default(),
            ip: "127.0.0.1".into(),
            approval_id: token(32),
            digest: String::new(),
            status: 200,
            response_headers: Default::default(),
        };
        r.headers.insert("host", "localhost:4180".parse().unwrap());
        r.headers.insert(
            "cookie",
            format!("web5-local-4180={cookie}").parse().unwrap(),
        );
        assert_eq!(handle(&mut r).unwrap_err().status, 401);
        let expires = millis() + 120000;
        r.store.update(|db| {
            *db = json!({"auth":{"sessions":[{"profile":"zweb.device/1","hash":session,"userId":user,"expires":expires}],
                "users":[{"id":user}],"approvals":[]}});
            Ok(())
        })?;
        assert!(handle(&mut r)?["identity"].is_null());
        let grant = |r: &Request| {
            r.store.update(|db|{
            let digest=hash(&json!(["web5.identity.v1",r.path,origin,r.input["version"]]));
            push(&mut db["auth"]["approvals"],json!({"session":session,"expires":expires,
                "id":hex::encode(sha256(r.approval_id.as_bytes())),"proof":{"userId":user,"digest":digest}}));
            Ok(())
        })
        };
        r.path = CREATE.into();
        r.input = json!({"version":0});
        assert_eq!(handle(&mut r).unwrap_err().status, 403);
        grant(&r)?;
        let first = handle(&mut r)?["identity"].take();
        assert_eq!(handle(&mut r).unwrap_err().status, 409);
        r.path = ROTATE.into();
        r.input = json!({"version":1});
        assert_eq!(handle(&mut r).unwrap_err().status, 403);
        r.approval_id = token(32);
        grant(&r)?;
        let second = handle(&mut r)?["identity"].take();
        assert_eq!(handle(&mut r).unwrap_err().status, 409);
        assert_eq!(first["did"], second["did"]);
        assert_eq!(second["version"], 2);
        assert_ne!(
            first["history"][0]["publicKeyJwk"],
            second["history"][1]["publicKeyJwk"]
        );
        let db = r.store.read()?;
        let rec = &db["identities"][0];
        let alias = text(&rec["alias"]);
        let doc = public(&r.store, origin, alias)?;
        assert_eq!(doc, second["document"]);
        assert_eq!(
            public(&r.store, "https://other.test", alias)
                .unwrap_err()
                .status,
            404
        );
        for field in ["userId", "slot", "history", "approvals", "proof"] {
            assert!(doc.get(field).is_none());
        }
        let key = &doc["verificationMethod"][0]["publicKeyJwk"];
        assert!(valid_ml_dsa(key));
        assert_eq!(*key, public_jwk(key));
        assert_eq!(key["alg"], "ML-DSA-65");
        assert_eq!(unb64(text(&key["pub"]))?.len(), 1952);
        assert!(!canonical(&second).contains(text(&rec["slot"])));
        assert!(!canonical(&second).contains(&user));
        for field in ["proof", "successor", "at", "kid", "previous"] {
            let mut corrupt = rec.clone();
            corrupt["history"][1][field] = json!("tampered");
            assert!(view(&corrupt, origin).is_err());
        }
        for (field, value) in [("priv", "secret"), ("alg", "ES256"), ("pub", "invalid")] {
            let mut corrupt = rec.clone();
            corrupt["history"][0]["publicKeyJwk"][field] = json!(value);
            assert!(view(&corrupt, origin).is_err());
        }
        Ok(())
    }
}
