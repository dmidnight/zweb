// Pinned, pairwise credential delivery. Network I/O never holds a storage lock.
use crate::{common::*, custody};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::AeadInPlace};
use hkdf::Hkdf;
use ml_kem::{
    Decapsulate, Encapsulate, KeyExport, Seed, TryKeyInit,
    ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey},
};
use rand::{RngCore, rngs::OsRng};
use sha2::Sha384;
use std::{env, io::Read, time::Duration};
use zeroize::Zeroizing;

const PROTOCOL: &str = "zweb.federation/1";
const ENVELOPE: &str = "zweb.federation.ml-kem-768.hkdf-sha384.aes-256-gcm/1";
const DAY: i64 = 86_400_000;
const FRESH: i64 = 300_000;
const MAX_MESSAGE: usize = 32 * 1024;
// 128 versioned bindings + signing and continuity proofs.
const MAX_DIRECTORY: u64 = 4 * 1024 * 1024;
fn invalid() -> Error {
    err(422, "Invalid federation proof.")
}
fn ensure(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(invalid()) }
}
fn valid_id(x: &V) -> bool {
    let x = text(x);
    x.len() == 43 && unb64(x).is_ok_and(|raw| raw.len() == 32 && b64(&raw) == x)
}
fn digest(v: &V) -> String {
    format!(
        "sha256:{}",
        hex::encode(sha256(format!("{PROTOCOL}\0{}", canonical(v)).as_bytes()))
    )
}
fn head(key: &V) -> String {
    b64(
        canonical(&json!({"alg":"ML-DSA-65","typ":"zweb-federation+jws","kid":digest(key)}))
            .as_bytes(),
    )
}
struct Signer {
    public: V,
    secret: Option<V>,
    purpose: String,
    kid: String,
}
impl Signer {
    fn load(store: &Store, purpose: String) -> Result<Self> {
        if custody::enabled() {
            let record = custody::current(&purpose)?;
            let key = &record["publicKey"];
            ensure(key == &public_jwk(key) && valid_ml_dsa(key))?;
            return Ok(Self {
                public: record["publicKey"].clone(),
                secret: None,
                purpose,
                kid: text(&record["kid"]).into(),
            });
        }
        let key = store.read_key(&purpose)?;
        Ok(Self {
            public: signing_public_jwk(&key)?,
            secret: Some(key),
            purpose,
            kid: String::new(),
        })
    }
    fn root(store: &Store, w: &V) -> Result<Self> {
        let root = Self::load(store, format!("federation-root:{}", text(&w["alias"])))?;
        ensure(root.public == w["root"] && digest(&root.public) == w["pin"])?;
        Ok(root)
    }
    fn transport(store: &Store, slot: &V) -> Result<Self> {
        Self::load(store, format!("federation-transport:{}", text(slot)))
    }
    fn sign(&self, kind: &str, fields: &V) -> Result<String> {
        let fields = merge(fields, &json!({"protocol":PROTOCOL,"kind":kind}));
        let body = format!(
            "{}.{}",
            head(&self.public),
            b64(canonical(&fields).as_bytes())
        );
        // Compact JWS appends a dot and a 3309-byte signature in base64url.
        ensure(body.len() + 1 + 3309 * 4 / 3 <= MAX_MESSAGE)?;
        let sig = match &self.secret {
            Some(k) => sign_ml_dsa(k, body.as_bytes())?,
            None => custody::sign_bytes(&self.purpose, body.as_bytes(), &self.kid)?,
        };
        ensure(verify_ml_dsa(&self.public, body.as_bytes(), &sig))?;
        Ok(format!("{body}.{sig}"))
    }
}
fn parse(t: &str, key: &V, kind: &str) -> Result<V> {
    ensure(t.len() <= MAX_MESSAGE)?;
    let mut pieces = t.split('.');
    let (Some(h), Some(p), Some(sig), None) =
        (pieces.next(), pieces.next(), pieces.next(), pieces.next())
    else {
        return Err(invalid());
    };
    ensure(
        key == &public_jwk(key)
            && valid_ml_dsa(key)
            && h == head(key)
            && verify_ml_dsa(key, format!("{h}.{p}").as_bytes(), sig),
    )?;
    let fields: V = serde_json::from_slice(&unb64(p)?).map_err(|_| invalid())?;
    ensure(
        b64(canonical(&fields).as_bytes()) == p
            && fields["protocol"] == PROTOCOL
            && fields["kind"] == kind,
    )?;
    Ok(fields)
}
fn identity(store: &Store, origin: &str, prior: &V) -> Result<V> {
    let alias = prior["alias"]
        .as_str()
        .map(String::from)
        .unwrap_or_else(|| token(32));
    let slot = json!(token(32));
    let sequence = num(&prior["sequence"]) + 1;
    require(sequence <= 128, "Transport history limit reached.")?;
    let root = if prior.is_null() {
        Signer::load(store, format!("federation-root:{alias}"))?
    } else {
        Signer::root(store, prior)?
    };
    let next = Signer::transport(store, &slot)?;
    let (secret, encryption) = generate_recipient()?;
    let did = format!("did:jwk:{}", b64(canonical(&next.public).as_bytes()));
    let mut chain = arr(&prior["chain"]).to_vec();
    let issued = millis();
    let binding = root.sign(
        "binding",
        &json!({
            "alias":alias,"origin":origin,"did":did,"envelope":ENVELOPE,"encryption":encryption,
            "signing":next.public,"sequence":sequence,"previous":chain.last().map(digest),
            "issuedAt":iso(issued),"expiresAt":iso(issued+365*DAY)
        }),
    )?;
    let statement = json!({"digest":digest(&json!(binding))});
    let proof = next.sign("proof", &statement)?;
    let successor = if prior.is_null() {
        None
    } else {
        Some(Signer::transport(store, &prior["slot"])?.sign("successor", &statement)?)
    };
    chain.push(json!({"binding":binding,"proof":proof,"successor":successor}));
    Ok(
        json!({"alias":alias,"origin":origin,"did":did,"pin":digest(&root.public),"root":root.public,"slot":slot,"sequence":sequence,"chain":chain,"secret":secret,"encryption":encryption}),
    )
}
fn validate_chain(peer: &V, response: &V) -> Result<V> {
    let root = &response["root"];
    let chain = arr(&response["chain"]);
    ensure(digest(root) == peer["pin"] && (1..=128).contains(&chain.len()))?;
    let mut last = V::Null;
    for (i, row) in chain.iter().enumerate() {
        ensure(row.as_object().is_some_and(|m| m.len() == 3))?;
        let b = parse(text(&row["binding"]), root, "binding")?;
        ensure(
            b["alias"] == peer["alias"]
                && b["origin"] == peer["origin"]
                && b["sequence"] == i + 1
                && b.get("previous")
                    == Some(&if i == 0 {
                        V::Null
                    } else {
                        json!(digest(&chain[i - 1]))
                    }),
        )?;
        ensure(
            b["did"] == format!("did:jwk:{}", b64(canonical(&b["signing"]).as_bytes()))
                && b["envelope"] == ENVELOPE
                && recipient(&b["encryption"]).is_ok(),
        )?;
        ensure(
            parse(text(&row["proof"]), &b["signing"], "proof")?["digest"]
                == digest(&row["binding"]),
        )?;
        if i == 0 {
            ensure(row.get("successor") == Some(&V::Null))?;
        } else {
            ensure(
                parse(text(&row["successor"]), &last["signing"], "successor")?["digest"]
                    == digest(&row["binding"]),
            )?;
        }
        let t = parse_time(&b["issuedAt"]);
        let until = parse_time(&b["expiresAt"]);
        ensure(t > 0 && t <= millis() + 60000 && until > t && until - t <= 365 * DAY)?;
        last = b;
    }
    require(
        parse_time(&last["expiresAt"]) > millis(),
        "Transport binding expired.",
    )?;
    Ok(merge(
        peer,
        &json!({"root":root,"chain":chain,"did":last["did"],"sequence":last["sequence"],"encryption":last["encryption"],"signing":last["signing"]}),
    ))
}

fn generate_recipient() -> Result<(String, V)> {
    let mut seed = Zeroizing::new([0u8; 64]);
    OsRng
        .try_fill_bytes(&mut *seed)
        .map_err(|_| err(503, "Entropy unavailable."))?;
    let sk = private_key(&*seed)?;
    let pk = b64(&sk.encapsulation_key().to_bytes());
    Ok((b64(&*seed), json!({"alg":"ML-KEM-768","pub":pk})))
}
fn private_key(seed: &[u8]) -> Result<DecapsulationKey> {
    ensure(
        seed.len() == 64
            && seed[..32] != [0u8; 32]
            && seed[32..] != [0u8; 32]
            && seed[..32] != seed[32..],
    )?;
    Ok(DecapsulationKey::from_seed(
        Seed::try_from(seed).map_err(|_| invalid())?,
    ))
}
fn recipient(value: &V) -> Result<EncapsulationKey> {
    ensure(value["alg"] == "ML-KEM-768" && value.as_object().is_some_and(|v| v.len() == 2))?;
    let raw = decode(&value["pub"], 1184)?;
    ensure(raw.iter().any(|&x| x != 0))?;
    // Reject invalid modulus encodings even if the directory root signed them.
    EncapsulationKey::new_from_slice(&raw).map_err(|_| invalid())
}
fn decode(value: &V, len: usize) -> Result<Vec<u8>> {
    let encoded = text(value);
    ensure(encoded.len() == (len * 8).div_ceil(6))?;
    let decoded = unb64(encoded).map_err(|_| invalid())?;
    ensure(decoded.len() == len && b64(&decoded) == encoded)?;
    Ok(decoded)
}

// One independent KEM encapsulation for each delivery, status request and
// response. Bind the recipient's complete pinned transport version and the
// direction of travel into both the content key and authenticated data.
fn aad(w: &V, direction: &str, enc: &[u8], nonce: &[u8]) -> Vec<u8> {
    canonical(&json!([
        PROTOCOL,
        ENVELOPE,
        direction,
        w["origin"],
        w["pin"],
        w["alias"],
        w["did"],
        w["sequence"],
        w["encryption"],
        b64(enc),
        b64(nonce)
    ]))
    .into_bytes()
}
fn cipher(shared: &[u8], aad: &[u8]) -> Result<Aes256Gcm> {
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha384>::new(Some(ENVELOPE.as_bytes()), shared)
        .expand_multi_info(&[b"zweb.federation.content-key\0", aad], &mut *key)
        .map_err(|_| invalid())?;
    Aes256Gcm::new_from_slice(&*key).map_err(|_| invalid())
}
fn seal(peer: &V, direction: &str, plain: &str) -> Result<V> {
    ensure((1..=MAX_MESSAGE).contains(&plain.len()))?;
    let pk = recipient(&peer["encryption"])?;
    let (enc, shared) = pk.encapsulate();
    let shared = Zeroizing::new(shared);
    let mut nonce = [0u8; 12];
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| err(503, "Entropy unavailable."))?;
    let aad = aad(peer, direction, &enc, &nonce);
    let mut data = Zeroizing::new(Vec::with_capacity(plain.len() + 16));
    data.extend_from_slice(plain.as_bytes());
    cipher(&shared[..], &aad)?
        .encrypt_in_place(&Nonce::from(nonce), &aad, &mut *data)
        .map_err(|_| invalid())?;
    Ok(
        json!({"profile":ENVELOPE,"alias":peer["alias"],"did":peer["did"],"enc":b64(&enc),"nonce":b64(&nonce),"ct":b64(&data)}),
    )
}
fn open(w: &V, direction: &str, input: &V) -> Result<String> {
    ensure(
        input.as_object().is_some_and(|v| v.len() == 6)
            && input["profile"] == ENVELOPE
            && input["alias"] == w["alias"]
            && input["did"] == w["did"],
    )?;
    let enc =
        Ciphertext::try_from(decode(&input["enc"], 1088)?.as_slice()).map_err(|_| invalid())?;
    let nonce: [u8; 12] = decode(&input["nonce"], 12)?
        .try_into()
        .map_err(|_| invalid())?;
    let ct = text(&input["ct"]);
    ensure(ct.len() <= ((MAX_MESSAGE + 16) * 8).div_ceil(6))?;
    let mut data = Zeroizing::new(unb64(ct).map_err(|_| invalid())?);
    ensure((17..=MAX_MESSAGE + 16).contains(&data.len()) && b64(&data) == ct)?;
    let seed = Zeroizing::new(unb64(text(&w["secret"])).map_err(|_| invalid())?);
    let sk = private_key(&seed)?;
    ensure(*sk.encapsulation_key() == recipient(&w["encryption"])?)?;
    let shared = Zeroizing::new(sk.decapsulate(&enc));
    let aad = aad(w, direction, &enc, &nonce);
    cipher(&shared[..], &aad)?
        .decrypt_in_place(&Nonce::from(nonce), &aad, &mut *data)
        .map_err(|_| invalid())?;
    String::from_utf8(std::mem::take(&mut *data)).map_err(|_| invalid())
}
fn endpoint(origin: &str) -> bool {
    url::Url::parse(origin)
        .is_ok_and(|u| u.scheme() == "https" && u.origin().ascii_serialization() == origin)
}
fn peer_error() -> Error {
    err(503, "Peer did not provide a valid response.")
}
fn http_post(origin: &str, input: &V) -> Result<V> {
    let mut client = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(Duration::from_secs(7));
    if let Some(file) = env::var("WEB5_FEDERATION_CA_FILE")
        .ok()
        .filter(|x| !x.is_empty())
    {
        let pem = std::fs::read(file).map_err(|_| peer_error())?;
        client = client.tls_built_in_root_certs(false);
        for cert in reqwest::Certificate::from_pem_bundle(&pem).map_err(|_| peer_error())? {
            client = client.add_root_certificate(cert)
        }
    }
    let body = serde_json::to_vec(input).map_err(|_| invalid())?;
    let res = client
        .build()
        .map_err(|_| peer_error())?
        .post(format!("{origin}/api/federation/wire"))
        .header("Content-Type", "application/json")
        .body(body)
        .send()
        .map_err(|_| peer_error())?;
    if res.status() != 200 {
        return Err(peer_error());
    }
    let mut data = Vec::new();
    let limit = if input.get("directory").is_some() {
        MAX_DIRECTORY
    } else {
        64 * 1024
    };
    res.take(limit + 1)
        .read_to_end(&mut data)
        .map_err(|_| peer_error())?;
    if data.len() as u64 > limit {
        return Err(peer_error());
    }
    serde_json::from_slice(&data).map_err(|_| peer_error())
}
fn wallet<'a>(db: &'a V, user: &V) -> &'a V {
    find(&db["federation"], "userId", text(user)).unwrap_or(&V::Null)
}
fn row_mut<'a>(rows: &'a mut V, key: &str, id: &V) -> Result<&'a mut V> {
    rows.as_array_mut()
        .and_then(|a| a.iter_mut().find(|v| v[key] == *id))
        .ok_or_else(|| err(404, "Exchange record unavailable."))
}
fn local<'a>(db: &'a mut V, w: &V) -> Result<&'a mut V> {
    let current = row_mut(&mut db["federation"], "userId", &w["userId"])?;
    check(current["did"] == w["did"], 409, "Binding changed.")?;
    Ok(current)
}
fn active<'a>(w: &'a V, id: &V) -> Result<&'a V> {
    find(&w["peers"], "id", text(id))
        .filter(|p| p["suspended"] != true && p["frozen"] != true)
        .ok_or_else(|| err(403, "Peer unavailable."))
}
fn credential<'a>(db: &'a V, user: &V, id: &V) -> Option<&'a V> {
    arr(&db["dcx"]["credentials"])
        .iter()
        .filter(|v| v["owner"] == *user)
        .map(|v| &v["credential"])
        .find(|v| {
            v["id"] == *id && v["revokedAt"].is_null() && parse_time(&v["expiresAt"]) > millis()
        })
}
fn purpose(x: &V) -> Result<&str> {
    let s = text(x);
    require(
        s.trim().encode_utf16().count() >= 3
            && s.encode_utf16().count() <= 200
            && !regex::Regex::new(r"[\p{Cc}\p{Cf}]").unwrap().is_match(s),
        "Purpose must contain 3–200 characters.",
    )?;
    Ok(s.trim())
}
type Transport<'a> = dyn Fn(&str, &V) -> Result<V> + 'a;
struct Context<'a> {
    store: &'a Store,
    origin: &'a str,
    peers: Vec<String>,
    transport: &'a Transport<'a>,
}
impl<'a> Context<'a> {
    fn new(store: &'a Store, origin: &'a str) -> Self {
        let mut peers = Vec::new();
        for url in env::var("WEB5_FEDERATION_PEERS")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
        {
            if url != origin && endpoint(url) && !peers.iter().any(|x| x == url) {
                peers.push(url.to_owned())
            }
        }
        Self {
            store,
            origin,
            peers,
            transport: &http_post,
        }
    }
    fn enabled(&self) -> bool {
        !self.peers.is_empty() && endpoint(self.origin)
    }
    fn post(&self, origin: &str, input: &V) -> Result<V> {
        check(
            self.peers.iter().any(|x| x == origin) && endpoint(origin),
            403,
            "Unapproved HTTPS peer.",
        )?;
        (self.transport)(origin, input)
    }
    fn discover(&self, w: &V, peer: &V) -> Result<V> {
        let nonce = token(32);
        let response = self.post(
            text(&peer["origin"]),
            &json!({"directory":peer["alias"],"nonce":nonce}),
        )?;
        let candidate = validate_chain(peer, &response)?;
        let stamp = parse(text(&response["stamp"]), &candidate["root"], "directory")?;
        ensure(stamp["nonce"] == nonce && stamp["digest"] == digest(&candidate["chain"]))?;
        if !peer["id"].is_null() {
            let conflict = self.store.update(|db| {
                let w = local(db, w)?;
                active(w, &peer["id"])?;
                let current = row_mut(&mut w["peers"], "id", &peer["id"])?;
                let n = arr(&current["chain"]).len();
                check(
                    arr(&candidate["chain"]).len() >= n,
                    409,
                    "Retired transport binding.",
                )?;
                let conflict = arr(&candidate["chain"])[..n] != *arr(&current["chain"]);
                if conflict {
                    current["frozen"] = json!(true);
                    current["suspended"] = json!(true);
                } else {
                    for key in ["chain", "did", "sequence", "signing", "encryption"] {
                        current[key] = candidate[key].clone()
                    }
                }
                Ok(conflict)
            })?;
            check(
                !conflict,
                409,
                "Conflicting transport history. Relationship frozen.",
            )?;
        }
        Ok(candidate)
    }
    fn transmit(&self, w: &V, peer: &V, operation: &str, row: &V) -> Result<(V, V)> {
        let fresh = self.discover(w, peer)?;
        let hash = digest(&row["claim"]);
        let content = if operation == "delivery" {
            row["claim"].clone()
        } else {
            json!({"digest":hash})
        };
        let body = json!({"sender":w["alias"],"audience":fresh["alias"],"senderDid":w["did"],"audienceDid":fresh["did"],"message":token(32),"exchange":row["id"],
    "issuedAt":now(),"expiresAt":iso(millis()+60000),"operation":operation,"content":content,"protocol":PROTOCOL,"kind":operation});
        let signed = Signer::transport(self.store, &w["slot"])?.sign(operation, &body)?;
        let envelope = seal(&fresh, "request", &signed)?;
        let db = self.store.read()?;
        let latest = wallet(&db, &w["userId"]);
        check(
            latest["did"] == w["did"] && active(latest, &peer["id"])?["did"] == fresh["did"],
            409,
            "Binding changed.",
        )?;
        if operation == "delivery" {
            require(
                credential(&db, &w["userId"], &row["credentialId"]).is_some()
                    && parse_time(&row["expiresAt"]) > millis(),
                "Source inactive.",
            )?;
        }
        let reply = self.post(text(&peer["origin"]), &envelope)?;
        let token = open(w, "response", &reply)?;
        let proof = parse(&token, &fresh["root"], "receipt")?;
        ensure(
            proof["previous"] == digest(&body)
                && proof["sender"] == fresh["alias"]
                && proof["audience"] == w["alias"]
                && proof["exchange"] == row["id"]
                && proof["digest"] == hash
                && parse_time(&proof["expiresAt"]) > millis(),
        )?;
        Ok((proof, V::String(token)))
    }
    fn receive(&self, input: &V) -> Result<V> {
        check(self.enabled(), 403, "Federation unavailable.")?;
        let directory = input.get("directory").is_some();
        let target = if directory {
            &input["directory"]
        } else {
            &input["alias"]
        };
        let db = self.store.read()?;
        let w = find(&db["federation"], "alias", text(target))
            .filter(|w| w["origin"] == self.origin)
            .ok_or_else(|| err(404, "Unknown recipient."))?;
        let root = Signer::root(self.store, w)?;
        if directory {
            ensure(
                input.as_object().is_some_and(|m| m.len() == 2)
                    && valid_id(&input["directory"])
                    && valid_id(&input["nonce"]),
            )?;
            let stamp = root.sign(
                "directory",
                &json!({"digest":digest(&w["chain"]),"nonce":input["nonce"]}),
            )?;
            return Ok(json!({"chain":w["chain"],"root":w["root"],"stamp":stamp}));
        }
        let token = open(w, "request", input)?;
        let data = unb64(token.split('.').nth(1).ok_or_else(invalid)?)?;
        let untrusted: V = serde_json::from_slice(&data).map_err(|_| invalid())?;
        let peer = find(&w["peers"], "alias", text(&untrusted["sender"]))
            .ok_or_else(|| err(403, "Peer unavailable."))?;
        active(w, &peer["id"])?;
        let current = self.discover(w, peer)?;
        let delivery = untrusted["operation"] == "delivery";
        let body = parse(
            &token,
            &current["signing"],
            if delivery { "delivery" } else { "status" },
        )?;
        ensure(
            valid_id(&body["exchange"])
                && valid_id(&body["message"])
                && body["audience"] == w["alias"]
                && body["audienceDid"] == w["did"]
                && body["senderDid"] == current["did"],
        )?;
        let issued = parse_time(&body["issuedAt"]);
        let expires = parse_time(&body["expiresAt"]);
        ensure(
            issued > 0
                && issued <= millis() + 30000
                && expires > millis()
                && expires <= millis() + 90000
                && expires > issued,
        )?;
        let content = &body["content"];
        let hash = if delivery {
            digest(content)
        } else {
            text(&content["digest"]).to_string()
        };
        let base = json!({"sender":w["alias"],"audience":peer["alias"],"exchange":body["exchange"],"digest":hash});
        let receipt = if delivery {
            Some(root.sign(
                "receipt",
                &merge(&base, &json!({"stage":"delivered","at":now()})),
            )?)
        } else {
            None
        };
        let status=self.store.update(|db|{
   let local=local(db,w)?;
   ensure(active(local,&peer["id"])?["did"]==current["did"])?;
   if delivery{
    ensure(matches!(text(&content["type"]),"ActiveEnrollmentCredential"|"PasskeyEnrollmentCredential") && content["issuer"]==peer["origin"] && valid_id(&content["statement"]) && purpose(&content["purpose"])?==text(&content["purpose"]) && parse_time(&content["expiresAt"])>millis() && content.as_object().is_some_and(|o|o.len()==5))?;
    if let Some(row)=find(&local["inbox"],"id",text(&body["exchange"])){
     check(row["peerId"]==peer["id"] && digest(&row["claim"])==hash,409,"Conflicting exchange.")?;
     return Ok(json!({"receipt":row["receipt"],"decision":row["decision"]}))
    }
    push(&mut local["inbox"],json!({"id":body["exchange"],"peerId":peer["id"],"claim":content,"signed":token,"receipt":receipt,"checkedAt":now(),"status":"pending"}));
    Ok(json!({"receipt":receipt,"decision":null}))
   }else{
    ensure(body["operation"]=="status")?;
    let source=find(&local["outbox"],"id",text(&body["exchange"])).filter(|r|r["peerId"]==peer["id"] && digest(&r["claim"])==hash).ok_or_else(||err(404,"Unknown claim."))?;
    let id=source["credentialId"].clone();
    Ok(json!({"active":credential(db,&w["userId"],&id).is_some()}))
   }
  })?;
        let response = merge(
            &merge(&base, &status),
            &json!({"previous":digest(&body),"expiresAt":iso(millis()+60000)}),
        );
        seal(&current, "response", &root.sign("receipt", &response)?)
    }
    fn dispatch(&self, user: &V, id: &V, background: bool) -> Result<()> {
        let Some((w, peer, row)) = self.store.update(|db| {
            let w = wallet(db, user).clone();
            ensure(w["origin"] == self.origin)?;
            let row = find(&w["outbox"], "id", text(id))
                .ok_or_else(|| err(404, "Unknown outgoing exchange."))?;
            let peer = active(&w, &row["peerId"])?.clone();
            let expired = credential(db, user, &row["credentialId"]).is_none()
                || parse_time(&row["expiresAt"]) <= millis();
            let item = row_mut(&mut local(db, &w)?["outbox"], "id", id)?;
            if expired {
                if item["receipt"].is_null() {
                    item["status"] = json!("expired");
                }
                return Ok(None);
            }
            check(
                !background
                    || (item["status"] == "queued" && parse_time(&item["retryAt"]) <= millis()),
                409,
                "Already attempted.",
            )?;
            let attempts = num(&item["attempts"]);
            item["attempts"] = json!(attempts + 1);
            item["retryAt"] = json!(iso(
                millis() + (30000_i64 << attempts.clamp(0, 7)).min(3600000)
            ));
            Ok(Some((w, peer, item.clone())))
        })?
        else {
            return Ok(());
        };
        let (proof, _) = self.transmit(&w, &peer, "delivery", &row)?;
        for key in ["receipt", "decision"] {
            if key == "decision" && proof[key].is_null() {
                continue;
            }
            let signed = parse(text(&proof[key]), &peer["root"], "receipt")?;
            ensure(
                signed["exchange"] == *id
                    && signed["sender"] == peer["alias"]
                    && signed["audience"] == w["alias"]
                    && signed["digest"] == digest(&row["claim"]),
            )?;
            ensure(if key == "receipt" {
                signed["stage"] == "delivered"
            } else {
                matches!(text(&signed["stage"]), "accepted" | "declined")
            })?;
        }
        self.store.update(|db| {
            let w = local(db, &w)?;
            active(w, &peer["id"])?;
            let item = row_mut(&mut w["outbox"], "id", id)?;
            check(
                item["receipt"].is_null() || item["receipt"] == proof["receipt"],
                409,
                "Conflicting carrier acknowledgment.",
            )?;
            check(
                item["decision"].is_null()
                    || proof["decision"].is_null()
                    || item["decision"] == proof["decision"],
                409,
                "Conflicting decision.",
            )?;
            item["receipt"] = proof["receipt"].clone();
            if !proof["decision"].is_null() {
                item["decision"] = proof["decision"].clone();
            }
            item["status"] = json!("delivered");
            Ok(())
        })
    }
    fn refresh(&self, w: &V, row: &V) -> Result<()> {
        check(!row.is_null(), 404, "Unknown exchange.")?;
        let (proof, token) = self.transmit(w, active(w, &row["peerId"])?, "status", row)?;
        self.store.update(|db| {
            let w = local(db, w)?;
            active(w, &row["peerId"])?;
            let item = row_mut(&mut w["inbox"], "id", &row["id"])?;
            if proof["active"] != true {
                item["status"] = json!("revoked")
            }
            item["checkedAt"] = json!(now());
            item["statusProof"] = token;
            Ok(())
        })
    }
    fn identify<'b>(&self, r: &Request, db: &'b V) -> Result<&'b V> {
        check(
            !r.user.is_null() && r.check_user(db)?["id"] == r.user["id"],
            401,
            "Sign in again.",
        )?;
        let w = wallet(db, &r.user["id"]);
        check(
            w.is_null() || w["origin"] == self.origin,
            409,
            "Federation origin changed.",
        )?;
        Ok(w)
    }
    fn list(&self, r: &Request) -> Result<V> {
        let db = self.store.read()?;
        let w = self.identify(r, &db)?;
        let card = |w: &V| json!({"origin":w["origin"],"alias":w["alias"],"pin":w["pin"],"did":w["did"],"sequence":w["sequence"]});
        let peers: Vec<_> = arr(&w["peers"])
            .iter()
            .map(|p| {
                merge(
                    &card(p),
                    &json!({"id":p["id"],"suspended":p["suspended"],"frozen":p["frozen"]==true}),
                )
            })
            .collect();
        let credentials: Vec<_> = arr(&db["dcx"]["credentials"])
            .iter()
            .filter(|row| row["owner"] == r.user["id"])
            .filter_map(|row| credential(&db, &r.user["id"], &row["credential"]["id"]))
            .map(|c| json!({"id":c["id"],"type":c["type"],"expiresAt":c["expiresAt"]}))
            .collect();
        let outbox:Vec<_>=arr(&w["outbox"]).iter().map(|row|json!({"id":row["id"],"peerId":row["peerId"],"type":row["claim"]["type"],"purpose":row["claim"]["purpose"],"status":row["status"],"attempts":row["attempts"],"receipt":row["receipt"],"decision":row["decision"],"expiresAt":row["expiresAt"]})).collect();
        let inbox:Vec<_>=arr(&w["inbox"]).iter().map(|row|{
   let c=&row["claim"];
   let stale=parse_time(&c["expiresAt"])<=millis() || parse_time(&row["checkedAt"])+FRESH<=millis() || active(w,&row["peerId"]).is_err();
   let status=if stale && !matches!(text(&row["status"]),"declined"|"revoked"){"stale"}else{text(&row["status"])};
   json!({"id":row["id"],"peerId":row["peerId"],"claim":c,"type":c["type"],"purpose":c["purpose"],"expiresAt":c["expiresAt"],"receipt":row["receipt"],"decision":row["decision"],"checkedAt":row["checkedAt"],"status":status})
  }).collect();
        Ok(
            json!({"enabled":self.enabled(),"allowedOrigins":self.peers,"card":(!w.is_null()).then(||card(w)),"peers":peers,"credentials":credentials,"outbox":outbox,"inbox":inbox}),
        )
    }
}
pub fn pump(store: &Store, origin: &str) -> Result<()> {
    let ctx = Context::new(store, origin);
    if !ctx.enabled() {
        return Ok(());
    }
    let db = store.read()?;
    let mut limit = 4;
    for w in arr(&db["federation"])
        .iter()
        .filter(|w| w["origin"] == origin)
    {
        for row in arr(&w["outbox"]) {
            if row["status"] == "queued"
                && parse_time(&row["retryAt"]) <= millis()
                && active(w, &row["peerId"]).is_ok()
            {
                let _ = ctx.dispatch(&w["userId"], &row["id"], true);
                limit -= 1;
                if limit == 0 {
                    return Ok(());
                }
            }
        }
    }
    Ok(())
}
pub fn handle(r: &mut Request) -> Result<V> {
    let ctx = Context::new(&r.store, &r.origin);
    let op = r.path.strip_prefix("/api/federation/").unwrap_or_default();
    let input = &r.input;
    let user = &r.user["id"];
    if op == "wire" {
        return ctx.receive(input);
    }
    if op == "list" {
        return ctx.list(r);
    }
    check(
        ctx.enabled(),
        403,
        "Configure HTTPS and approved partner origins.",
    )?;
    let mut snapshot = r.store.read()?;
    let w = ctx.identify(r, &snapshot)?.clone();
    check(
        (op == "enable") == w.is_null(),
        409,
        "Check federation enrollment.",
    )?;
    if op == "retry" {
        ctx.dispatch(user, &input["id"], false)?;
        return ctx.list(r);
    }
    let row = find(&w["inbox"], "id", text(&input["id"])).unwrap_or(&V::Null);
    if op == "refresh" {
        ctx.refresh(&w, row)?;
        return ctx.list(r);
    }
    // Preflight before key creation or discovery. Consume the approval only
    // within the state write after re-validating the session and local DID.
    r.authorize(&mut snapshot)?;
    let accept = input["accept"] == true;
    let stage = if accept { "accepted" } else { "declined" };
    let prepared = match op {
        "enable" | "rotate" => identity(&r.store, &r.origin, &w)?,
        "trust" => {
            let pin = text(&input["pin"]);
            require(
                valid_id(&input["alias"])
                    && pin.strip_prefix("sha256:").is_some_and(|s| {
                        s.len() == 64
                            && s.bytes()
                                .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
                    })
                    && ctx.peers.iter().any(|x| input["origin"] == x.as_str()),
                "Invalid peer.",
            )?;
            ctx.discover(
                &w,
                &json!({"origin":input["origin"],"alias":input["alias"],"pin":pin}),
            )?
        }
        "decide" => {
            require(
                row["status"] == "pending" && input["accept"].is_boolean(),
                "Review a pending exchange first.",
            )?;
            if accept {
                ctx.refresh(&w, row)?
            }
            let peer = active(&w, &row["peerId"])?;
            json!(Signer::root(&r.store,&w)?.sign("receipt",&json!({"sender":w["alias"],"audience":peer["alias"],"exchange":row["id"],"digest":digest(&row["claim"]),"stage":stage,"at":now()}))?)
        }
        "send" | "suspend" => V::Null,
        _ => return Err(err(404, "Unknown federation operation.")),
    };
    let exchange = json!(token(32));
    r.store.update(|db|{
  let latest=ctx.identify(r,db)?;
  check(latest["did"]==w["did"],409,"Refresh your transport identity.")?;
  let proof=r.authorize(db)?;
  if op=="enable"{
   let record=merge(&prepared,&json!({"userId":user,"peers":[],"inbox":[],"outbox":[],"approvals":[proof]}));
   push(&mut db["federation"],record);
   return Ok(())
  }
  let source=if op=="send"{credential(db,user,&input["credentialId"]).cloned().ok_or_else(||err(422,"Active source credential required."))?}else{V::Null};
  let local=local(db,&w)?;
  push(&mut local["approvals"],proof.clone());
  match op{
   "rotate"=>*local=merge(local,&prepared),
   "trust"=>{
    check(find(&local["peers"],"alias",text(&prepared["alias"])).is_none(),409,"Peer already enrolled.")?;
    push(&mut local["peers"],merge(&prepared,&json!({"id":token(32),"suspended":false})))
   },
   "suspend"=>{
    let peer=row_mut(&mut local["peers"],"id",&input["peerId"])?;
    require(peer["frozen"]!=true && input["suspended"].is_boolean(),"Peer unavailable.")?;
    peer["suspended"]=input["suspended"].clone();
   },
   "send"=>{
    active(local,&input["peerId"])?;
    let claim=json!({"issuer":r.origin,"statement":token(32),"type":source["type"],"expiresAt":source["expiresAt"],"purpose":purpose(&input["purpose"])?});
    let expires=iso((millis()+DAY).min(parse_time(&source["expiresAt"])));
    push(&mut local["outbox"],json!({"id":exchange,"peerId":input["peerId"],"credentialId":source["id"],"claim":claim,"proof":proof,"status":"queued","attempts":0,"retryAt":now(),"expiresAt":expires}));
   },
   "decide"=>{
    active(local,&row["peerId"])?;
    let entry=row_mut(&mut local["inbox"],"id",&input["id"])?;
    check(entry["status"]=="pending" && entry["claim"]==row["claim"] && entry["peerId"]==row["peerId"],409,"Status changed. Refresh and review.")?;
    if accept{ensure(entry["statusProof"].is_string() && parse_time(&entry["checkedAt"])+FRESH>millis() && parse_time(&entry["claim"]["expiresAt"])>millis())?;}
    entry["status"]=json!(stage); entry["decision"]=prepared; entry["proof"]=proof;
   },
   _=>return Err(invalid()),
  }
  Ok(())
 })?;
    if op == "send" {
        let _ = ctx.dispatch(user, &exchange, false);
    }
    ctx.list(r)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn confidentiality_and_binding() {
        let (secret, encryption) = generate_recipient().unwrap();
        let mut w = json!({"alias":token(32),"did":"did:jwk:example","secret":secret,"encryption":encryption,
            "origin":"https://test.example","sequence":1,"pin":digest(&json!("root"))});
        let sealed = seal(&w, "request", "private purpose").unwrap();
        assert!(!canonical(&sealed).contains("private purpose"));
        assert_eq!(open(&w, "request", &sealed).unwrap(), "private purpose");
        assert!(open(&w, "response", &sealed).is_err());
        assert_ne!(
            sealed["enc"],
            seal(&w, "request", "private purpose").unwrap()["enc"]
        );
        assert_eq!(unb64(text(&sealed["enc"])).unwrap().len(), 1088);
        assert_eq!(unb64(text(&w["encryption"]["pub"])).unwrap().len(), 1184);
        for name in ["pin", "sequence", "origin", "did", "encryption", "secret"] {
            let mut changed = w.clone();
            changed[name] = json!(token(32));
            assert!(open(&changed, "request", &sealed).is_err(), "{name}");
        }
        for name in ["profile", "nonce", "enc", "ct", "did", "alias", "other"] {
            let mut altered = sealed.clone();
            altered[name] = json!(token(32));
            assert!(open(&w, "request", &altered).is_err(), "{name}");
        }
        for name in ["nonce", "enc", "ct"] {
            let mut altered = sealed.clone();
            let mut raw = unb64(text(&sealed[name])).unwrap();
            raw[0] ^= 1;
            altered[name] = json!(b64(&raw));
            assert!(open(&w, "request", &altered).is_err(), "{name}");
        }
        let invalid = merge(
            &w,
            &json!({"encryption":{"alg":"ML-KEM-768","pub":b64(&[255u8;1184])}}),
        );
        assert!(seal(&invalid, "request", "rejected").is_err());
        w["alias"] = json!(token(32));
        assert!(open(&w, "request", &sealed).is_err());
        assert!(!endpoint("https://example.org/test"));
        assert!(!endpoint("https://user@example.org"));
        assert!(!endpoint("http://example.org"));
    }
    #[test]
    fn directory_requires_current_profile_and_proof_of_possession() -> Result<()> {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("wallet"), "", "")?;
        let origin = "https://example.org";
        let w = identity(&store, origin, &V::Null)?;
        let peer = json!({"origin":origin,"alias":w["alias"],"pin":w["pin"]});
        let verified = validate_chain(&peer, &w)?;
        assert!(valid_ml_dsa(&verified["root"]));
        assert!(valid_ml_dsa(&verified["signing"]));
        assert!(recipient(&verified["encryption"]).is_ok());
        let proof = text(&w["chain"][0]["proof"]);
        let key = &verified["signing"];
        assert_eq!(unb64(proof.split('.').next_back().unwrap())?.len(), 3309);
        assert!(parse(proof, &verified["root"], "proof").is_err());
        assert!(parse(proof, key, "successor").is_err());
        assert!(parse(proof, &merge(key, &json!({"priv":token(32)})), "proof").is_err());
        let mut changed = w.clone();
        changed["chain"][0]["proof"] = json!(format!(
            "{}.{}",
            proof.rsplit_once('.').unwrap().0,
            token(64)
        ));
        assert!(validate_chain(&peer, &changed).is_err());
        let mut binding = parse(text(&w["chain"][0]["binding"]), &w["root"], "binding")?;
        binding["envelope"] = json!("unsupported");
        let forged = Signer::root(&store, &w)?.sign("binding", &binding)?;
        changed["chain"][0]["binding"] = json!(forged);
        changed["chain"][0]["proof"] = json!(
            Signer::transport(&store, &w["slot"])?
                .sign("proof", &json!({"digest":digest(&json!(forged))}))?
        );
        assert!(validate_chain(&peer, &changed).is_err());
        Ok(())
    }
    #[test]
    fn two_peer_retry_rotation_revocation_and_fork_freeze() -> Result<()> {
        let dir = tempfile::tempdir().unwrap();
        let a = Store::open(&dir.path().join("a"), "", "")?;
        let b = Store::open(&dir.path().join("b"), "", "")?;
        let left = "https://a.example";
        let right = "https://b.example";
        let alice = identity(&a, left, &V::Null)?;
        let bob = identity(&b, right, &V::Null)?;
        let ap = merge(
            &validate_chain(&omit(&alice, &["secret", "slot"]), &alice)?,
            &json!({"id":"alice","suspended":false}),
        );
        let bp = merge(
            &validate_chain(&omit(&bob, &["secret", "slot"]), &bob)?,
            &json!({"id":"bob","suspended":false}),
        );
        let expiry = iso(millis() + DAY);
        let id = json!(token(32));
        let claim = json!({"issuer":left,"purpose":"Verify passkey","type":"PasskeyEnrollmentCredential","statement":token(32),"expiresAt":expiry});
        let row = json!({"id":id,"peerId":"bob","credentialId":"cred","claim":claim,"attempts":0,"expiresAt":expiry,"status":"queued","retryAt":now()});
        let wa = merge(
            &alice,
            &json!({"userId":"a","peers":[bp],"inbox":[],"outbox":[row]}),
        );
        let wb = merge(
            &bob,
            &json!({"userId":"b","peers":[ap],"inbox":[],"outbox":[]}),
        );
        a.update(|db|{*db=json!({"federation":[wa],"dcx":{"credentials":[{"owner":"a","credential":{"id":"cred","expiresAt":expiry}}]}});Ok(())})?;
        b.update(|db| {
            *db = json!({"federation":[wb]});
            Ok(())
        })?;
        let dropped = std::cell::Cell::new(false);
        let routes = |origin: &str, input: &V| {
            let (store, other) = if origin == left {
                (&a, right)
            } else {
                (&b, left)
            };
            let ctx = Context {
                store,
                origin,
                peers: vec![other.into()],
                transport: &http_post,
            };
            ctx.receive(input)
        };
        let wire = |origin: &str, input: &V| {
            let (store, other) = if origin == left {
                (&a, right)
            } else {
                (&b, left)
            };
            let ctx = Context {
                store,
                origin,
                peers: vec![other.into()],
                transport: &routes,
            };
            let result = ctx.receive(input)?;
            if !input["ct"].is_null() {
                assert_eq!(result["profile"], ENVELOPE);
                assert!(result.get("token").is_none());
                assert!(result["ct"].is_string());
            }
            if !input["ct"].is_null() && !dropped.replace(true) {
                return Err(peer_error());
            }
            Ok(result)
        };
        let outgoing = Context {
            store: &a,
            origin: left,
            peers: vec![right.into()],
            transport: &wire,
        };
        let incoming = Context {
            store: &b,
            origin: right,
            peers: vec![left.into()],
            transport: &wire,
        };
        assert!(outgoing.dispatch(&json!("a"), &id, false).is_err());
        let receipt = b.read()?["federation"][0]["inbox"][0]["receipt"].clone();
        assert!(receipt.is_string());
        outgoing.dispatch(&json!("a"), &id, false)?;
        assert_eq!(a.read()?["federation"][0]["outbox"][0]["receipt"], receipt);
        assert_eq!(arr(&b.read()?["federation"][0]["inbox"]).len(), 1);
        let rotate = || {
            let successor = identity(&a, left, &alice)?;
            a.update(|db| {
                db["federation"][0] = merge(&wa, &successor);
                Ok(())
            })
        };
        rotate()?;
        let refresh = || {
            let db = b.read()?;
            let w = &db["federation"][0];
            incoming.refresh(w, &w["inbox"][0])
        };
        refresh()?;
        assert_eq!(b.read()?["federation"][0]["peers"][0]["sequence"], 2);
        a.update(|db| {
            db["dcx"]["credentials"][0]["credential"]["revokedAt"] = json!(now());
            Ok(())
        })?;
        refresh()?;
        assert_eq!(b.read()?["federation"][0]["inbox"][0]["status"], "revoked");
        rotate()?;
        assert_eq!(refresh().unwrap_err().status, 409);
        assert_eq!(b.read()?["federation"][0]["peers"][0]["frozen"], true);
        Ok(())
    }
}
