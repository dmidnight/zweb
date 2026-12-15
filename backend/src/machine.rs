// Worker requests use their own identity and never a browser cookie.
use crate::{common::*, delegation, dispatch, journal, kernel, witness, work};
use std::{fs::OpenOptions, io::Write};
const COMMAND: &str = "/api/machine/command";
const OFFERS: &str = "/api/machine/offers";
const CONTEXT: &str = "/api/machine/context";
const EFFECTS: &str = "/api/machine/effects";
const DENIED: &str = "Workload unavailable.";
pub fn keygen(path: &Path) -> Result<V> {
    let key = gen_jwk();
    let public_key = text(&key["pub"]);
    let identity = json!({"id":delegation::machine_id(public_key),"publicKey":public_key});
    // The worker journal has independent random key material. Never reuse
    // the ML-DSA seed for encryption.
    let secret = merge(&identity, &json!({"privateKey":key,"journalKey":token(32)}));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .map_err(|_| err(409, "Use an unwritten file path in a private directory."))?;
    writeln!(file, "{}", canonical(&secret))
        .and_then(|_| file.sync_all())
        .map_err(|_| err(500, "Failed to persist private key."))?;
    Ok(identity)
}
pub fn sign_request(key: &V, origin: &str, path: &str, body: &V) -> Result<V> {
    require(
        matches!(path, COMMAND | OFFERS | CONTEXT | EFFECTS)
            && body.is_object()
            && body.get("proof").is_none(),
        "Invalid request fields.",
    )?;
    let public_key = text(&key["pub"]);
    let expiry = iso(millis() + 90000);
    let mut fields = body.clone();
    if path != COMMAND {
        fields["nonce"] = json!(uuid());
    }
    let signed = json!(["zweb.machine/1", origin, path, fields, expiry]);
    let signature = sign_ml_dsa(key, canonical(&signed).as_bytes())?;
    fields["proof"] = json!({"type":"zweb.machine/1","userId":delegation::machine_id(public_key),
        "publicKey":public_key,"digest":hash(&signed),"origin":origin,"expiresAt":expiry,"signature":signature});
    Ok(fields)
}
fn principal(book: &V, proof: &V) -> Result<V> {
    check(book["state"].is_object(), 403, DENIED)?;
    let actors = delegation::actors(&book["state"], &now())?;
    find(&actors, "id", text(&proof["userId"]))
        .cloned()
        .ok_or_else(|| err(403, DENIED))
}
fn lookup<'a>(db: &'a V, realm: &str) -> Result<&'a V> {
    find(&db["organizations"], "realm", realm).ok_or_else(|| err(403, DENIED))
}
pub fn handle(r: &mut Request) -> Result<V> {
    let path = r.path.as_str();
    check(
        matches!(path, COMMAND | OFFERS | CONTEXT | EFFECTS),
        404,
        "Unknown workload route.",
    )?;
    let proof = &r.input["proof"];
    let body = omit(&r.input, &["proof"]);
    let realm = text(&body["realm"]);
    let id = text(&body["id"]);
    let head = text(&body["head"]);
    let cmd = &body["cmd"];
    let authenticate = |book: &V| -> Result<V> {
        delegation::verify_proof(proof, &r.origin, path, &body, &now())
            .map_err(|_| err(403, DENIED))?;
        principal(book, proof)
    };
    let snapshot = r.store.read()?;
    let before = lookup(&snapshot, realm)?;
    let requester = authenticate(before)?;
    let book = if path == COMMAND {
        check(
            cmd["type"].is_string()
                && !id.is_empty()
                && !head.is_empty()
                && body.as_object().is_some_and(|m| m.len() == 4),
            403,
            DENIED,
        )?;
        delegation::assert_scope(&before["state"], &requester, cmd)
            .map_err(|_| err(403, DENIED))?;
        journal::update(r, realm, |_db, current, key| {
            let actor = authenticate(current)?;
            if let Some(duplicate) = arr(&current["events"])
                .iter()
                .find(|e| e["body"]["id"] == id)
            {
                let old = &duplicate["body"];
                check(
                    old["actor"] == actor["id"]
                        && old["previous"] == head
                        && old["command"] == *cmd,
                    409,
                    "Request ID conflict.",
                )?;
                return Ok(current.clone());
            }
            check(
                current["head"] == head,
                409,
                "Workspace changed. Refresh work offers.",
            )?;
            delegation::assert_scope(&current["state"], &actor, cmd)
                .map_err(|_| err(403, DENIED))?;
            kernel::execute(current,key,&json!({"user":{"id":actor["id"],"name":actor["name"]},"id":id,"head":head,"cmd":cmd,"proof":proof}))
              .map_err(|e|err(e.status,"Workload action rejected."))
        })?
    } else {
        let nonce = text(&body["nonce"]);
        check(
            nonce.len() == 36
                && nonce
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
            403,
            DENIED,
        )?;
        witness::assert_prior(before)?;
        r.store.update(|db|{
            let current=lookup(db,realm)?;
            authenticate(current)?;
            check(current["head"]==before["head"]&&find(&db["journalPending"],"realm",realm).is_none(),409,"Workspace changing. Retry with a new request.")?;
            let current=current.clone();
            let time=millis();
            let mut reads:Vec<_>=arr(&db["machineReads"]).iter().filter(|entry|num(&entry["until"])>time).cloned().collect();
            check(!reads.iter().any(|entry|entry["digest"]==proof["digest"]),409,"Already consumed.")?;
            check(reads.iter().filter(|entry|entry["actor"]==proof["userId"]).count()<900,429,"Slow down.")?;
            reads.push(json!({"digest":proof["digest"],"actor":proof["userId"],"until":parse_time(&proof["expiresAt"])}));
            db["machineReads"]=V::Array(reads);
            Ok(current)
        })?
    };
    let actor = principal(&book, proof)?;
    let state = &book["state"];
    let mut result = json!({"realm":realm,"actor":actor,"head":book["head"],"offers":work::offers(&state["work"],&actor)});
    if path == CONTEXT {
        result["context"] = work::context(
            &state["work"],
            &actor,
            text(&body["missionId"]),
            text(&body["taskId"]),
        )
        .map_err(|_| err(403, DENIED))?;
    }
    if path == EFFECTS || (path == COMMAND && text(&cmd["type"]).starts_with("dispatch.")) {
        check(
            has(&actor["roles"], "runner")
                && arr(&actor["scope"]["actions"])
                    .iter()
                    .any(|a| text(a).starts_with("dispatch.")),
            403,
            DENIED,
        )?;
        result["effects"] = dispatch::effects(state, &actor, &now())?;
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scoped_signature_and_key_files() -> Result<()> {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("machine.json");
        let public = keygen(&target)?;
        assert!(keygen(&target).is_err());
        assert!(public.get("privateKey").is_none());
        assert!(public.get("journalKey").is_none());
        assert_eq!(text(&public["publicKey"]).len(), 2603);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(target.metadata().unwrap().permissions().mode() & 0o077, 0);
        }
        let key: V = serde_json::from_slice(&std::fs::read(&target).unwrap()).unwrap();
        assert_ne!(key["journalKey"], key["privateKey"]["priv"]);
        assert_eq!(key["privateKey"]["pub"], public["publicKey"]);
        let origin = "https://issuer.invalid";
        assert!(sign_request(&key["privateKey"], origin, "/api/org/command", &json!({})).is_err());
        assert!(sign_request(&key["privateKey"], origin, COMMAND, &json!({"proof":null})).is_err());
        let read = sign_request(&key["privateKey"], origin, OFFERS, &json!({"realm":"r"}))?;
        let proof = &read["proof"];
        let body = omit(&read, &["proof"]);
        assert_eq!(proof["userId"], public["id"]);
        assert_eq!(text(&body["nonce"]).len(), 36);
        delegation::verify_proof(proof, origin, OFFERS, &body, &now())?;
        assert!(delegation::verify_proof(proof, origin, CONTEXT, &body, &now()).is_err());
        assert!(
            delegation::verify_proof(proof, "https://other.invalid", OFFERS, &body, &now())
                .is_err()
        );
        assert!(
            delegation::verify_proof(proof, origin, OFFERS, &body, text(&proof["expiresAt"]))
                .is_err()
        );
        assert!(
            delegation::verify_proof(
                proof,
                origin,
                OFFERS,
                &merge(&body, &json!({"realm":"other"})),
                &now()
            )
            .is_err()
        );
        Ok(())
    }
    #[test]
    fn delegation_limits_and_fencing() -> Result<()> {
        let origin = "https://issuer.invalid";
        let owner = json!({"id":"human","kind":"person","roles":["owner"]});
        let mut state = json!({"governance":{"actors":[owner]},"work":{"missions":[{"id":"m","tasks":[{"id":"t","cap":10}]}]}});
        let ctx = json!({"actor":owner,"now":now()});
        let parent_key = gen_jwk();
        let child_key = gen_jwk();
        let grant = |k: &V| sign_request(k, origin, COMMAND, &json!({})).unwrap()["proof"].clone();
        let parent = grant(&parent_key);
        let child = grant(&child_key);
        let parent_cmd = json!({"type":"delegate.grant","controller":"human","kind":"agent","name":"worker","provider":"test",
            "publicKey":parent["publicKey"],"roles":["developer"],"expiresAt":iso(millis()+100000),
            "scope":{"missionIds":["m"],"caseIds":[],"actions":["work.claim","work.submit"],"maxCost":10}});
        assert!(delegation::apply(&mut state, &parent_cmd, &ctx)?);
        let child_cmd = merge(
            &parent_cmd,
            &json!({"parent":parent["userId"],"publicKey":child["publicKey"]}),
        );
        let mut bad = child_cmd.clone();
        bad["scope"]["maxCost"] = json!(11);
        assert!(delegation::apply(&mut state, &bad, &ctx).is_err());
        assert!(delegation::apply(&mut state, &child_cmd, &ctx)?);
        let actor = delegation::actors(&state, text(&ctx["now"]))?[1].clone();
        assert_eq!(actor["id"], child["userId"]);
        let cmd = json!({"type":"work.claim","missionId":"m","taskId":"t"});
        let fields = json!({"cmd":cmd,"head":"h","id":"req","realm":"r"});
        let signed = sign_request(&child_key, origin, COMMAND, &fields)?;
        let machine_ctx = merge(&signed, &json!({"actor":actor,"now":now()}));
        assert!(!delegation::apply(&mut state, &cmd, &machine_ctx)?);
        assert!(
            delegation::assert_scope(&state, &actor, &merge(&cmd, &json!({"missionId":"other"})))
                .is_err()
        );
        state["work"]["missions"][0]["tasks"][0] =
            json!({"lease":{"actor":actor["id"]},"status":"running","fence":1});
        delegation::apply(
            &mut state,
            &json!({"type":"delegate.revoke","grantId":parent["userId"]}),
            &ctx,
        )?;
        assert!(arr(&delegation::actors(&state, text(&ctx["now"]))?).is_empty());
        assert_eq!(
            state["work"]["missions"][0]["tasks"][0]["status"],
            "uncertain"
        );
        assert!(delegation::apply(&mut state, &cmd, &machine_ctx).is_err());
        assert!(delegation::apply(&mut state, &parent_cmd, &ctx).is_err());
        Ok(())
    }
}
