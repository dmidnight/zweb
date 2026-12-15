//! Independent, read-only Ironwood settlement observer. Secret and replay
//! journal remain on the observer host. Never sign caller-provided bytes.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as BASE};
use ml_dsa::{Keypair, MlDsa65, Seed, Signature, Signer, SigningKey};
use rand::{RngCore, rngs::OsRng};
use reqwest::{blocking::Client, redirect::Policy};
use serde_json::{Value as V, json};
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::Path,
    time::Duration,
};
use zeroize::Zeroizing;
type R<T> = Result<T, &'static str>;
fn ensure(b: bool) -> R<()> {
    b.then_some(())
        .ok_or("Invalid payment or unavailable evidence")
}
fn read(path: &Path, max: u64) -> R<Zeroizing<Vec<u8>>> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "Cannot open private file")?;
    let meta = file.metadata().map_err(|_| "No metadata")?;
    ensure(
        meta.is_file()
            && meta.mode() & 0o077 == 0
            && meta.nlink() == 1
            && meta.uid() == unsafe { libc::geteuid() },
    )?;
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "Private file unreadable")?;
    ensure(bytes.len() as u64 <= max)?;
    Ok(bytes)
}
fn write(path: &Path, data: &[u8]) -> R<()> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| "File exists or cannot be created")?;
    f.write_all(data)
        .and_then(|_| f.sync_all())
        .map_err(|_| "Incomplete write")
}
const SEED_FILE: &str = "observer-ml-dsa-65.seed";

fn public(key: &SigningKey<MlDsa65>) -> V {
    json!({"kty":"AKP","alg":"ML-DSA-65","pub":BASE.encode(key.verifying_key().encode())})
}
fn observer_key(dir: &Path) -> R<SigningKey<MlDsa65>> {
    let bytes = read(&dir.join(SEED_FILE), 32)?;
    let seed =
        Zeroizing::new(Seed::try_from(bytes.as_slice()).map_err(|_| "Invalid observer key")?);
    ensure(*seed != Seed::default())?;
    let key = SigningKey::from_seed(&seed);
    let recorded = read(&dir.join("public.json"), 4096)?;
    ensure(recorded.as_slice() == public(&key).to_string().as_bytes())?;
    Ok(key)
}
fn sign(key: &SigningKey<MlDsa65>, statement: &V) -> R<String> {
    let sig: Signature<MlDsa65> = key
        .try_sign(statement.to_string().as_bytes())
        .map_err(|_| "Observer signing failed")?;
    Ok(BASE.encode(sig.encode()))
}
fn digest(p: &V) -> String {
    format!(
        "sha256:{}",
        hex::encode(Sha256::digest(p.to_string().as_bytes()))
    )
}
fn valid(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}
fn pinned(p: &V, expected: &str, fvk: &[u8; 96], pczt: &[u8]) -> R<V> {
    ensure(
        digest(p) == expected
            && p["profile"] == "zweb.vault.payment/1"
            && p["asset"] == "ZEC"
            && p["network"] == "zcash:mainnet"
            && p["groupKey"] == hex::encode(&fvk[..32])
            && p["vaultFingerprint"]
                == zweb_treasury_wallet::fingerprint(fvk).map_err(|_| "Invalid viewing key")?,
    )?;
    let plan = zweb_treasury_wallet::inspect(pczt, fvk).map_err(|_| "Invalid PCZT")?;
    let mut external = plan.outputs.iter().filter(|o| !o.change && o.amount > 0);
    let recipient = external.next().ok_or("Missing recipient")?;
    ensure(
        external.next().is_none()
            && !plan.actions.is_empty()
            && recipient.address == p["recipient"]
            && p["amount"] == recipient.amount.to_string()
            && p["expiryHeight"] == plan.expiry
            && plan.fee > 0
            && plan.fee
                <= p["maxFee"]
                    .as_str()
                    .and_then(|s| s.parse::<u64>().ok())
                    .ok_or("Missing fee limit")?,
    )?;
    // ZIP 244. For a transaction with no transparent inputs the shielded
    // signature digest is its transaction ID. RPC displays it in reverse order.
    let mut id = plan.sighash;
    id.reverse();
    Ok(
        json!({"profile":"zweb.vault.settlement/1","digest":expected,"transaction":hex::encode(id),"fee":plan.fee.to_string()}),
    )
}
// Native Zakura mainnet. The last NU7 block already targets NU8 for new work.
const NU7: u64 = 3_543_405;
const NU8: u64 = 3_685_000;
fn branch(h: u64) -> &'static str {
    if h < NU8 { "77190ad9" } else { "42e13092" }
}
fn tip(mut call: impl FnMut(&str, V) -> R<V>) -> R<u64> {
    let info = call("getblockchaininfo", json!([]))?;
    let h = info["blocks"].as_u64().ok_or("Unknown height")?;
    ensure(
        info["chain"] == "main"
            && info["headers"] == h
            && h >= NU7
            && info.get("initialblockdownload").is_none_or(|v| v == false)
            && h <= u32::MAX as u64
            && info["consensus"]["chaintip"] == branch(h)
            && info["consensus"]["nextblock"] == branch(h + 1)
            && info["estimatedheight"]
                .as_u64()
                .is_some_and(|e| (h..=h + 10).contains(&e)),
    )?;
    let hash = info["bestblockhash"].as_str().ok_or("Missing tip hash")?;
    ensure(valid(hash))?;
    let header = call("getblockheader", json!([hash, true]))?;
    let now = std::time::UNIX_EPOCH
        .elapsed()
        .map_err(|_| "System clock unavailable")?
        .as_secs();
    ensure(
        header["hash"] == hash
            && header["height"] == h
            && header["confirmations"].as_u64().is_some_and(|n| n > 0)
            && header["time"]
                .as_u64()
                .is_some_and(|t| (now.saturating_sub(900)..=now + 300).contains(&t)),
    )?;
    Ok(h)
}
fn confirm(mut call: impl FnMut(&str, V) -> R<V>, tx: &str, expiry: u64) -> R<()> {
    let h = tip(&mut call)?;
    let t = call("getrawtransaction", json!([tx, 1]))?;
    let height = t["height"].as_u64().ok_or("Not mined")?;
    let block = t["blockhash"].as_str().ok_or("Missing block")?;
    ensure(
        valid(block)
            && t["txid"] == tx
            && t.get("in_active_chain").is_none_or(|v| v == true)
            && t["vin"] == json!([])
            && t["vout"] == json!([])
            // Zakura v1.10.0 serializes V7 PQ transparent activity separately
            // from vin/vout. Empty PQ vectors and absent coinbase are omitted.
            && t.get("pqvin").is_none_or(|v| v == &json!([]))
            && t.get("pqvout").is_none_or(|v| v == &json!([]))
            && t.get("coinbase").is_none()
            && (3_543_405..=h - 9).contains(&height)
            && height <= expiry
            && t["confirmations"].as_u64().is_some_and(|n| n > h - height),
    )?;
    let b = call("getblock", json!([block, 1]))?;
    ensure(
        b["hash"] == block
            && b["height"] == height
            && b["confirmations"].as_u64().is_some_and(|n| n > h - height)
            && b["tx"]
                .as_array()
                .and_then(|a| a.iter().position(|v| v == tx))
                .is_some_and(|i| i > 0)
            && call("getblockhash", json!([height]))? == block,
    )
}
fn endpoint(raw: Option<&str>) -> R<&'static str> {
    match raw.map(|v| v.strip_suffix('/').unwrap_or(v)) {
        None | Some("http://127.0.0.1:8232" | "http://localhost:8232") => {
            Ok("http://127.0.0.1:8232/")
        }
        Some("http://[::1]:8232") => Ok("http://[::1]:8232/"),
        Some("http://zakura:8232") => Ok("http://zakura:8232/"),
        _ => Err("Unsupported private Zcash RPC endpoint"),
    }
}
fn rpc(cookie: &Path) -> R<impl FnMut(&str, V) -> R<V>> {
    let setting = env::var_os("ZWEB_ZCASH_RPC_URL");
    let url = endpoint(
        setting
            .as_ref()
            .map(|v| v.to_str().ok_or("Non-UTF8 URL"))
            .transpose()?,
    )?;
    let raw = read(cookie, 256)?;
    let password = std::str::from_utf8(&raw)
        .ok()
        .and_then(|s| s.trim().strip_prefix("__cookie__:"))
        .ok_or("Invalid cookie")?;
    ensure(password.len() == 44)?;
    let client = Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|_| "No RPC")?;
    let password = Zeroizing::new(password.to_owned());
    Ok(move |method: &str, params: V| {
        let id = hex::encode(rand::random::<[u8; 16]>());
        let response = client
            .post(url)
            .basic_auth("__cookie__", Some(password.as_str()))
            .json(&json!({"jsonrpc":"2.0","method":method,"params":params,"id":id}))
            .send()
            .map_err(|_| "Zcash node unavailable")?;
        ensure(response.status().is_success())?;
        let mut data = Vec::new();
        response
            .take(32 * 1024 * 1024)
            .read_to_end(&mut data)
            .map_err(|_| "RPC read error")?;
        let mut doc: V = serde_json::from_slice(&data).map_err(|_| "Invalid Zcash RPC result")?;
        ensure(doc["id"] == id && doc["error"].is_null() && !doc["result"].is_null())?;
        Ok(doc["result"].take())
    })
}
fn attest(dir: &Path, p: &V, evidence: &V) -> R<V> {
    let key = observer_key(dir)?;
    let tx = evidence["transaction"].as_str().ok_or("Missing txid")?;
    let d = evidence["digest"].as_str().ok_or("Missing digest")?;
    ensure(valid(tx) && valid(d.strip_prefix("sha256:").unwrap_or("")))?;
    for (name, record) in [(tx, d), (&d[7..], tx)] {
        let path = dir.join(name);
        if write(&path, record.as_bytes()).is_err() {
            ensure(read(&path, 128)?.as_slice() == record.as_bytes())?
        }
    }
    fs::File::open(dir)
        .and_then(|f| f.sync_all())
        .map_err(|_| "Journal not durable")?;
    let mut out = evidence.clone();
    out["signature"] = json!(sign(&key, evidence)?);
    out["realm"] = p["realm"].clone();
    out["vaultId"] = p["vault"].clone();
    out["id"] = p["id"].clone();
    out.as_object_mut().unwrap().remove("profile");
    Ok(out)
}
fn private_dir(dir: &str) -> R<&Path> {
    let dir = Path::new(dir);
    let meta = dir
        .symlink_metadata()
        .map_err(|_| "Unknown observer directory")?;
    ensure(meta.is_dir() && meta.mode() & 0o077 == 0 && meta.uid() == unsafe { libc::geteuid() })?;
    Ok(dir)
}
fn id(v: &V) -> bool {
    let s = v.as_str().unwrap_or_default();
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_digit() || matches!(b, b'a'..=b'f'),
        })
}
fn fingerprint(v: &V) -> bool {
    v.as_str()
        .and_then(|s| s.strip_prefix("sha256:"))
        .is_some_and(valid)
}
// A node can confirm a transaction, but only the operator's independent
// full-wallet scan can establish the absence of unspent shielded notes.
fn close(dir: &Path, statement: &V, pin: &str, mut call: impl FnMut(&str, V) -> R<V>) -> R<V> {
    let height = statement["height"].as_u64().ok_or("Missing scan height")?;
    let sweeps = statement["sweeps"].as_array().ok_or("Missing sweep list")?;
    ensure(
        digest(statement) == pin
            && statement.as_object().is_some_and(|m| m.len() == 10)
            && statement["profile"] == "zweb.vault.closure/1"
            && statement["realm"]
                .as_str()
                .is_some_and(|r| !r.trim().is_empty() && !r.chars().any(char::is_control))
            && id(&statement["predecessor"])
            && id(&statement["successor"])
            && statement["predecessor"] != statement["successor"]
            && fingerprint(&statement["oldDigest"])
            && fingerprint(&statement["newDigest"])
            && statement["oldDigest"] != statement["newDigest"]
            && fingerprint(&statement["ledgerDigest"])
            && statement["remaining"] == "0",
    )?;
    ensure(tip(&mut call)? == height)?;
    let mut seen = std::collections::HashSet::new();
    for sweep in sweeps {
        let tx = sweep.as_str().ok_or("Invalid sweep")?;
        ensure(valid(tx) && seen.insert(tx))?;
        let binding = read(&dir.join(tx), 128)?;
        let hex_digest = std::str::from_utf8(&binding)
            .ok()
            .and_then(|s| s.strip_prefix("sha256:"))
            .filter(|s| valid(s))
            .ok_or("Missing payment record")?;
        ensure(read(&dir.join(hex_digest), 128)?.as_slice() == tx.as_bytes())?;
        confirm(&mut call, tx, height)?;
    }
    ensure(tip(&mut call)? == height)?;
    let key = observer_key(dir)?;
    Ok(json!({"statement":statement,"signature":sign(&key, statement)?}))
}
fn run(args: &[String]) -> R<V> {
    match args {
        [op, dir] if op == "init" => {
            let root = Path::new(dir);
            fs::DirBuilder::new()
                .mode(0o700)
                .create(root)
                .map_err(|_| "Provide a new observer directory")?;
            let mut seed = Zeroizing::new(Seed::default());
            OsRng
                .try_fill_bytes(seed.as_mut_slice())
                .map_err(|_| "No system randomness")?;
            ensure(*seed != Seed::default())?;
            let key = SigningKey::<MlDsa65>::from_seed(&seed);
            write(&root.join(SEED_FILE), seed.as_slice())?;
            let jwk = public(&key);
            write(&root.join("public.json"), jwk.to_string().as_bytes())?;
            fs::File::open(root)
                .and_then(|f| f.sync_all())
                .map_err(|_| "Observer key not durable")?;
            Ok(jwk)
        }
        [op, dir, pkg, pin, pczt, fvk, cookie] if op == "observe" => {
            let dir = private_dir(dir)?;
            let p: V = serde_json::from_slice(&read(Path::new(pkg), 16384)?)
                .map_err(|_| "Invalid package")?;
            let bytes = read(Path::new(fvk), 96)?;
            let evidence = pinned(
                &p,
                pin,
                bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| "Expected raw FVK")?,
                &read(Path::new(pczt), 4_000_000)?,
            )?;
            confirm(
                rpc(Path::new(cookie))?,
                evidence["transaction"].as_str().unwrap(),
                p["expiryHeight"].as_u64().unwrap(),
            )?;
            attest(dir, &p, &evidence)
        }
        [op, dir, file, pin, cookie, flag] if op == "close" && flag == "--confirm-zero-balance" => {
            let dir = private_dir(dir)?;
            let statement: V = serde_json::from_slice(&read(Path::new(file), 1_048_576)?)
                .map_err(|_| "Invalid closure statement")?;
            close(dir, &statement, pin, rpc(Path::new(cookie))?)
        }
        _ => Err(
            "Expected init NEW_DIR, observe DIR PACKAGE PIN PCZT RAW_FVK RPC_COOKIE or close DIR STATEMENT PIN RPC_COOKIE --confirm-zero-balance",
        ),
    }
}
fn main() -> R<()> {
    println!("{}", run(&env::args().skip(1).collect::<Vec<_>>())?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_dsa::{EncodedVerifyingKey, Verifier, VerifyingKey};
    use orchard::keys::{FullViewingKey, SpendingKey};

    fn check_signature(dir: &Path, statement: &V, signed: &V) {
        let jwk: V =
            serde_json::from_slice(&read(&dir.join("public.json"), 4096).unwrap()).unwrap();
        assert_eq!(jwk["kty"], "AKP");
        assert_eq!(jwk["alg"], "ML-DSA-65");
        assert_eq!(jwk.as_object().unwrap().len(), 3);
        let raw = BASE.decode(jwk["pub"].as_str().unwrap()).unwrap();
        assert_eq!(raw.len(), 1952);
        let key = VerifyingKey::<MlDsa65>::decode(
            &EncodedVerifyingKey::<MlDsa65>::try_from(raw.as_slice()).unwrap(),
        );
        let bytes = BASE.decode(signed["signature"].as_str().unwrap()).unwrap();
        assert_eq!(bytes.len(), 3309);
        let proof = Signature::<MlDsa65>::try_from(bytes.as_slice()).unwrap();
        key.verify(statement.to_string().as_bytes(), &proof)
            .unwrap();
        let mut changed = statement.clone();
        changed["profile"] = json!("other");
        assert!(key.verify(changed.to_string().as_bytes(), &proof).is_err());
    }

    #[test]
    fn requires_dedicated_seed_matching_local_public_key() {
        let dir = env::temp_dir().join(hex::encode(rand::random::<[u8; 16]>()));
        let args = ["init".into(), dir.to_str().unwrap().into()];
        let public_key = run(&args).unwrap();
        assert!(run(&args).is_err());
        assert_eq!(public_key, public(&observer_key(&dir).unwrap()));
        let path = dir.join(SEED_FILE);
        fs::rename(&path, dir.join("secret")).unwrap();
        assert!(observer_key(&dir).is_err());
        for data in [vec![0; 32], vec![1; 31], vec![1; 33], vec![1; 32]] {
            write(&path, &data).unwrap();
            assert!(observer_key(&dir).is_err());
            fs::remove_file(&path).unwrap();
        }
        fs::remove_dir_all(dir).unwrap();
    }
    fn info(h: u64) -> V {
        json!({"chain":"main","blocks":h,"headers":h,"estimatedheight":h,
            "bestblockhash":"ee".repeat(32),
            "consensus":{"chaintip":branch(h),"nextblock":branch(h+1)}})
    }
    fn header(h: u64) -> V {
        json!({"height":h,"hash":"ee".repeat(32),"confirmations":1,
            "time":std::time::UNIX_EPOCH.elapsed().unwrap().as_secs()})
    }
    #[test]
    fn zakura_mainnet_upgrade() {
        for (h, current, next) in [
            (NU8 - 2, "77190ad9", "77190ad9"),
            (NU8 - 1, "77190ad9", "42e13092"),
            (NU8, "42e13092", "42e13092"),
        ] {
            let mut i = info(h);
            i["consensus"] = json!({"chaintip":current,"nextblock":next});
            let check = |v: &V, b: &V| {
                tip(|m, _| match m {
                    "getblockchaininfo" => Ok(v.clone()),
                    "getblockheader" => Ok(b.clone()),
                    _ => Err("Unexpected method"),
                })
            };
            assert_eq!(check(&i, &header(h)), Ok(h));
            let mut stale = header(h);
            stale["time"] = json!(0);
            assert!(check(&i, &stale).is_err());
            for key in ["chaintip", "nextblock"] {
                let mut bad = i.clone();
                bad["consensus"][key] = json!("deadbeef");
                assert!(check(&bad, &header(h)).is_err());
            }
            i["initialblockdownload"] = json!(true);
            assert!(check(&i, &header(h)).is_err());
        }
    }
    #[test]
    fn restricted_rpc() {
        assert_eq!(endpoint(None), Ok("http://127.0.0.1:8232/"));
        assert_eq!(endpoint(Some("http://localhost:8232/")), endpoint(None));
        assert_eq!(
            endpoint(Some("http://zakura:8232")),
            Ok("http://zakura:8232/")
        );
        for raw in [
            "",
            "https://zakura:8232",
            "http://zakura:9999",
            "http://zakura:8232@evil.invalid",
            "http://user@zakura:8232",
            "http://zakura:8232/path",
            "http://zakura:8232?query",
            "http://zakura:8232#frag",
            "http://zakura:8232//",
        ] {
            assert!(endpoint(Some(raw)).is_err());
        }
    }
    #[test]
    fn pczt_policy_binding() {
        let f = FullViewingKey::from(&SpendingKey::from_bytes([1; 32]).unwrap()).to_bytes();
        let raw = zweb_treasury_wallet::example(&f);
        let plan = zweb_treasury_wallet::inspect(&raw, &f).unwrap();
        let external = plan.outputs.iter().find(|o| !o.change).unwrap();
        let p = json!({"profile":"zweb.vault.payment/1","asset":"ZEC","network":"zcash:mainnet","vaultFingerprint":zweb_treasury_wallet::fingerprint(&f).unwrap(),"groupKey":hex::encode(&f[..32]),"amount":"900000","recipient":external.address,"expiryHeight":plan.expiry,"maxFee":"10000"});
        let receipt = pinned(&p, &digest(&p), &f, &raw).unwrap();
        assert_eq!(receipt["fee"], "2000");
        assert_eq!(
            receipt["transaction"],
            hex::encode(plan.sighash.iter().rev().copied().collect::<Vec<_>>())
        );
        assert!(pinned(&p, "wrong", &f, &raw).is_err());
        for field in [
            "maxFee",
            "amount",
            "recipient",
            "groupKey",
            "expiryHeight",
            "vaultFingerprint",
        ] {
            let mut bad = p.clone();
            bad[field] = json!("1");
            assert!(pinned(&bad, &digest(&bad), &f, &raw).is_err());
        }
    }
    #[test]
    fn closure_requires_review_journal_and_independent_tip() {
        let dir = env::temp_dir().join(hex::encode(rand::random::<[u8; 16]>()));
        run(&["init".into(), dir.to_str().unwrap().into()]).unwrap();
        let tx = "ab".repeat(32);
        let block = "cd".repeat(32);
        let statement = json!({
            "profile":"zweb.vault.closure/1","realm":"provider",
            "predecessor":"aabbccdd-1234-4012-8123-012345678901",
            "successor":"aabbccdd-1234-4012-8123-012345678902",
            "oldDigest":digest(&json!(1)), "newDigest":digest(&json!(2)), "ledgerDigest":digest(&json!(3)),
            "height":3600020,"remaining":"0","sweeps":[tx]});
        let rpc = |method: &str, _: V| {
            Ok(match method {
                "getblockchaininfo" => info(3600020),
                "getblockheader" => header(3600020),
                "getrawtransaction" => {
                    json!({"height":3600000,"txid":tx,"blockhash":block,"confirmations":21,"vin":[],"vout":[]})
                }
                "getblock" => {
                    json!({"height":3600000,"hash":block,"confirmations":21,"tx":["coinbase",tx]})
                }
                "getblockhash" => json!(block),
                _ => V::Null,
            })
        };
        let pin = digest(&statement);
        assert!(close(&dir, &statement, &pin, rpc).is_err());
        let package = json!({"realm":"provider","vault":statement["predecessor"],"id":"payment"});
        let receipt = json!({"profile":"zweb.vault.settlement/1","transaction":tx,"fee":"32","digest":digest(&package)});
        attest(&dir, &package, &receipt).unwrap();
        let signed = close(&dir, &statement, &pin, rpc).unwrap();
        assert_eq!(signed["statement"], statement);
        check_signature(&dir, &statement, &signed);
        assert!(close(&dir, &statement, "wrong", rpc).is_err());
        for (field, value) in [
            ("sweeps", json!([tx, tx])),
            ("height", json!(3600021)),
            ("unexpected", json!(1)),
            ("remaining", json!("1")),
            ("newDigest", statement["oldDigest"].clone()),
            ("successor", statement["predecessor"].clone()),
            ("ledgerDigest", json!("bad")),
        ] {
            let mut bad = statement.clone();
            bad[field] = value;
            assert!(close(&dir, &bad, &digest(&bad), rpc).is_err(), "{field}");
        }
        let mut tips = 0;
        assert!(
            close(&dir, &statement, &pin, |method, params| {
                if method == "getblockchaininfo" {
                    tips += 1;
                }
                if tips == 3 {
                    return Ok(info(3600021));
                }
                rpc(method, params)
            })
            .is_err()
        );
        let mut empty = statement.clone();
        empty["sweeps"] = json!([]);
        close(&dir, &empty, &digest(&empty), rpc).unwrap();
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn nu8_pq_transparent_activity_disqualifies_a_sweep() {
        let tx = "ab".repeat(32);
        let block = "bb".repeat(32);
        let check = |entry: V| {
            confirm(
                |method, _| {
                    Ok(match method {
                        "getblockchaininfo" => info(NU8 + 20),
                        "getblockheader" => header(NU8 + 20),
                        "getrawtransaction" => entry.clone(),
                        "getblock" => {
                            json!({"height":NU8,"hash":block,"confirmations":21,"tx":["coinbase",tx]})
                        }
                        "getblockhash" => json!(block),
                        _ => V::Null,
                    })
                },
                &tx,
                NU8 + 40,
            )
        };
        let clean = json!({"height":NU8,"txid":tx,"blockhash":block,"confirmations":21,
            "vin":[],"vout":[],"pqvin":[],"pqvout":[]});
        check(clean.clone()).unwrap();
        for (field, value) in [
            ("pqvin", json!([{}])),
            ("pqvout", json!([{}])),
            ("pqvout", V::Null),
            ("coinbase", json!({"height":NU8})),
            ("in_active_chain", json!("true")),
        ] {
            let mut changed = clean.clone();
            changed[field] = value;
            assert!(check(changed).is_err());
        }
    }
    #[test]
    fn chain_and_observer() {
        let tx = "ab".repeat(32);
        let block = "bb".repeat(32);
        for (tip, canonical, ok) in [
            (3600020, true, true),
            (3600008, true, false),
            (3600020, false, false),
        ] {
            let result = confirm(
                |m, _| {
                    Ok(match m {
                        "getblockchaininfo" => info(tip),
                        "getblockheader" => header(3600020),
                        "getrawtransaction" => {
                            json!({"height":3600000,"txid":tx,"blockhash":block,"confirmations":21,"vin":[],"vout":[]})
                        }
                        "getblock" => {
                            json!({"height":3600000,"hash":block,"confirmations":21,"tx":["coinbase",tx]})
                        }
                        "getblockhash" if canonical => json!(block),
                        _ => V::Null,
                    })
                },
                &tx,
                3600040,
            );
            assert_eq!(result.is_ok(), ok);
        }
        let dir = env::temp_dir().join(hex::encode(rand::random::<[u8; 16]>()));
        run(&["init".into(), dir.to_str().unwrap().into()]).unwrap();
        let p = json!({"realm":"r","vault":"v","id":"i"});
        let e = json!({"profile":"zweb.vault.settlement/1","transaction":tx,"fee":"32","digest":digest(&p)});
        let result = attest(&dir, &p, &e).unwrap();
        check_signature(&dir, &e, &result);
        assert_eq!(attest(&dir, &p, &e).unwrap(), result);
        let mut bad = e.clone();
        bad["digest"] = json!(digest(&V::Null));
        assert!(attest(&dir, &p, &bad).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
