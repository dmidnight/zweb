//! Mainnet-only DCX issuer. This process cannot submit transactions and has
//! no viewing or spending key. It only checks submitted transaction IDs.
pub use crate::orchard::address;
mod acceptance;
use crate::{common::*, orchard};
pub use acceptance::settlement_check;
use reqwest::{blocking::Client, redirect::Policy, Url};
use std::{env, fs, io::Read, time::Duration};

const MAX_BODY: u64 = 32 * 1024 * 1024;
const IRONWOOD: i64 = 3_428_143;
const NU7: i64 = 3_543_405;
// Mainnet activation and branch ID match zakura-core/zakura v1.10.0
// (01625f5a6801f764e83125d24d3645422e7009b1) and zcash_protocol 0.12.
const NU8: i64 = 3_685_000;

fn branch(height: i64) -> &'static str {
    if height >= NU8 {
        "42e13092"
    } else if height >= NU7 {
        "77190ad9"
    } else {
        "37a5165b"
    }
}
fn digest(s: &str) -> bool {
    s.len() == 64 && lower_hex(s)
}
fn lower_hex(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}
fn zats(s: &str) -> bool {
    s.len() <= 16
        && !s.starts_with('0')
        && s.bytes().all(|b| b.is_ascii_digit())
        && matches!(s.parse::<u64>(), Ok(1..=2_100_000_000_000_000))
}
fn get(key: &str) -> String {
    env::var(key).unwrap_or_default()
}
fn unavailable() -> Error {
    err(503, "Zcash node unavailable")
}
fn endpoint(raw: &str) -> Result<Url> {
    let url = Url::parse(raw).map_err(|_| unavailable())?;
    let local = matches!(
        url.host_str(),
        Some("localhost" | "127.0.0.1" | "[::1]" | "zebra" | "host.docker.internal")
    );
    // Native Zakura is reachable by this name only on the private
    // Compose network. Do not enable arbitrary cleartext RPC hosts.
    let local = local || (url.host_str() == Some("zakura") && url.port() == Some(8232));
    check(
        url.username().is_empty()
            && url.password().is_none()
            && url.path() == "/"
            && url.query().is_none()
            && url.fragment().is_none()
            && (url.scheme() == "https" || (url.scheme() == "http" && local)),
        503,
        "Invalid Zcash node connection",
    )?;
    Ok(url)
}
fn rpc_pair(url: &str, cookie: &str, old_url: &str, old_cookie: &str) -> Result<(Url, PathBuf)> {
    // Never pair a cookie intended for one node with another node's URL.
    let (url, cookie) = match (url, cookie, old_url, old_cookie) {
        ("", "", u, c) | (u, c, "", "") => (u, c),
        (u, c, ou, oc) if (u, c) == (ou, oc) => (u, c),
        _ => return Err(err(503, "Conflicting Zcash RPC settings")),
    };
    let path = PathBuf::from(cookie);
    check(path.is_absolute(), 503, "Invalid Zcash RPC cookie path")?;
    Ok((endpoint(url)?, path))
}

fn rpc_settings() -> Result<(Url, PathBuf)> {
    let read = |name| {
        env::var_os(name)
            .unwrap_or_default()
            .into_string()
            .map_err(|_| err(503, "Invalid Zcash RPC setting"))
    };
    rpc_pair(
        &read("ZWEB_ZCASH_RPC_URL")?,
        &read("ZWEB_ZCASH_COOKIE_FILE")?,
        &read("WEB5_ZEBRA_RPC_URL")?,
        &read("WEB5_ZEBRA_COOKIE_FILE")?,
    )
}

pub fn payment_config() -> Result<V> {
    let amount = get("WEB5_ZEC_ZATS");
    if amount.is_empty()
        && (!get("ZWEB_LEASE_ZATS").is_empty() || !get("ZWEB_LISTING_ZATS").is_empty())
    {
        return Ok(V::Null);
    }
    receiver_config(amount)
}
pub fn lease_config() -> Result<V> {
    let amount = get("ZWEB_LEASE_ZATS");
    if amount.is_empty() {
        return Ok(V::Null);
    }
    receiver_config(amount)
}
// A single local receiver serves multiple services. Do not reuse its addresses,
// even for expired quotes. Only verified settlements can claim a transaction,
// otherwise a third party observing a txid could race its owner to lock it.
fn invoices(db: &V) -> impl Iterator<Item = &V> {
    arr(&db["dcx"]["orders"])
        .iter()
        .chain(arr(&db["leaseOrders"]))
        .chain(arr(&db["marketOrders"]))
        .map(|row| &row["order"])
}
pub fn unused_receiver(db: &V, address: &str) -> Result<()> {
    check(
        !invoices(db).any(|o| o["required"]["accepts"][0]["payTo"] == address),
        503,
        "Receiver already used.",
    )
}
pub fn unredeemed(db: &V, tx: &str) -> Result<()> {
    check(
        !invoices(db).any(|o| o["receipt"]["transaction"] == tx),
        409,
        "Transaction already redeemed.",
    )
}
pub fn receiver_config(amount: String) -> Result<V> {
    let socket = get("WEB5_ORCHARD_SOCKET");
    if amount.is_empty() && socket.is_empty() {
        return Ok(V::Null);
    }
    rpc_settings()?;
    check(
        !socket.is_empty() && zats(&amount),
        503,
        "Incomplete Zcash configuration.",
    )?;
    let confirmations = confirmation_depth()?;
    Ok(
        json!({"network":"zcash:mainnet","asset":"ZEC","amount":amount,"confirmations":confirmations}),
    )
}
pub fn quote(url: &str, config: &V, pay_to: &str, min_height: i64, dcx_nonce: &str) -> Result<V> {
    check(
        orchard::valid_address(pay_to) && min_height >= IRONWOOD && digest(dcx_nonce),
        503,
        "No unused ZEC address or chain tip available.",
    )?;
    Ok(
        json!({"x402Version":2,"resource":{"url":url,"description":"Active enrollment credential","mimeType":"application/json"},
        "accepts":[{"scheme":"exact-zec","network":config["network"],"asset":config["asset"],"amount":config["amount"],"payTo":pay_to,"maxTimeoutSeconds":900,
        "extra":{"minHeight":min_height,"confirmations":config["confirmations"],"dcxNonce":dcx_nonce}}]}),
    )
}
trait Rpc {
    fn call(&self, method: &str, params: V) -> Result<V>;
}
struct Node {
    url: Url,
    cookie: PathBuf,
    client: Client,
}
impl Node {
    fn connect() -> Result<Self> {
        let (url, cookie) = rpc_settings()?;
        let client = Client::builder()
            .redirect(Policy::none())
            .no_proxy()
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|_| unavailable())?;
        Ok(Self {
            url,
            cookie,
            client,
        })
    }
}
impl Rpc for Node {
    fn call(&self, method: &str, params: V) -> Result<V> {
        // The node replaces the authentication cookie at every startup.
        let secret = fs::read_to_string(&self.cookie).map_err(|_| unavailable())?;
        let password = secret
            .trim()
            .strip_prefix("__cookie__:")
            .ok_or_else(unavailable)?;
        let data = password.strip_suffix('=').ok_or_else(unavailable)?;
        check(
            data.len() == 43
                && data
                    .bytes()
                    .all(|x| x.is_ascii_alphanumeric() || b"_+/-".contains(&x)),
            503,
            "Invalid Zcash node RPC cookie",
        )?;
        let id = uuid();
        let res = self
            .client
            .post(self.url.clone())
            .basic_auth("__cookie__", Some(password))
            .json(&json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}))
            .send()
            .map_err(|_| unavailable())?;
        check(res.status().is_success(), 503, "Zcash node unavailable")?;
        let mut body = Vec::new();
        res.take(MAX_BODY + 1)
            .read_to_end(&mut body)
            .map_err(|_| unavailable())?;
        check(
            body.len() as u64 <= MAX_BODY,
            503,
            "Oversize Zcash node response",
        )?;
        let mut v: V = serde_json::from_slice(&body).map_err(|_| unavailable())?;
        check(
            v["id"] == id && v["error"].is_null() && !v["result"].is_null(),
            503,
            "No verified Zcash node result",
        )?;
        Ok(v["result"].take())
    }
}

fn tip(node: &impl Rpc) -> Result<i64> {
    let info = node.call("getblockchaininfo", json!([]))?;
    let h = info["blocks"].as_i64().unwrap_or(0);
    let estimated = info["estimatedheight"].as_i64().unwrap_or(0);
    let best = text(&info["bestblockhash"]);
    // Reject obsolete nodes at an activation boundary, including the last
    // pre-upgrade block where a new transaction targets the next branch.
    check(
        info["chain"] == "main"
            && (IRONWOOD..=i32::MAX as i64).contains(&h)
            && info["headers"] == h
            && digest(best)
            && (h..=h + 10).contains(&estimated)
            && info.get("initialblockdownload").is_none_or(|v| v == false)
            && info["consensus"]["chaintip"] == branch(h)
            && info["consensus"]["nextblock"] == branch(h + 1),
        503,
        "Zcash node mainnet not synchronized",
    )?;
    let header = node.call("getblockheader", json!([best, true]))?;
    let age = time::OffsetDateTime::now_utc()
        .unix_timestamp()
        .saturating_sub(header["time"].as_i64().unwrap_or(0));
    check(
        header["hash"] == best
            && header["height"] == h
            && header["confirmations"].as_i64().unwrap_or(0) > 0
            && (-300..=900).contains(&age),
        503,
        "Stale Zcash node tip",
    )?;
    Ok(h)
}

pub fn chain_tip() -> Result<i64> {
    tip(&Node::connect()?)
}
pub fn verify_settlement(required: &V, transaction: &str) -> Result<V> {
    verify(
        &Node::connect()?,
        required,
        transaction,
        orchard::verify_note,
    )
}
fn verified(ok: bool) -> Result<()> {
    check(ok, 409, "Unverified Zcash payment")
}
fn verify(
    node: &impl Rpc,
    required: &V,
    transaction: &str,
    verify_note: impl FnOnce(&V) -> Result<bool>,
) -> Result<V> {
    verified(
        digest(transaction) && required["x402Version"] == 2 && arr(&required["accepts"]).len() == 1,
    )?;
    let terms = &required["accepts"][0];
    let extra = &terms["extra"];
    let nonce = text(&extra["dcxNonce"]);
    let amount = text(&terms["amount"]);
    let pay_to = text(&terms["payTo"]);
    let min = extra["minHeight"].as_i64().unwrap_or(0);
    let depth = extra["confirmations"].as_i64().unwrap_or(0);
    verified(
        !(extra.get("market").is_some() && extra.get("lease").is_some())
            && terms["network"] == "zcash:mainnet"
            && terms["asset"] == "ZEC"
            && terms["scheme"] == "exact-zec"
            && zats(amount)
            && digest(nonce)
            && min >= IRONWOOD
            && (10..=1000).contains(&depth)
            && pay_to.starts_with("u1"),
    )?;
    let mut receipt = confirmed(node, transaction, min, depth, |raw| {
        // Keep decoder errors and raw transaction bytes out of responses and logs.
        let mut note = json!({"index":&nonce[..22],"transaction":raw,"txid":transaction,"amount":amount,"payTo":pay_to});
        if let Some(market) = extra.get("market") {
            match text(&market["kind"]) {
                "purchase" if orchard::valid_vault(text(&market["vault"])) => {
                    note["vault"] = market["vault"].clone();
                }
                "listing" if market.get("vault").is_none() => (),
                _ => return Err(err(409, "Invalid marketplace receiver.")),
            }
        }
        let matched =
            verify_note(&note).map_err(|_| err(503, "Zcash note verification unavailable"))?;
        verified(matched)?;
        Ok(())
    })?;
    receipt["success"] = json!(true);
    receipt["network"] = json!("zcash:mainnet");
    receipt["amount"] = json!(amount);
    Ok(receipt)
}

fn confirmation_depth() -> Result<i64> {
    let depth = get("WEB5_ZEC_CONFIRMATIONS");
    let confirmations = if depth.is_empty() {
        10
    } else {
        depth.parse::<i64>().unwrap_or(0)
    };
    check(
        (10..=1000).contains(&confirmations),
        503,
        "Invalid confirmation depth.",
    )?;
    Ok(confirmations)
}

// Only inclusion and depth are established here. The caller must independently
// bind this exact transaction to the approved transaction and its outputs.
pub fn confirmed_spend(tx: &str) -> Result<V> {
    confirmed(
        &Node::connect()?,
        tx,
        IRONWOOD,
        confirmation_depth()?,
        |_| Ok(()),
    )
}
fn confirmed(
    node: &impl Rpc,
    transaction: &str,
    min: i64,
    depth: i64,
    inspect: impl FnOnce(&V) -> Result<()>,
) -> Result<V> {
    verified(digest(transaction) && min >= IRONWOOD && (10..=1000).contains(&depth))?;
    let top = tip(node)?;
    let tx = node.call("getrawtransaction", json!([transaction, 1]))?;
    let height = tx["height"].as_i64().unwrap_or(0);
    let block_hash = text(&tx["blockhash"]);
    verified(
        tx["txid"] == transaction
            && tx.get("in_active_chain").is_none_or(|v| v == true)
            && digest(block_hash)
            && (min..=top).contains(&height),
    )?;
    let confirmations = top - height + 1;
    verified(
        confirmations >= depth
            && tx["confirmations"].as_i64().unwrap_or(0) >= confirmations
            && tx["vin"] == json!([])
            && tx["vout"] == json!([])
            // Zakura v1.10.0 serializes V7 PQ transparent activity separately
            // from vin/vout. Empty PQ vectors and absent coinbase are omitted.
            && tx.get("pqvin").is_none_or(|v| v == &json!([]))
            && tx.get("pqvout").is_none_or(|v| v == &json!([]))
            && tx.get("coinbase").is_none(),
    )?;
    let raw = node.call("getrawtransaction", json!([transaction, 0]))?;
    let bytes = text(&raw);
    verified(
        (2..=4_000_000).contains(&bytes.len())
            && bytes.len() % 2 == 0
            && lower_hex(bytes)
            && raw == tx["hex"],
    )?;
    inspect(&raw)?;
    // A reorg can preserve the payment block but roll back its descendants
    // during note decryption. Recheck depth as well as canonical membership.
    let confirmations = confirmations.min(tip(node)? - height + 1);
    verified(confirmations >= depth)?;
    let block = node.call("getblock", json!([block_hash, 1]))?;
    verified(
        block["hash"] == block_hash
            && block["height"] == height
            && block["confirmations"].as_i64().unwrap_or(0) >= confirmations
            && arr(&block["tx"])
                .iter()
                .position(|id| id == transaction)
                .is_some_and(|i| i > 0),
    )?;
    check(
        node.call("getblockhash", json!([height]))? == block_hash,
        409,
        "Zcash chain changed",
    )?;
    Ok(
        json!({"transaction":transaction,"height":height,"blockHash":block_hash,"confirmations":confirmations}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Chain(V);
    impl Rpc for Chain {
        fn call(&self, method: &str, params: V) -> Result<V> {
            let k = if method == "getrawtransaction" && params[1] == 0 {
                "raw"
            } else {
                method
            };
            Ok(self.0[k].clone())
        }
    }
    fn fixture(top: i64) -> (Chain, V, String) {
        let txid = "a".repeat(64);
        let best = "b".repeat(64);
        let block = "c".repeat(64);
        let height = top - 9;
        let node = Chain(json!({
            "getblockchaininfo":{"chain":"main","blocks":top,"headers":top,"estimatedheight":top+1,"bestblockhash":best,
                "consensus":{"chaintip":branch(top),"nextblock":branch(top+1)}},
            "getblockheader":{"hash":best,"height":top,"confirmations":1,"time":time::OffsetDateTime::now_utc().unix_timestamp()},
            "getrawtransaction":{"in_active_chain":true,"txid":txid,"height":height,"blockhash":block,"confirmations":10,"vin":[],"vout":[],"hex":"05000080"},
            "getblock":{"hash":block,"height":height,"confirmations":10,"tx":[best,txid]},
            "getblockhash":block,"raw":"05000080"
        }));
        let required = json!({"x402Version":2,"accepts":[{"scheme":"exact-zec","network":"zcash:mainnet","asset":"ZEC","amount":"54","payTo":"u1fixture",
            "extra":{"minHeight":height,"confirmations":10,"dcxNonce":"d".repeat(64)}}]});
        (node, required, txid)
    }
    #[test]
    fn note_verification_is_scoped_to_the_quoted_vault() {
        let (chain, mut required, txid) = fixture(NU7 + 100);
        let vault = "a1".repeat(32);
        for bad in [
            V::Null,
            json!(""),
            json!(vault.to_uppercase()),
            json!("c".repeat(63)),
            json!("../keys"),
        ] {
            required["accepts"][0]["extra"]["market"] = json!({"kind":"purchase","vault":bad});
            assert!(verify(&chain, &required, &txid, |_| panic!("unsafe default")).is_err());
        }
        required["accepts"][0]["extra"]["market"] = json!({"kind":"purchase","vault":vault});
        verify(&chain, &required, &txid, |n| Ok(n["vault"] == vault)).unwrap();
        required["accepts"][0]["extra"]["market"]["kind"] = json!("listing");
        assert!(verify(&chain, &required, &txid, |_| panic!("rerouted listing")).is_err());
        required["accepts"][0]["extra"]["market"] = json!({"kind":"listing"});
        verify(&chain, &required, &txid, |n| Ok(n.get("vault").is_none())).unwrap();
    }
    #[test]
    fn nu8_transparent_activity_is_rejected_before_inspection() {
        let (mut chain, required, txid) = fixture(NU8 + 100);
        for field in ["pqvin", "pqvout"] {
            chain.0["getrawtransaction"][field] = json!([]);
        }
        confirmed(&chain, &txid, IRONWOOD, 10, |_| Ok(())).unwrap();
        for (field, value) in [
            ("pqvin", json!([{}])),
            ("pqvout", json!([{}])),
            ("pqvin", V::Null),
            ("pqvout", json!({})),
            ("coinbase", json!({"height":NU8+91})),
        ] {
            let mut changed = Chain(chain.0.clone());
            changed.0["getrawtransaction"][field] = value;
            assert!(confirmed(&changed, &txid, IRONWOOD, 10, |_| Ok(())).is_err());
            assert!(verify(&changed, &required, &txid, |_| panic!("unexpected note inspection")).is_err());
        }
        chain.0["getblockchaininfo"]["initialblockdownload"] = json!("false");
        assert!(tip(&chain).is_err());
    }
    #[test]
    fn outgoing_confirmations_reject_missing_depth_and_reorg() {
        let (mut chain, _, txid) = fixture(NU7 + 100);
        let confirmation = confirmed(&chain, &txid, IRONWOOD, 10, |_| Ok(())).unwrap();
        assert_eq!(confirmation["transaction"], txid);
        assert_eq!(confirmation["confirmations"], 10);
        assert!(confirmed(&chain, &txid, IRONWOOD, 11, |_| Ok(())).is_err());
        chain.0["getblockhash"] = json!("e".repeat(64));
        assert!(confirmed(&chain, &txid, IRONWOOD, 10, |_| Ok(())).is_err());
    }
    #[test]
    fn descendant_rollback_during_note_verification_rejects_payment() {
        use std::cell::Cell;
        struct Rewind(Chain, Cell<bool>);
        impl Rpc for Rewind {
            fn call(&self, method: &str, params: V) -> Result<V> {
                let mut value = self.0.call(method, params)?;
                if self.1.get() {
                    match method {
                        "getblockchaininfo" => {
                            value["blocks"] = json!(NU7 + 99);
                            value["headers"] = value["blocks"].clone();
                        }
                        "getblockheader" => value["height"] = json!(NU7 + 99),
                        _ => (),
                    }
                }
                Ok(value)
            }
        }
        let (chain, required, txid) = fixture(NU7 + 100);
        let rewind = Rewind(chain, Cell::new(false));
        assert!(verify(&rewind, &required, &txid, |_| {
            rewind.1.set(true);
            Ok(true)
        })
        .is_err());
        assert!(rewind.1.get());
    }
    #[test]
    fn zakura_branch_transition() {
        assert_eq!(branch(3_684_999), "77190ad9");
        assert_eq!(branch(3_685_000), "42e13092");
        for height in [NU8 - 1, NU8, NU8 + 1] {
            let (mut chain, _, _) = fixture(height);
            assert_eq!(tip(&chain).unwrap(), height);
            chain.0["getblockchaininfo"]["consensus"]["nextblock"] = json!("77190ad9");
            assert!(tip(&chain).is_err());
            chain.0["getblockchaininfo"]["consensus"]["nextblock"] = json!("42e13092");
            chain.0["getblockchaininfo"]["consensus"]["chaintip"] = json!("bad0cafe");
            assert!(tip(&chain).is_err());
        }
    }
    #[test]
    fn rpc_settings_are_paired() {
        let u = "http://zakura:8232";
        let c = "/rpc/.cookie";
        assert!(rpc_pair(u, c, "", "").is_ok());
        assert!(rpc_pair("", "", "http://zebra:8232", c).is_ok());
        assert!(rpc_pair(u, c, u, c).is_ok());
        assert!(rpc_pair(u, "", "", c).is_err());
        assert!(rpc_pair("", c, u, "").is_err());
        assert!(rpc_pair(u, c, "http://zebra:8232", c).is_err());
        assert!(rpc_pair(u, c, u, "/other").is_err());
        assert!(rpc_pair("http://zakura:8888", c, "", "").is_err());
        assert!(rpc_pair(u, "relative", "", "").is_err());
    }
    #[test]
    fn nu7_branch_transition() {
        let (mut chain, _, _) = fixture(NU7 - 1);
        let info = &chain.0["getblockchaininfo"];
        assert_eq!(
            info["consensus"],
            json!({"chaintip":"37a5165b","nextblock":"77190ad9"})
        );
        assert_eq!(tip(&chain).unwrap(), NU7 - 1);
        chain.0["getblockchaininfo"]["consensus"]["nextblock"] = json!("37a5165b");
        assert!(tip(&chain).is_err());
        assert_eq!(tip(&fixture(NU7).0).unwrap(), NU7);
    }
    #[test]
    fn canonical_shielded_receipt() {
        let (chain, required, txid) = fixture(NU7 + 100);
        let output=verify(&chain,&required,&txid,|note|{
            assert_eq!(*note,json!({"index":"d".repeat(22),"transaction":"05000080","txid":txid,"amount":"54","payTo":"u1fixture"}));
            Ok(true)
        }).unwrap();
        assert_eq!(
            output,
            json!({"success":true,"transaction":txid,"network":"zcash:mainnet","amount":"54","height":NU7+91,
            "blockHash":"c".repeat(64),"confirmations":10})
        );
        assert!(verify(&chain, &required, &txid, |_| Ok(false)).is_err());
        let failure = verify(&chain, &required, &txid, |_| {
            Err(err(500, "decoder leaked raw data"))
        })
        .unwrap_err();
        assert_eq!(failure.message, "Zcash note verification unavailable");
    }
    #[test]
    fn stale_wrong_chain_transparent_and_reorg_fail_closed() {
        let (chain, required, txid) = fixture(NU7 + 100);
        for (pointer, value) in [
            ("/getblockchaininfo/chain", json!("test")),
            ("/getblockchaininfo/estimatedheight", json!(NU7 + 111)),
            ("/getblockheader/time", json!(1)),
            ("/getrawtransaction/in_active_chain", json!(false)),
            ("/getrawtransaction/height", json!(NU7)),
            ("/getrawtransaction/confirmations", json!(9)),
            ("/getrawtransaction/vin", json!([{}])),
            ("/getrawtransaction/vout", json!([{}])),
            ("/raw", json!("0000")),
            ("/getblock/tx", json!([txid])),
            ("/getblockhash", json!("b".repeat(64))),
        ] {
            let mut changed = Chain(chain.0.clone());
            *changed.0.pointer_mut(pointer).unwrap() = value;
            assert!(
                verify(&changed, &required, &txid, |_| Ok(true)).is_err(),
                "{pointer}"
            );
        }
    }
    #[test]
    fn local_rpc_and_canonical_amount() {
        assert!(endpoint("http://zebra:8232").is_ok());
        for s in [
            "http://remote.example",
            "https://user@example.org",
            "file:///",
            "https://host/?token=1",
        ] {
            assert!(endpoint(s).is_err())
        }
        assert!(zats("2100000000000000"));
        for s in ["+1", "0", "-1", "001", "1.00", "1e6", "2100000000000001"] {
            assert!(!zats(s))
        }
    }
}
