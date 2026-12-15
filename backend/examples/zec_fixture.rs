//! Isolated wire fixture for browser integration tests. No wallet keys, outbound
//! connections, transaction construction or backend test hooks.
use axum::{extract::State, http::HeaderMap, routing::post, Json, Router};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value as V};
use std::{
    io::Write,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UnixListener},
};
use zcash_address::unified::{Address, Encoding, Receiver, Revision, Uitem};
use zcash_protocol::consensus::NetworkType;

const RECEIVER:&str="u1ddnjsdcpm36r6aq79n3s68shjweksnmwtdltrh046s8m6xcws9ygyawalxx8n6hg6vegk0wh8zjnafxgh6msppjsljvyt0ynece3lvm0";
const SECOND:&str="u1p09xfn8mkr59jkwv0newkt84fhl65yfun53sa0jwdjq25f9dfl3r08fxtpf8np0cvsmnukzknmt398yr7lm77lk2sq3lfg8wp5852c2x";
const HEIGHT: i64 = 3544000;
const RAW: &str = "05000080";
#[derive(Clone)]
struct Wire {
    cookie: String,
    quoted: Arc<AtomicUsize>,
}
async fn rpc(State(wire): State<Wire>, headers: HeaderMap, Json(req): Json<V>) -> Json<V> {
    if headers.get("authorization").and_then(|h| h.to_str().ok()) != Some(&wire.cookie) {
        return Json(V::Null);
    }
    let params = &req["params"];
    let count = wire.quoted.load(Ordering::SeqCst);
    // Simulate a mined outgoing rollover only after the test exported it.
    let mined = count == 2 && std::path::Path::new("sweep.confirmed").is_file();
    let h = HEIGHT + 10 * count as i64 + if mined { 10 } else { 0 };
    let sweep = mined
        && (params[0] == "bc".repeat(32)
            || params[0] == "cc".repeat(32)
            || params[0] == HEIGHT + 21);
    let second = count > 1
        && (params[0] == "bb".repeat(32)
            || params[0] == "cb".repeat(32)
            || params[0] == HEIGHT + 11);
    let tx = if sweep {
        "bc"
    } else if second {
        "bb"
    } else {
        "ba"
    }
    .repeat(32);
    let block = if sweep {
        "cc"
    } else if second {
        "cb"
    } else {
        "ca"
    }
    .repeat(32);
    let height = HEIGHT
        + if sweep {
            21
        } else if second {
            11
        } else {
            1
        };
    let depth = h - height + 1;
    let tip = "aa".repeat(32);
    let result = match req["method"].as_str().unwrap_or("") {
        "getblockchaininfo" => json!({"chain":"main","blocks":h,"headers":h,"estimatedheight":h,
            "bestblockhash":tip,"consensus":{"chaintip":"77190ad9","nextblock":"77190ad9"}}),
        "getblockheader" if params[0] == tip => {
            json!({"hash":tip,"height":h,"time":time::OffsetDateTime::now_utc().unix_timestamp(),"confirmations":1})
        }
        "getrawtransaction" if params == &json!([tx, 1]) => {
            json!({"txid":tx,"height":height,"blockhash":block,"confirmations":depth,"vin":[],"vout":[],"hex":RAW})
        }
        "getrawtransaction" if params == &json!([tx, 0]) => json!(RAW),
        "getblock" if params[0] == block => {
            json!({"hash":block,"height":height,"confirmations":depth,"tx":[tip,tx]})
        }
        "getblockhash" if params[0] == height => json!(block),
        _ => V::Null,
    };
    Json(json!({"jsonrpc":"2.0","id":req["id"],"result":result}))
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let addr = TcpListener::bind("127.0.0.1:0").await?;
    let socket = UnixListener::bind("orchard.sock")?;
    let token = format!("__cookie__:{}", STANDARD.encode(rand::random::<[u8; 32]>()));
    std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open("rpc.cookie")?
        .write_all(token.as_bytes())?;
    let quoted = Arc::new(AtomicUsize::new(0));
    let wire = Wire {
        cookie: format!("Basic {}", STANDARD.encode(token)),
        quoted: quoted.clone(),
    };
    tokio::spawn(async move {
        let mut indices = Vec::new();
        while let Ok((mut stream, _)) = socket.accept().await {
            let Ok(size) = stream.read_u32().await else {
                continue;
            };
            if size > 4096 {
                continue;
            }
            let mut bytes = vec![0; size as usize];
            if stream.read_exact(&mut bytes).await.is_err() {
                continue;
            }
            let Ok(v) = serde_json::from_slice::<V>(&bytes) else {
                continue;
            };
            // Scope each synthetic receiver to the requested merchant and index.
            // A capability probe must not allocate either of the fixture's two invoices.
            let scope = (&v["vault"], &v["index"]);
            let mut reply = match v["op"].as_str() {
                Some("address") if v["index"] == "0000000000000000000000" => {
                    // Distinct mock probe addresses per provider without accessing an IVK.
                    let mut data = [0; 43];
                    if let Some(scope) = v["vault"]
                        .as_str()
                        .and_then(|s| hex::decode(s).ok())
                        .filter(|b| b.len() == 32)
                    {
                        data[11..].copy_from_slice(&scope);
                    }
                    let probe = Address::try_from_items(
                        Revision::R0,
                        vec![Uitem::Data(Receiver::Orchard(data))],
                    )
                    .unwrap()
                    .encode(&NetworkType::Main);
                    json!({"address":probe})
                }
                Some("address") if v["index"].as_str().is_some_and(|s| s.len() == 22) => {
                    let i = indices
                        .iter()
                        .position(|(vault, index)| (vault, index) == scope)
                        .unwrap_or(indices.len());
                    if i >= 2 {
                        json!({"error":"Fixture exhausted"})
                    } else {
                        if i == indices.len() {
                            indices.push((v["vault"].clone(), v["index"].clone()));
                        }
                        quoted.store(indices.len(), Ordering::SeqCst);
                        json!({"address":if i==0 { RECEIVER } else { SECOND }})
                    }
                }
                Some("verify") if v["transaction"] == RAW && v["amount"] == "10000" => {
                    let i = usize::from(v["txid"] == "bb".repeat(32));
                    let valid = (i == 1 || v["txid"] == "ba".repeat(32))
                        && indices
                            .get(i)
                            .is_some_and(|(vault, index)| (vault, index) == scope);
                    json!({"verified":valid,"address":if i==0 {RECEIVER} else {SECOND}})
                }
                _ => json!({"verified":false}),
            };
            if let Some(vault) = v.get("vault") {
                reply["vault"] = vault.clone();
            }
            let reply = reply.to_string();
            if stream.write_u32(reply.len() as u32).await.is_ok() {
                let _ = stream.write_all(reply.as_bytes()).await;
            }
        }
    });
    println!("http://{}", addr.local_addr()?);
    std::io::stdout().flush()?;
    axum::serve(addr, Router::new().route("/", post(rpc)).with_state(wire)).await
}
