// Real local TCP and QUIC swarms. Only the bootstrap address is configured on each peer.
// Never dial a public network or access the operator's persistent identity.
use serde_json::Value;
use std::{fs, path::PathBuf, time::Duration};
use tokio::time::{sleep, timeout};
use web5_identity::verify;
use zweb_discovery::{Config, Handle, start_with};

const PAUSE: Duration = Duration::from_millis(150);
const LIMIT: Duration = Duration::from_secs(36);

struct Mesh(PathBuf);
impl Mesh {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("zweb-mesh-{}", libp2p::PeerId::random()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    async fn peer(&self, name: &str, bootstrap: &str, replicate: bool) -> Handle {
        self.with_transport(name, bootstrap, replicate, "/ip4/127.0.0.1/tcp/0")
            .await
    }
    async fn with_transport(
        &self,
        name: &str,
        bootstrap: &str,
        replicate: bool,
        addr: &str,
    ) -> Handle {
        let config = Config {
            listen: vec![addr.into()],
            bootstrap: if bootstrap.is_empty() {
                vec![]
            } else {
                vec![bootstrap.into()]
            },
            mode: "server".into(),
            replicate,
            refresh_secs: 2,
            ..Default::default()
        };
        let path = self.0.join(name);
        fs::create_dir_all(&path).unwrap();
        let h = start_with(path, config).await.unwrap();
        wait_for(&h, "listener and bootstrap", |s| {
            s["addresses"].as_array().is_some_and(|a| !a.is_empty())
                && (bootstrap.is_empty() || s["connections"].as_u64().unwrap_or_default() > 0)
        })
        .await;
        h
    }
}
impl Drop for Mesh {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
async fn wait_for(h: &Handle, reason: &str, meets: impl Fn(&Value) -> bool) {
    let mut last = Value::Null;
    timeout(LIMIT, async {
        loop {
            last = h.status().await;
            if meets(&last) {
                break;
            }
            sleep(PAUSE).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{reason}: {last}"));
}
async fn address(peer: &Handle) -> String {
    peer.status().await["addresses"][0]
        .as_str()
        .unwrap()
        .to_owned()
}
async fn expect_public(peer: &Handle, expected: &Value, pin: Option<String>) {
    let did = expected["did"].as_str().unwrap();
    let mut last = String::new();
    timeout(LIMIT, async {
        loop {
            match peer.resolve(did.to_owned(), pin.clone()).await {
                Ok(answer) => {
                    let b = &answer["bundle"];
                    assert_eq!(b["did"], did);
                    let version = verify(b).unwrap()["version"].as_u64().unwrap();
                    if b == expected {
                        return;
                    }
                    last = format!("unexpected version {version}");
                }
                Err(e) => last = e.to_string(),
            }
            sleep(PAUSE).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("DID lookup did not converge: {last}"));
}
fn histories() -> (Value, Value) {
    let rotated: Value =
        serde_json::from_str(include_str!("../../identity/fixtures/solo.json")).unwrap();
    let mut initial = rotated.clone();
    initial["events"].as_array_mut().unwrap().truncate(1);
    (initial, rotated)
}
async fn stop(peer: Handle) {
    let addr = address(&peer).await;
    let port: u16 = addr.split('/').nth(4).unwrap().parse().unwrap();
    drop(peer);
    timeout(LIMIT, async {
        while tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
        {
            sleep(PAUSE).await;
        }
    })
    .await
    .expect("old peer still listening");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn resolve_rotate_and_serve_from_an_independent_replica() {
    let network = Mesh::new();
    let router = network.peer("router", "", false).await;
    let bootstrap = address(&router).await;
    let publisher = network.peer("publisher", &bootstrap, false).await;
    let (initial, rotated) = histories();
    publisher.sync(vec![initial.clone()]).await.unwrap();

    let replica = network.peer("replica", &bootstrap, true).await;
    expect_public(&replica, &initial, None).await;
    wait_for(&replica, "verified replica", |s| s["replicas"] == 1).await;
    let head = verify(&initial).unwrap()["head"]
        .as_str()
        .unwrap()
        .to_owned();
    publisher.sync(vec![rotated.clone()]).await.unwrap();
    expect_public(&replica, &rotated, Some(head.clone())).await;

    // Start a clean reader *after* taking the original publisher offline.
    // Neither this reader nor the router have ever requested this DID.
    stop(publisher).await;
    let reader = network.peer("reader", &bootstrap, false).await;
    expect_public(&reader, &rotated, Some(head)).await;
    assert_eq!(reader.status().await["replicas"], 0);
    assert_eq!(router.status().await["replicas"], 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn invalid_history_rollback_and_withdrawal_are_rejected() {
    let network = Mesh::new();
    let router = network.peer("router", "", false).await;
    let bootstrap = address(&router).await;
    let publisher = network.peer("publisher", &bootstrap, false).await;
    let reader = network.peer("reader", &bootstrap, false).await;
    let (initial, rotated) = histories();
    let did = initial["did"].as_str().unwrap().to_owned();
    for (invalid_did, invalid_pin) in [
        (did.replace(":solo:", ":other:"), None),
        (format!("{did}#fragment"), None),
        (did.clone(), Some("I".repeat(43) + "!")),
    ] {
        assert_eq!(
            reader.resolve(invalid_did, invalid_pin).await.unwrap_err(),
            "invalid identity request"
        );
    }
    let mut stripped = initial.clone();
    stripped["events"][0]["sig"] = Value::String("A".repeat(86));
    assert!(publisher.sync(vec![stripped]).await.is_err());
    let mut tampered = initial.clone();
    tampered["events"][0]["sig"] = rotated["events"][1]["sig"].clone();
    assert!(publisher.sync(vec![tampered]).await.is_err());
    assert_eq!(publisher.status().await["providing"], 0);
    assert!(
        timeout(LIMIT, reader.resolve(did.clone(), None))
            .await
            .unwrap()
            .is_err()
    );

    publisher.sync(vec![initial.clone()]).await.unwrap();
    expect_public(&reader, &initial, None).await;
    let newer = verify(&rotated).unwrap()["head"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        timeout(LIMIT, reader.resolve(did.clone(), Some(newer)))
            .await
            .unwrap()
            .unwrap_err(),
        "stale"
    );
    publisher.sync(vec![]).await.unwrap();
    wait_for(&publisher, "withdrawal", |s| s["providing"] == 0).await;
    let fresh = network.peer("fresh", &bootstrap, false).await;
    assert!(
        timeout(LIMIT, fresh.resolve(did, None))
            .await
            .unwrap()
            .is_err()
    );

    let id = publisher.status().await["peerId"].clone();
    assert!(id.is_string());
    stop(publisher).await;
    let restarted = network.peer("publisher", &bootstrap, false).await;
    assert_eq!(restarted.status().await["peerId"], id);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn conflicting_signed_providers_remain_quarantined_after_reader_restart() {
    let network = Mesh::new();
    let router = network.peer("router", "", false).await;
    let bootstrap = address(&router).await;
    let first = network.peer("first", &bootstrap, false).await;
    let (initial, rotated) = histories();
    first.sync(vec![rotated.clone()]).await.unwrap();
    let reader = network.peer("reader", &bootstrap, true).await;
    expect_public(&reader, &rotated, None).await;

    // Only the public test fixture's pre-committed seed can sign both branches.
    let next = web5_identity::public(&[4; 32]).unwrap();
    let divergent = web5_identity::rotate(&initial, &[2; 32], &next).unwrap();
    assert_ne!(divergent, rotated);
    let fork = network.peer("other", &bootstrap, false).await;
    fork.sync(vec![divergent]).await.unwrap();
    let did = initial["did"].as_str().unwrap().to_owned();
    timeout(LIMIT, async {
        loop {
            if reader.resolve(did.clone(), None).await.err().as_deref() == Some("conflicted") {
                break;
            }
            sleep(PAUSE).await;
        }
    })
    .await
    .expect("divergent provider was not detected");
    stop(fork).await;
    stop(reader).await;
    let restarted = network.peer("reader", &bootstrap, true).await;
    assert_eq!(
        restarted.resolve(did, None).await.unwrap_err(),
        "conflicted"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn restarted_reader_rediscovers_via_saved_peers_without_bootstrap() {
    let network = Mesh::new();
    let router = network.peer("router", "", false).await;
    let bootstrap = address(&router).await;
    let publisher = network.peer("publisher", &bootstrap, false).await;
    let reader = network.peer("reader", &bootstrap, false).await;
    let (initial, rotated) = histories();
    publisher.sync(vec![initial.clone()]).await.unwrap();
    expect_public(&reader, &initial, None).await;
    // Serving the event log and exchanging libp2p Identify metadata run on
    // independent streams. Wait until the publisher's address is learned.
    wait_for(&reader, "learned both peer addresses", |s| {
        s["knownPeers"] == 2
    })
    .await;
    stop(router).await;
    wait_for(
        &reader,
        "publisher connection after bootstrap shutdown",
        |s| s["connections"] == 1,
    )
    .await;
    stop(reader).await;
    publisher.sync(vec![rotated.clone()]).await.unwrap();
    let new_reader = network.peer("reader", "", false).await;
    wait_for(&new_reader, "stored peers", |s| s["connections"] == 1).await;
    expect_public(&new_reader, &rotated, None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn quic_only_lookup() {
    let network = Mesh::new();
    let addr = "/ip4/127.0.0.1/udp/0/quic-v1";
    let router = network.with_transport("router", "", false, addr).await;
    let bootstrap = address(&router).await;
    let publisher = network
        .with_transport("publisher", &bootstrap, false, addr)
        .await;
    let reader = network
        .with_transport("reader", &bootstrap, false, addr)
        .await;
    let (_, rotated) = histories();
    publisher.sync(vec![rotated.clone()]).await.unwrap();
    expect_public(&reader, &rotated, None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn typed_offer_search_via_router_and_withdrawal() {
    let network = Mesh::new();
    let router = network.peer("router", "", false).await;
    let bootstrap = address(&router).await;
    let publisher = network.peer("publisher", &bootstrap, false).await;
    let (initial, _) = histories();
    // Transport opaque proofs at ML-DSA-65 sizes. Authentication of offer
    // contents is the responsibility of the marketplace verifier.
    let email = serde_json::json!({"credentialType":"EmailReceipt","id":"a",
        "proof":{"signature":initial["events"][0]["sig"],
                 "key":verify(&initial).unwrap()["document"]["verificationMethod"][0]["publicKeyJwk"]}});
    assert!(email.to_string().len() > 7000);
    let sms = serde_json::json!({"credentialType":"SmsReceipt","id":"b"});
    publisher.sync(vec![initial.clone()]).await.unwrap();
    assert!(publisher.sync_offers(vec![initial.clone()]).await.is_err());
    publisher
        .sync_offers(vec![email.clone(), sms.clone()])
        .await
        .unwrap();
    let reader = network.peer("reader", &bootstrap, true).await;
    assert!(reader.offers("EmailReceipt?").await.is_err());
    let search = async {
        timeout(LIMIT, async {
            loop {
                let items = reader.offers("EmailReceipt").await.unwrap();
                if !items.is_empty() {
                    assert_eq!(items, vec![email.clone()]);
                    if reader.offers("").await.unwrap() == vec![email.clone(), sms.clone()] {
                        break;
                    }
                }
                sleep(PAUSE).await;
            }
        })
        .await
        .expect("market lookup did not converge");
    };
    tokio::join!(search, expect_public(&reader, &initial, None));
    assert!(reader.offers("emailreceipt").await.unwrap().is_empty());
    assert_eq!(publisher.status().await["marketTopics"], 3);
    assert_eq!(reader.status().await["marketTopics"], 0);
    publisher.sync_offers(vec![]).await.unwrap();
    assert_eq!(publisher.status().await["marketTopics"], 0);
    assert!(reader.offers("EmailReceipt").await.unwrap().is_empty());
    assert!(reader.offers("").await.unwrap().is_empty());
    assert_eq!(publisher.status().await["providing"], 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn rotated_history_survives_publisher_router_and_replica_restart() {
    let mesh = Mesh::new();
    let router = mesh.peer("seed", "", false).await;
    let bootstrap = address(&router).await;
    let publisher = mesh.peer("origin", &bootstrap, false).await;
    let (initial, rotated) = histories();
    let did = initial["did"].as_str().unwrap().to_owned();
    let new_head = verify(&rotated).unwrap()["head"]
        .as_str()
        .unwrap()
        .to_owned();
    publisher.sync(vec![initial.clone()]).await.unwrap();
    let replica = mesh.peer("replica", &bootstrap, true).await;
    let replica_id = replica.status().await["peerId"].clone();
    expect_public(&replica, &initial, None).await;
    publisher.sync(vec![rotated.clone()]).await.unwrap();

    // No explicit lookup may drive this update. Verify the background refresh
    // made the rotation durable before taking away both original routes.
    let files = mesh.0.join("replica/history-main/solo-replicas");
    timeout(LIMIT, async {
        loop {
            let persisted = fs::read_dir(&files)
                .unwrap()
                .flatten()
                .map(|e| e.path())
                .find(|p| p.extension().is_some_and(|e| e == "json"))
                .and_then(|p| fs::read(p).ok())
                .and_then(|data| serde_json::from_slice::<Vec<Value>>(&data).ok());
            if persisted.as_deref() == Some(std::slice::from_ref(&rotated)) {
                break;
            }
            sleep(PAUSE).await;
        }
    })
    .await
    .expect("automatic rotation refresh");
    stop(publisher).await;
    stop(router).await;
    stop(replica).await;

    let restored = mesh.peer("replica", "", true).await;
    let status = restored.status().await;
    assert_eq!(status["peerId"], replica_id);
    assert_eq!(status["replicas"], 1);
    let relay = mesh
        .peer("new-router", &address(&restored).await, false)
        .await;
    let reader = mesh
        .peer("empty-reader", &address(&relay).await, false)
        .await;
    expect_public(&reader, &rotated, None).await;
    let result = reader.resolve(did, Some(new_head)).await.unwrap();
    assert_eq!(result["bundle"], rotated);
    assert_eq!(result["providers"], 1);
    assert_eq!(result["headProviders"], 1);
    assert_eq!(result["freshness"], "unknown");
    assert_eq!(relay.status().await["replicas"], 0);
    assert_eq!(reader.status().await["replicas"], 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn distinguishes_current_providers_from_stale_peers_and_cache() {
    let mesh = Mesh::new();
    let router = mesh.peer("router", "", false).await;
    let seed = address(&router).await;
    let (initial, rotated) = histories();
    let did = initial["did"].as_str().unwrap().to_owned();
    let old = mesh.peer("stale", &seed, false).await;
    let current = mesh.peer("current", &seed, false).await;
    old.sync(vec![initial]).await.unwrap();
    current.sync(vec![rotated.clone()]).await.unwrap();
    let reader = mesh.peer("reader", &seed, true).await;
    timeout(LIMIT, async {
        loop {
            if let Ok(reply) = reader.resolve(did.clone(), None).await {
                if reply["providers"] == 2 {
                    assert_eq!(reply["headProviders"], 1);
                    assert_eq!(reply["bundle"], rotated);
                    break;
                }
            }
            sleep(PAUSE).await;
        }
    })
    .await
    .expect("both provider replies");
    stop(current).await;
    let reply = reader.resolve(did.clone(), None).await.unwrap();
    assert_eq!(reply["bundle"], rotated);
    assert_eq!(reply["providers"], 1);
    assert_eq!(reply["headProviders"], 0);
    stop(old).await;
    let reply = reader.resolve(did, None).await.unwrap();
    assert_eq!(reply["bundle"], rotated);
    assert_eq!(reply["providers"], 0);
    assert_eq!(reply["headProviders"], 0);
}
