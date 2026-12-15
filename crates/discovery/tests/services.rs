// Exercise the public wallet directory over real TCP swarms. Only the router's
// address crosses the bootstrap boundary. No application sessions are used.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ml_dsa::{MlDsa65, Seed, Signature, Signer, SigningKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tempfile::TempDir;
use tokio::time::{sleep, timeout};
use zweb_authority::canonical;
use zweb_discovery::{Config, Handle, start_with};

const WAIT: Duration = Duration::from_secs(36);
const POLL: Duration = Duration::from_millis(350);
const TEST_CONTROLLER: [u8; 32] = [41; 32];
const SUCCESSOR: [u8; 32] = [42; 32];

// Sign directly to keep the fixture independent of the discovery codec.
fn publication(
    bundle: &Value,
    controller: &[u8; 32],
    host: &str,
    previous: Option<&Value>,
) -> Value {
    let head = web5_identity::verify(bundle).unwrap()["head"].clone();
    let prior = previous.map(|p| {
        let wire = canonical(&p["descriptor"]).unwrap();
        format!("sha256:{:x}", Sha256::digest(wire))
    });
    let version = previous.map_or(1, |p| {
        p["descriptor"]["body"]["version"].as_u64().unwrap() + 1
    });
    let expiry = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
        + 600_000;
    let body = json!({
        "profile":"zweb.wallet.services/1", "did":bundle["did"], "head":head,
        "version":version, "previous":prior, "expires":expiry,
        "services":[{"origin":format!("https://{host}.example.org"),
                     "pin":format!("sha256:{:x}", Sha256::digest(host))}]
    });
    let key = SigningKey::<MlDsa65>::from_seed(&Seed::from(*controller));
    let signature: Signature<MlDsa65> = key.try_sign(&canonical(&body).unwrap()).unwrap();
    json!({"bundle":bundle,"descriptor":{"body":body,"signature":B64.encode(signature.encode())}})
}

async fn peer(root: &TempDir, name: &str, bootstrap: Option<&str>, replicate: bool) -> Handle {
    let cfg = Config {
        listen: vec!["/ip4/127.0.0.1/tcp/0".into()],
        mode: "server".into(),
        bootstrap: bootstrap.into_iter().map(str::to_owned).collect(),
        replicate,
        ..Config::default()
    };
    let peer = start_with(root.path().join(name), cfg).await.unwrap();
    timeout(WAIT, async {
        loop {
            let status = peer.status().await;
            if status["addresses"][0].is_string()
                && (bootstrap.is_none() || status["connections"].as_u64().unwrap_or(0) > 0)
            {
                return;
            }
            sleep(POLL).await;
        }
    })
    .await
    .expect("listener or bootstrap unavailable");
    peer
}

async fn stop(peer: Handle) {
    let addr = peer.status().await["addresses"][0]
        .as_str()
        .unwrap()
        .to_owned();
    let port: u16 = addr.split('/').nth(4).unwrap().parse().unwrap();
    drop(peer);
    timeout(WAIT, async {
        while tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
        {
            sleep(POLL).await;
        }
    })
    .await
    .expect("directory publisher still listening");
}

async fn expect(peer: &Handle, did: &str, expected: Result<&Value, &str>) {
    let mut last = String::new();
    timeout(WAIT, async {
        loop {
            match peer.resolve_services(did.to_owned()).await {
                Ok(v) if expected == Ok(&v) => return,
                Ok(v) => {
                    last = format!("publication version {}", v["descriptor"]["body"]["version"])
                }
                Err(e) if expected == Err(e.as_str()) => return,
                Err(e) => last = e,
            }
            sleep(POLL).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("directory lookup did not converge, last result {last}"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn resolve_update_survive_publisher_loss_and_reject_a_signed_fork() {
    let root = TempDir::new().unwrap();
    let router = peer(&root, "router", None, false).await;
    let address = router.status().await["addresses"][0]
        .as_str()
        .unwrap()
        .to_owned();
    let seed = Some(address.as_str());
    let publisher = peer(&root, "publisher", seed, false).await;
    let bundle = web5_identity::create(
        &TEST_CONTROLLER,
        &web5_identity::public(&SUCCESSOR).unwrap(),
    )
    .unwrap();
    let did = bundle["did"].as_str().unwrap();
    let initial = publication(&bundle, &TEST_CONTROLLER, "first", None);
    let replacement = publication(&bundle, &TEST_CONTROLLER, "second", Some(&initial));
    let mut tampered = initial.clone();
    tampered["descriptor"]["body"]["services"][0]["origin"] = json!("https://other.example.org");
    assert!(publisher.sync_services(vec![tampered]).await.is_err());
    let mut leaked = initial.clone();
    leaked["devices"] = json!([]);
    assert!(publisher.sync_services(vec![leaked]).await.is_err());
    assert_eq!(publisher.status().await["serviceRoutes"], 0);

    publisher
        .sync_services(vec![initial.clone()])
        .await
        .unwrap();
    let replica = peer(&root, "replica", seed, true).await;
    expect(&replica, did, Ok(&initial)).await;
    publisher
        .sync_services(vec![replacement.clone()])
        .await
        .unwrap();
    expect(&replica, did, Ok(&replacement)).await;
    assert!(publisher.sync_services(vec![initial]).await.is_err());

    // A controller rotation starts a new sequence at version one. The old
    // key cannot sign for that head or restore an older signed publication.
    let rotated = web5_identity::rotate(
        &bundle,
        &SUCCESSOR,
        &web5_identity::public(&[43; 32]).unwrap(),
    )
    .unwrap();
    let forged = publication(&rotated, &TEST_CONTROLLER, "forged", None);
    assert!(publisher.sync_services(vec![forged]).await.is_err());
    let current = publication(&rotated, &SUCCESSOR, "current", None);
    publisher
        .sync_services(vec![current.clone()])
        .await
        .unwrap();
    expect(&replica, did, Ok(&current)).await;
    assert_eq!(replica.status().await["serviceReplicas"], 1);
    assert!(publisher.sync_services(vec![replacement]).await.is_err());
    stop(publisher).await;

    // Neither the router nor this new reader has ever requested the DID.
    // Resolve from an independent replica without knowing its address.
    let reader = peer(&root, "cold", seed, false).await;
    expect(&reader, did, Ok(&current)).await;
    assert_eq!(reader.status().await["serviceRoutes"], 0);
    let fork = peer(&root, "fork", seed, false).await;
    let conflicting = publication(&rotated, &SUCCESSOR, "fork", None);
    fork.sync_services(vec![conflicting]).await.unwrap();
    expect(&replica, did, Err("conflicted")).await;
    assert_eq!(replica.status().await["serviceRoutes"], 0);

    // A disappearing fork must not erase the replica's conflict evidence.
    stop(fork).await;
    stop(replica).await;
    let restarted = peer(&root, "replica", seed, true).await;
    expect(&restarted, did, Err("conflicted")).await;
    assert_eq!(restarted.status().await["serviceRoutes"], 0);
}
