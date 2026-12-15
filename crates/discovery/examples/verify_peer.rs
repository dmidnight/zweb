//! Opt-in, cold-client DID resolution drill. No wallet or shared peer cache.
#![forbid(unsafe_code)]
use libp2p::{multiaddr::Protocol, Multiaddr, PeerId};
use serde_json::{json, Value};
use std::{collections::HashSet, fs, path::PathBuf, time::Duration};
use tokio::time::{sleep, timeout};
use zweb_discovery::{start_with, Config};

struct Scratch(PathBuf);
impl Scratch {
    fn create() -> Result<Self, String> {
        let path = std::env::temp_dir().join(format!("zweb-check-{}", PeerId::random()));
        let mut dir = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            dir.mode(0o700);
        }
        dir.create(&path).map_err(|e| e.to_string())?;
        Ok(Self(path))
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn peer(address: &str) -> Result<PeerId, String> {
    let addr: Multiaddr = address.parse().map_err(|_| "invalid seed address")?;
    let mut parts = addr.iter();
    if !matches!(parts.next(), Some(Protocol::Ip4(_) | Protocol::Ip6(_))) {
        return Err("expected IP seed address".into());
    }
    match parts.next() {
        Some(Protocol::Tcp(1..)) => (),
        Some(Protocol::Udp(1..)) if parts.next() == Some(Protocol::QuicV1) => (),
        _ => return Err("expected TCP or QUIC seed transport".into()),
    }
    match (parts.next(), parts.next()) {
        (Some(Protocol::P2p(id)), None) => Ok(id),
        _ => Err("expected /p2p/<peer-id>".into()),
    }
}

async fn resolve(overlay: &str, did: &str, head: &str, seed: &str) -> Result<u64, String> {
    let dir = Scratch::create()?;
    let client = start_with(
        dir.0.clone(),
        Config {
            overlay: overlay.into(),
            bootstrap: vec![seed.into()],
            mode: "client".into(),
            listen: vec![],
            ..Default::default()
        },
    )
    .await?;
    loop {
        match client.resolve(did.into(), Some(head.into())).await {
            Err(e) if e == "unavailable" => sleep(Duration::from_millis(500)).await,
            Err(e) => return Err(e),
            Ok(reply) => {
                let state = web5_identity::verify(&reply["bundle"])?;
                if state["did"] != did || state["head"] != head {
                    return Err("unexpected verified identity or head".into());
                }
                return reply["headProviders"]
                    .as_u64()
                    .filter(|&n| n > 0)
                    .ok_or("missing remote response".into());
            }
        }
    }
}

async fn check(overlay: &str, did: &str, head: &str, seeds: &[String]) -> Result<Value, String> {
    let digest = |s: &str| {
        s.len() == 44
            && s.starts_with('I')
            && s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
    };
    if !did.strip_prefix("did:keri:").is_some_and(digest) || !digest(head) {
        return Err("expected a public did:keri identifier and exact KERI digest".into());
    }
    if !(2..=8).contains(&seeds.len()) {
        return Err("supply two to eight distinct seed peers".into());
    }
    let ids = seeds
        .iter()
        .map(|s| peer(s))
        .collect::<Result<Vec<_>, _>>()?;
    if ids.iter().collect::<HashSet<_>>().len() != ids.len() {
        return Err("duplicate seed identity".into());
    }
    let mut routes = Vec::new();
    for (i, seed) in seeds.iter().enumerate() {
        let replies = timeout(Duration::from_secs(30), resolve(overlay, did, head, seed))
            .await
            .map_err(|_| format!("route {} timed out", i + 1))?
            .map_err(|e| format!("route {}: {e}", i + 1))?;
        routes.push(json!({"seedPeer":ids[i].to_string(),"matchingReplies":replies}));
    }
    Ok(json!({"overlay":overlay,"did":did,"head":head,"routes":routes,"freshness":"unknown"}))
}

#[tokio::main]
async fn main() -> Result<(), String> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [overlay, did, head, seeds @ ..] = args.as_slice() else {
        return Err(
            "usage: verify_peer OVERLAY DID EXACT_HEAD SEED_A SEED_B [MORE_SEEDS...]".into(),
        );
    };
    println!("{}", check(overlay, did, head, seeds).await?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn independent_cold_clients_require_exact_head() {
        let bundle: Value =
            serde_json::from_str(include_str!("../../identity/fixtures/keripy.json")).unwrap();
        let did = bundle["did"].as_str().unwrap();
        let state = web5_identity::verify(&bundle).unwrap();
        let head = state["head"].as_str().unwrap();
        let dirs = [Scratch::create().unwrap(), Scratch::create().unwrap()];
        let mut servers = Vec::new();
        let mut seeds = Vec::new();
        for dir in &dirs {
            let server = start_with(
                dir.0.clone(),
                Config {
                    mode: "server".into(),
                    listen: vec!["/ip4/127.0.0.1/tcp/0".into()],
                    ..Default::default()
                },
            )
            .await
            .unwrap();
            server.sync(vec![bundle.clone()]).await.unwrap();
            let addr = timeout(Duration::from_secs(5), async {
                loop {
                    if let Some(a) = server.status().await["addresses"][0].as_str() {
                        break a.to_owned();
                    }
                    sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .unwrap();
            seeds.push(addr);
            servers.push(server);
        }
        assert!(
            check("main", did, head, &[seeds[0].clone(), seeds[0].clone()])
                .await
                .unwrap_err()
                .contains("duplicate")
        );
        assert_eq!(
            check("main", did, head, &seeds).await.unwrap()["routes"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        // A valid predecessor pin alone must not certify a pinned head check.
        assert!(check("main", did, &did[9..], &seeds)
            .await
            .unwrap_err()
            .contains("unexpected"));
    }
}
