use std::{fs, time::Duration};
use zweb_discovery::{start_with, Config};

#[tokio::test]
async fn auto_requires_confirmation_and_redials_a_late_seed() {
    let dir = std::env::temp_dir().join(format!("zweb-auto-{}", libp2p::PeerId::random()));
    let ephemeral = "/ip4/127.0.0.1/tcp/0".to_owned();
    let default = Config {
        listen: vec![ephemeral],
        ..Config::default()
    };
    let base = dir.join("base");
    let seed = start_with(base.clone(), default.clone()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;
    let status = seed.status().await;
    assert_eq!(status["mode"], "client");
    assert_eq!(status["reachability"], "unknown");
    let full = status["addresses"][0].as_str().unwrap().to_owned();
    let listen = full.split("/p2p/").next().unwrap().to_owned();
    drop(seed);
    tokio::time::sleep(Duration::from_millis(150)).await;
    let user = start_with(
        dir.join("peer"),
        Config {
            bootstrap: vec![full],
            ..default.clone()
        },
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(user.status().await["connections"], 0);
    let back = start_with(
        base,
        Config {
            listen: vec![listen.clone()],
            external: vec![listen],
            ..default
        },
    )
    .await
    .unwrap();
    assert_eq!(back.status().await["mode"], "server");
    tokio::time::timeout(Duration::from_secs(25), async {
        while user.status().await["connections"] == 0 {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("peer did not reconnect");
    assert_eq!(user.status().await["mode"], "client");
    drop(user);
    drop(back);
    tokio::time::sleep(Duration::from_millis(100)).await;
    fs::remove_dir_all(dir).unwrap();
}
