# Zweb discovery

This library routes **public** key event histories and marketplace catalogs. It does not accept storage records, witness receipts or controller secrets. Run the node service to host it or embed the library in another Tokio application.

```rust,ignore
let node = zweb_discovery::start(data_dir).await?;
node.sync(public_bundles).await?;
let result = node.resolve(did, previously_verified_head).await?;
let status = node.status().await;
```

Use a dedicated writable directory per node. Preserve peer.key and the per-overlay history and peer files. Only one process may use the directory at a time. Drop all handles to request shutdown. An application must explicitly start the library. The service does so with ZWEB_NETWORK=1.

|Variable|Behavior|
|---|---|
|ZWEB_LISTEN|Comma-separated TCP or QUIC multiaddresses. Defaults to ephemeral loopback TCP and QUIC.|
|ZWEB_BOOTSTRAP|Up to 64 comma-separated IP multiaddresses ending in /p2p/PEER_ID. Persisted addresses of peers introduced by Identify also seed startup.|
|ZWEB_OVERLAY|Protocol namespace, default main. This value provides no membership authentication or secrecy.|
|ZWEB_MODE|auto starts as client and follows libp2p confirmed external addresses. client never serves histories. server serves regardless of reachability and advertises listen addresses unless overridden.|
|ZWEB_EXTERNAL|Comma-separated externally accessible multiaddresses, without peer suffix. These are manual confirmations. Check NAT mappings and firewall independently.|
|ZWEB_MDNS|1 enables LAN peer discovery.|
|ZWEB_REPLICATE|1 enables durable replication and serving of successfully resolved public histories when in server mode.|
|ZWEB_MAX_REPLICAS|Default 256 cached identifiers, maximum 4096. Conflicting histories consume capacity. The publishing wallet controls its own publications.|
|ZWEB_REFRESH_SECS|2–86400, default 300. Refresh up to four cached identifiers per cycle in round-robin order. Provider advertisements renew separately every six hours.|
|ZWEB_UPLOAD_LIMIT|Shared history and marketplace response payload budget in bytes per minute. Default 16 MiB. Does not include protocol traffic.|

Transport uses TCP with Noise and Yamux or QUIC. libp2p uses an Ed25519 peer key for transport. It cannot authorize an identity update. Clients verify the ML-DSA-65 signature on every solo event, the inception digest, previous head and next-key commitment.

Kademlia providers advertise SHA-256 over the byte sequence zweb.discovery.v1, one zero byte and the full canonical DID. The `/zweb/{overlay}/solo/1.0.0` CBOR request-response stream exchanges a `did:zweb:solo` string and a signed `zweb.solo/1` JSON history string. Responses are bounded to 1 MiB with a maximum of 128 events. Verified replicas live in the overlay’s `solo-replicas` directory. No arbitrary record storage is offered. A lookup requests histories from up to eight distinct providers, with at most eight active lookups. Budget for fewer providers on cold startup or under partition. Results include the number of valid matching replies, the best verified compatible bundle and its head. Zero replies with a verified local copy can still succeed. Global freshness always remains unknown.

The network may learn a peer's IP addresses and the requested DID. Untrusted peers can censor answers, exhaust availability budgets or supply an older valid chain. Pin known heads and use independent checkpoints before relying on freshness. A conflict stops resolution. With replication enabled and capacity available, competing histories survive restart as evidence. Resolve conflicts offline before replacing any quarantine file. Withdrawal only stops service by the local publishing node. Independent replicas may retain data indefinitely.

## Marketplace discovery

Use `node.sync_offers(public_signed_offers).await?` to replace the local public catalog. Only serving nodes advertise topics and respond to peers. To withdraw every local listing pass an empty vector. The application must repopulate the catalog after restarting. Listing contents never enter the solo identity cache or background replication queue.

A search calls `node.offers("EmailReceipt").await?` or `node.offers("").await?` to browse. Each credentialType is a case-sensitive ASCII token of 1–96 letters, digits, dots, underscores, hyphens or colons. The Kademlia provider key is SHA-256 of the UTF-8 bytes of `zweb.market.offers.v1`, one zero byte and the search token. The separate `/zweb/{overlay}/market/1.0.0` CBOR request-response stream carries that token as a string and returns a JSON array encoded as a string. Searches can reveal interest in a credential type. Never put personal details, payment secrets, challenges or private applications in a query or a public offer.

Each local catalog accepts up to 256 objects of at most 16 KiB each. Each response rotates through up to 64 matching offers within 64 KiB. One lookup includes one local page and queries up to eight remote providers. This is best-effort discovery. An empty result cannot establish that no issuer exists. Providers can censor results, replay stale data or return duplicates. Discovery only checks bounds and type matching. The consuming verifier must check the signed content, publisher authority, payment policy, expiration and revocation, deduplicate offers and enforce its own issuer trust requirements before use. Never automatically fetch or pay a URL supplied by a peer.

## Operator drill for an exact published head

Obtain a public `did:zweb:solo` and its exact current event digest from a separately authenticated controller or witness. Arrange at least two distinct bootstrap peers on the same overlay and ensure their operators agree to the drill. Seed addresses use IP literals with TCP or QUIC and a terminal `/p2p/PEER_ID`. Supply two to eight addresses. Never provide private histories or recovery material. Requests expose the DID and client network address. The output includes the public DID, digest, overlay, bootstrap peer IDs and counts, so keep the record private if those associations are sensitive.

```sh
cargo +1.96.0 run --locked --manifest-path crates/discovery/Cargo.toml \
  --example verify_peer -- "$OVERLAY" "$DID" "$EXACT_HEAD" "$SEED_A" "$SEED_B"
```

Each route gets a new temporary peer key, empty storage, one seed, no mDNS and no replication. The tool ignores wallet configuration and saved peer lists. It verifies the returned chain locally and requires a remote answer for the exact head. A newer valid extension also fails this snapshot test. Confirm any rotation separately before changing the pin. An unavailable route retries within a 30-second bound. A timeout, conflict, pin mismatch or duplicate seed identity exits nonzero. Successful JSON reports `matchingReplies` per route.

Run once while the publisher is available. Have operators retain the verified history on their own serving replicas. Repeat after withdrawing the original publisher from the network and restarting those replicas. Rotate the test identity, publish and repeat against the new independently checked digest. If a seed goes offline, repeat with two remaining seeds. Record operator, host, times and outage evidence separately. Distinct seed routes can lead to the same answering provider. This check alone cannot establish independent administration, global freshness or continuing availability.

The isolated loopback test requires no external peers.

```sh
cargo +1.96.0 test --locked --offline --manifest-path crates/discovery/Cargo.toml --example verify_peer
```
