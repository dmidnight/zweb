# Independent operator discovery drill

Use a controlled public [solo DID](wallet-identity.md) beginning with `did:zweb:solo:I` and two sets of separately approved seed operators. Obtain each expected head directly from the controller over an authenticated channel. Perform the drill from a clean host with a reviewed verifier. Retain all inputs and results privately. Discovery shares the requested DID and network metadata with peers. The DHT can discover additional peers beyond the supplied bootstrap addresses. Use an isolated approved network with enforced egress policy if participation is restricted. A named overlay alone provides no isolation.

The tool only resolves public records. It never changes a publication, rotates a key, shuts down a service, or signs an approval. Each route uses an independent scratch directory and a fresh Rust client. Build from the release checkout with the locked dependencies already available.

```sh
cargo +1.96.0 build --offline --locked --release --manifest-path crates/discovery/Cargo.toml --example verify_peer
```

Prepare a JSON plan in a protected directory outside the repository. Replace all placeholders with authorized values. Include the leading `I` in both 44-character digest values. Supply two to eight distinct seed peer identities. Use IP TCP or IP UDP with quic-v1. Do not accept a plan from an untrusted respondent.

```json
{
  "overlay":"main",
  "did":"did:zweb:solo:<inception digest>",
  "head":"<exact current digest>",
  "seeds":[
    "/ip4/192.0.2.1/tcp/4001/p2p/<peer A>",
    "/ip4/192.0.2.2/udp/4001/quic-v1/p2p/<peer B>"
  ]
}
```

Set FIELD to that directory. Run the baseline and retain its printed sha256 digest through a separate authenticated channel.

```sh
bun --no-env-file scripts/field-network.ts baseline "$FIELD/first.json" "$FIELD/baseline.json"
```

Coordinate a normal authorized rotation and verify the new head with the controller. Obtain the updated public `zweb.solo/1` history export. Allow replicas to converge. Have the responsible operators isolate the original publisher and first bootstrap set for the agreed maintenance window. Retain their signed outage timeline as outage.evidence. Verify those signatures separately. Prepare second.json with the same DID and overlay, new head, and disjoint replacement seed identities. Set BASELINE_PIN to the previously retained digest including its sha256 prefix.

```sh
bun --no-env-file scripts/field-network.ts rotated "$FIELD/second.json" "$FIELD/rotated.json" \
  "$FIELD/baseline.json" "$BASELINE_PIN" "$FIELD/history.json" "$FIELD/outage.evidence"
```

Restore normal routing through the operators' maintenance procedure even if a check fails. The client verifies ML-DSA-65 signatures and succession including the original head offline. Only the DID, overlay, head pin and seed addresses go to the Rust verifier. The public history never seeds its cache. A positive result requires an exact head response through each new route. Output files are exclusive and private. Retain the verifier binary digest and recorded evidence hashes for independent comparison.

The outage file is hash-bound only. A reviewer must establish actual unavailability, separate operator control, the observation timeline, release provenance and the source of the pins. Matching responses may share a single replica. Neither persistence nor global freshness follows. Include these records alongside the [DWN migration](dwn-replication.md) and [custody failure](independent-custody.md) exercises in the [independence review](production-readiness.md). Keep sensitive material out of CI.
