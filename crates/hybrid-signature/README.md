# Hybrid authority signature candidate

This reference crate supplies the experimental [authority candidate](../authority/operator.md). It does not automatically enroll a wallet, change KERI events, migrate credentials or establish a validated cryptographic module. No production keys or network service are required.

## Exact bytes

Use the ASCII domain `zweb.hybrid.ed25519.ml-dsa-65/1` followed by one zero byte. Append the 32-byte Ed25519 public key and the 1,952-byte ML-DSA-65 encoded verifying key in that order. Then append each of purpose, context and body as a four-byte unsigned big-endian byte count followed by those exact bytes.

- Purpose matches `[a-z][a-z0-9.-]{0,63}`. Callers must check their operation allowlist.
- Context is 1 to 4,096 bytes. Its higher-level profile must bind the authority, network, key epoch, audience, replay protection and applicable policy. This library never infers those values.
- Body is 1 to 1,048,576 bytes. Callers supply the canonical bytes for their specific protocol. Never reinterpret a previous signed object as a new operation.

Pure Ed25519 and deterministic pure ML-DSA-65 with an empty ML-DSA context both sign that same complete transcript. Concatenate 64 bytes of Ed25519 signature and 3,309 bytes of ML-DSA-65 signature. The verifier requires an externally authenticated public pair, exact lengths, strict Ed25519 verification and successful ML-DSA-65 verification. It rejects partial results. Any change to algorithms, encoding or proof semantics needs a different profile and domain with an authenticated migration.

## Custody and checks

The caller provisions two independent uniformly random 32-byte seeds and protects each through storage, recovery and retirement. Use owned zeroizing buffers. The library rejects equal or all-zero seeds. It cannot test entropy, enforce hardware isolation, clear caller copies, guarantee register erasure or prevent rollback. The signer imports both secrets into one process. A compromise of that signer can affect both parts.

Run `cargo +1.96.0 test --locked`. Fixed repeated-byte seeds exist only in tests. Before adoption require independent cryptographic review of the composition, published cross-implementation vectors, reviewed key custody, rotation and recovery, and deployment-specific side-channel and resource tests.
