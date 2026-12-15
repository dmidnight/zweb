# Zweb authority signatures

Zweb uses [ML-DSA-65](https://csrc.nist.gov/pubs/fips/204/final) to sign authority intents. Each proof contains one signature by a single holder. The [authority crate](../authority/src/lib.rs) counts distinct authorized holders for quorum decisions. Implementation and protocol review are still required.

## Exact bytes

Begin with the ASCII string `zweb.ml-dsa-65/1` followed by one zero byte. Append the 1,952-byte public key. Append purpose, context and body in order, each prefixed with its length as a four-byte big-endian unsigned integer.

- Purpose matches `[a-z][a-z0-9.-]{0,63}`. The consumer must enforce its own allowed operations.
- Context contains 1–4,096 bytes. Signed intents use `zweb.intent/2` as the context.
- Body contains 1–1,048,576 bytes. For an intent, use the exact canonical JSON from the authority crate, including the profile, audience, network, epoch, operation, challenge, validity interval and operation-specific fields.

Sign this transcript using pure ML-DSA-65 with an empty ML-DSA context. The Rust signer uses deterministic signing. Verification accepts exactly 3,309 signature bytes and the independently authenticated public key. Unsupported intent versions, altered application domains and extra key or signature bytes fail verification.

## Key custody

Generate an independent, uniformly random 32-byte signing seed for each authority. Use separate encryption, recovery and witness keys. The import API rejects a zero seed and accepts a zeroizing buffer. Callers remain responsible for secure generation, input copies, storage, backups, device isolation, revocation and key retirement. See the [identity ceremony](../authority/operator.md).

## Verification

Run the conformance tests in this directory.

```sh
cargo +1.96.0 test --locked
```

From the repository root, run `bun run build:authority` followed by `bun run test:interop`. The latter requires OpenSSL 3.5 or newer with ML-DSA-65. The drill reconstructs the signed transcript independently in TypeScript and verifies both signing directions. It uses the [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html) public key encoding when exchanging public material with OpenSSL.
