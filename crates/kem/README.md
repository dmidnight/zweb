# ML-KEM-768 for factory handoffs

The [Bun API](../../packages/kem/index.ts) uses a locked Rust build of ML-KEM-768. Generate each private seed with `crypto.getRandomValues(new Uint8Array(64))` and keep it separate from signing keys. Authenticate each recipient’s 1,184-byte public key before use. The wrapper validates the modulus, supplies 32 fresh random bytes per encapsulation and erases the WebAssembly instance memory after each call.

Transmit the 1,088-byte ciphertext. Keep the 32-byte shared secret private, bind the derived encryption key to the handoff context, and erase the shared secret after derivation. Decapsulation of modified ciphertexts can return a different secret without an error. Verify the sender signature and authenticated encryption tag before releasing plaintext.

## Rebuild and verify

From the repository root, use Rust 1.96.0 with the `wasm32-unknown-unknown` target and `wasm-bindgen-cli` 0.2.130. Set `WASM_BINDGEN` to the executable if needed. Omit `--check` to regenerate the two checked-in bindings.

```sh
cargo +1.96.0 test --locked --manifest-path crates/kem/Cargo.toml
bun --no-env-file scripts/kem.ts --check
bun --no-env-file test packages/kem/index.test.ts
```

## Conformance checks

The [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) tests use the same ML-KEM-768 implementation as the [record encryption code](../authority/src/storage.rs). All test inputs are public. Never use them to encrypt real data.

The [fixture](tests/acvp.json) contains a subset of the NIST ACVP Server vectors at revision `c719d09ba78c58c8a2083f0967c23fafb2e088bc`. Both source files are named `internalProjection.json`. Hex values in the fixture come from their named test cases.

- [Key generation](https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json) uses test case 26. Concatenate d and z as the 64-byte seed. Compare SHA-256 of the raw encapsulation key with ekSHA256. Source SHA-256 is `1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713`.
- [Encapsulation and decapsulation](https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json) uses case 26 for encapsulation with fixed test randomness, cases 86 and 87 for valid and modified ciphertexts, and case 136 for modulus validation. Compare SHA-256 of the raw encapsulation with cSHA256 and the complete shared secrets with k. Source SHA-256 is `42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055`.

The hashes make expected outputs smaller in this fixture. These tests do not confer module certification.
