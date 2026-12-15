# Wallet device signing

The wallet uses pure ML-DSA-65 for per-device signatures. The signing function takes a dedicated 32-byte random seed and a 1 to 1,048,576 byte transcript. The caller encodes the domain, origin, challenge and operation before signing. No prehash or additional context is inserted by the worker. The raw public key occupies 1,952 bytes and the raw signature occupies 3,309 bytes.

Each operation sends a separate seed copy to a same-origin worker. Rust takes ownership of the transferred material and clears its signing key and seed on drop. The worker clears the input copies and WebAssembly linear memory before returning its result. The caller must clear its own seed after the last operation. A browser cannot guarantee that the runtime never copied a value elsewhere. Use a trusted wallet build and origin. A compromised page can replace its own worker or access decrypted material.

The shared Rust primitive also serves the synchronous `packages/pq` API for signed service records up to 32 MiB. The wallet worker interface retains its 1 MiB ceremony limit. Bun embeds the same checked-in WASM bytes in synchronous browser bundles. Synchronous users share one module instance. The worker's whole-memory wipe applies only to isolated wallet operations.

## Build and test

Use Rust 1.96.0, wasm-bindgen 0.2.130 and Bun. Run from the repository root. The browser exercise requires installed Playwright Chromium and WebKit browsers, a loopback listener and OpenSSL 3.5+ with ML-DSA enabled.

```sh
rustup target add --toolchain 1.96.0 wasm32-unknown-unknown
cargo +1.96.0 install --locked --version '=0.2.130' wasm-bindgen-cli
cargo +1.96.0 test --locked --manifest-path crates/device-signature/Cargo.toml
bun --no-env-file scripts/device-signature.ts --check
bun --no-env-file crates/device-signature/browser.ts
```

The check reconstructs all three worker assets under a temporary directory and compares their bytes with the checked-in files. Omit `--check` only to regenerate the assets after reviewing a change. Set `WASM_BINDGEN` to an absolute executable path when using a private toolchain directory.
