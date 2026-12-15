# Node and workspace operations

These probes concern the optional server processes. The [local wallet](did-wallet.md) can create and unlock a DID without any of these endpoints. Keep a separately installed client available if the server also serves the static files.

## Service readiness

Check `GET /api/health` for HTTP liveness and `GET /api/ready` for the ability to read the encrypted node database and contact the configured custody service and witness. A probe times out after two seconds. Concurrent probes share one result for up to three seconds. Unconfigured services are skipped. Readiness is separate from per-realm rollback checks and external payment availability.

Review [passkey client addressing](../apps/api/PROXY.md) before putting the node behind a reverse proxy. Leave `WEB5_TRUSTED_PROXY_IP` unset unless a dedicated proxy overwrites the client address.

## Release evidence

Use a clean, reviewed checkout with Bun 1.4.5, Rust 1.96.0, Z3 and Docker Compose. Install locked dependencies and browsers, then qualify the release.

```sh
bun install --frozen-lockfile
bunx --bun playwright install chromium webkit
bun run check:release --release
```

The default `bun run check:release` uses debug executables for local qualification. Both commands build the browser console, run strict TypeScript checks, run locked Cargo tests and builds in backend, audit and Orchard, and exercise the application through the browser and Compose. The release flag additionally builds optimized binaries and generates evidence. Qualification stops on failure. Inspect `.local/qualification/report.json` for elapsed times, status, dependency digests and log commitments. Keep the private logs out of uploaded artifacts. Use an isolated Docker host for release tests.

Release qualification builds the wallet image, compares its embedded runtime and assets, tests the isolated Zakura connection and records a digest of the exact inputs, artifacts and image. The snapshot leaves signed releases untouched. Preserve the entire private qualification directory and the build workspace. Deploy this image using `--no-build` before comparing the installation. A rebuild that changes the image requires requalification. Use a fresh release directory for each signed candidate.

```sh
image=$(docker inspect --format '{{.Image}}' "$(docker compose ps -q web)")
bun run check:deployment
bun run attest build "$image"
```

The default destination is `.local/release`. Set `WEB5_RELEASE_DIR` to choose a separate directory. The manifest includes the Git revision, dirty flag, tool versions, input hashes, browser assets, release binary digests, inventory hash, report hash and qualified image ID. The image ID comes from the caller. Compare it independently with the deployed image. Native binaries describe the build host and may differ from container binaries. The CycloneDX inventory records dependency checksums from the Bun and Rust lockfiles, including development and platform-specific dependencies. Inventory the base operating system separately.

An isolated release operator signs with ML-DSA-65. Before running the attestation command, set `WEB5_RELEASE_SIGNING_KEY_FILE` to the absolute path of an owner-only private PEM file on the offline machine, outside the checkout. The signing command needs OpenSSL 3.5 or later on the trusted PATH and a key that can be opened noninteractively. It signs the exact bytes of `manifest.json` with pure ML-DSA-65 and an empty context. It checks the resulting 3,309-byte signature with the Rust verifier before writing `manifest.json.sig`. Leaving the variable unset produces unsigned evidence.

Distribute the public key separately as one ML-DSA-65 [SubjectPublicKeyInfo](https://www.rfc-editor.org/rfc/rfc9881.html) in PEM format. Authenticate its SHA-256 fingerprint over the DER encoding through an independent channel. Verify a matching checkout with the pinned key.

```sh
openssl pkey -pubin -in /trusted/release.pem -outform DER | openssl dgst -sha256
bun --no-env-file scripts/attest.ts verify /trusted/release.pem
```

The verifier checks the signature and recomputes the inventory and file digests. It cannot establish source safety or verify the build worker. Reject dirty builds, unknown signers and image mismatches. Keep the approved manifest and original test records outside the application host.

CI exercises the build, browser, formal and Compose checks and saves unsigned evidence only. Never expose a release signing key to a pull request workflow. A passing workflow alone does not establish release acceptance.

## Marketplace release acceptance

The release harness checks the native age proof implementation, Rust credential issuer, in-browser WebAssembly prover, two-node catalog discovery and signed credential issuance. Verify `apps/console/public/assets/zweb_proofs_bg.wasm` and its JavaScript bindings against a reviewed, locked rebuild using the [proof build instructions](private-proofs.md). The release inventory covers the native proof executable, browser artifacts and proof dependencies. Run `bun run build:desktop && bun run test:desktop` separately on macOS. The desktop development signature establishes local bundle integrity only.

Use isolated receivers and delivery sinks for qualification. Provider onboarding, controlled live settlement, public routing, independent issuer accreditation and production release signing require separate evidence. Never point a fixture recipient, delivery adapter or test authorization at a production account.
