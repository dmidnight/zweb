# Wallet service operations

## Readiness and metrics

Check `GET /api/health` for HTTP liveness and `GET /api/ready` for the ability to read the encrypted wallet database and contact the configured custody service and witness. A probe times out after two seconds. Concurrent probes share one result for up to three seconds. Unconfigured services are skipped. Readiness is separate from per-realm rollback checks and external payment availability.

Review [passkey client addressing](../apps/api/PROXY.md) before putting the wallet behind a reverse proxy. Leave `WEB5_TRUSTED_PROXY_IP` unset unless a dedicated proxy overwrites the client address.

Keep the metrics route off the public proxy. Set `WEB5_METRICS_TOKEN` to a random 32–256 character value containing letters, digits, dot, underscore, hyphen or tilde. A missing or invalid token disables the endpoint. Restart the API after rotation. A private Prometheus collector can read the matching value from a mounted secret.

```yaml
scrape_configs:
  - job_name: wallet
    metrics_path: /metrics
    scrape_interval: 15s
    authorization:
      type: Bearer
      credentials_file: /run/secrets/web5_metrics
    static_configs:
      - targets: ['localhost:4180']
```

Use private TLS for a remote collector. The counters and histogram aggregate across all users and reset on process restart. They include HTTP traffic without paths or request bodies. Metrics and readiness calls do not count toward the totals. Process RSS and uptime are also exposed.

| Example alert | Owner and response |
| --- | --- |
| `up{job="wallet"} == 0` for 1 minute | Platform operator checks service liveness and collector credentials. |
| `web5_ready == 0` for 1 minute | Platform operator checks PostgreSQL, key storage and witness health. Keep traffic fenced. Never clear a checkpoint to silence an alert. |
| `rate(web5_http_responses_total{class="5xx"}[5m]) > 0` for 5 minutes | Service operator checks failed dependencies, rollout changes and transaction outcomes before retrying external effects. |
| `histogram_quantile(0.95, sum by (le) (rate(web5_http_duration_seconds_bucket[5m]))) > 2` for 5 minutes | Platform operator inspects contention and downstream latency. |

These checks do not measure replica lag, individual claim status, artifact recovery or payment finality. Follow the [operations contract](operations.md) for additional deployment probes.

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

The default destination is `.local/release`. Set `WEB5_RELEASE_DIR` to choose a separate directory. The manifest includes the Git revision, dirty flag, tool versions, input hashes, browser assets, eight release binary digests, inventory hash, report hash and qualified image ID. The image ID comes from the caller. Compare it independently with the deployed image. Native binaries describe the build host and may differ from container binaries. The CycloneDX inventory records dependency checksums from the Bun and eleven Rust lockfiles, including development and platform-specific dependencies. Inventory the base operating system separately.

An isolated release operator can set `WEB5_RELEASE_SIGNING_KEY_FILE` to an owner-only Ed25519 private PEM file outside the checkout. Run the attestation command directly in the reviewed build directory. Distribute the trusted public key separately. Verify the matching checkout with `bun scripts/attest.ts verify /trusted/release-public.pem`. This checks the signature and recomputes the inventory and file digests. It cannot establish source safety or verify the build worker. Reject dirty builds, unknown signers and image mismatches. Keep the approved manifest and original test records outside the application host.

CI exercises the build, browser, formal and Compose checks and saves unsigned evidence only. Never expose a release signing key to a pull request workflow. A passing workflow alone does not establish release acceptance.

## Marketplace release acceptance

The release harness checks the native age proof implementation, Rust credential issuer, in-browser WebAssembly prover, two-node catalog discovery and signed credential issuance. Verify `apps/console/public/assets/zweb_proofs_bg.wasm` and its JavaScript bindings against a reviewed, locked rebuild using the [proof build instructions](private-proofs.md). The release inventory covers the native proof executable, browser artifacts and proof dependencies. Run `bun run build:desktop && bun run test:desktop` separately on macOS. The desktop development signature establishes local bundle integrity only.

Use isolated receivers and delivery sinks for qualification. Provider onboarding, controlled live settlement, public routing, independent issuer accreditation and production release signing require separate evidence. Never point a fixture recipient, delivery adapter or test authorization at a production account.
