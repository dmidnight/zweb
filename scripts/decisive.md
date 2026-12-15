# Reproducing the three-domain live exercise

Run `bun scripts/decisive.ts` after `bun run build` and `bun run build:backend`. The suite requires Bun 1.4, OpenSSL, an available loopback interface and a writable private temporary directory. Append `release`, `permit` or `purchase` to isolate a journey. The command prints an artifact directory and fails on unmet assertions.

The same service code creates a new empty encrypted database for each domain. Each run generates disposable cryptographic test authenticators, enrolls four separate wallet users over HTTP, grants machine identities, signs a process draft through independent review and activation, executes work, reconciles signed delivery receipts, then checks the journal with the TypeScript replayer, independent approval verifier and native `web5 verify` command. Native verification checks the expected head and witness pin. Machine commands use the workload transport. Service signing and witnessing use distinct local Unix sockets and dedicated ephemeral key stores. The test never accesses the running wallet service. No model or external provider is contacted.

- **Release** changes one byte, rebuilds each candidate twice with Bun, executes the output in a subprocess, checks the artifact digests, invalidates the old review, cancels the prior delivery and deploys the replacement.
- **Permit** preserves the initial denied decision and notice, appeals and reopens, replaces the application, keeps the original payment and requires reinspection before the superseding decision and second notice.
- **Purchase** corrects the supplier quote, invalidates the forecast and ledger check, and receives HTTP 503 instead of the supplier receipt after recording the order. The retry must retrieve status over mutual TLS without a second delivery.

Each result includes the origin, realm, runtime digest, event head, count and terminal delivery states. The `native` result records whether the native replay verified the witness. The output directory retains the input definitions, signed exports, actor and service pins, verifier reports and release artifacts. Test private keys and databases are removed. To repeat signature checks from the repository root, substitute the artifact directory and origin from results.json.

```sh
bun apps/verifier/passkey.ts "$DIR/permit-book.json" "$ORIGIN" "$DIR/permit-pins.json"
```

For an additional service-chain check, build [the independent audit CLI](../apps/audit/README.md) and run `apps/audit/target/release/web5-audit "$DIR/permit-book.json" "$FINGERPRINT" "$HEAD"`. For this isolated drill use the original fingerprint and head recorded in permit-pins.json. In deployment obtain trusted pins out of band.

This exercise checks the core three-process correction and dispatch paths. It uses local synthetic accounts, local TLS provider receipts, separate native processes for the API, signer, witness and dispatch client, authenticated sockets, and a local database. Full independent deployment qualification still requires independent service operators, operational disaster drills, measured defect outcomes, long-running workload failures, external providers, independent review of retained pins, and the remaining [release gates](../docs/acceptance.md).

## Live concurrency exercise

Run `bun scripts/decisive.ts --race` for all journeys or `bun scripts/decisive.ts release --race` for just the release. Allow several minutes. For faster signature verification build `cargo build --manifest-path backend/Cargo.toml --bin web5 --release` and append `--optimized`. Both the API and dispatch CLI then use the release binary. This test uses the standard enrollment rate limit. When the server returns HTTP 429 for a challenge, the test waits one minute and requests a new challenge. It obtains and verifies a fresh WebAuthn assertion for every contender, retry and conflict check.

The authorization for the corrected build submits 100 signed requests at the same journal head. One wins and 99 must return HTTP 409. A single deployment intent may be queued. The runner compares the complete signed journal and witness receipt after each of 100 retries of the winning request. It checks changed bytes at the latest head are rejected, dispatches through mutual TLS and verifies the signed provider receipt. The results file records the winning request ID, head and effect ID for comparison with the export. This release race does not itself exercise a budget reservation.

For the parallel budget check use `bun scripts/decisive.ts release --reserve` or combine both flags. A signed machine grant limits the worker to one mission and one provider call. Race 100 distinct claim IDs at one head and retry the winner 100 times, then submit changed bytes. Verify that exactly one grant holds 70 units in both ledgers. A single reported cost of 50 units must leave zero reservations, one call and the same cost on both ledgers. Both flags execute with the production API and an isolated witness. All costs and payout evidence are synthetic.

## Fourth process in Chromium

Run `bun scripts/fourth-catalog.ts --retain` after installing Playwright Chromium. Three isolated browser contexts register through the wallet UI with virtual CTAP2 authenticators and exercise an additional catalog process using the HTTP API. The test checks that a caption correction invalidates proofreading and release, preserves an unrelated catalog match and rejects an altered journal. Omit `--retain` for automatic cleanup of exports. The journal key is pinned on creation for this exercise. Production verification needs independent pins.
