# Private age proofs

Open **Private proofs** in the hosted workspace (`/workspace/#/proofs`). This is a local file exchange with a dedicated issuer. No DWN, DCX server or payment is on the proving path. The issuer knows the original dates and authenticates the applicant. The verifier receives a fresh proof of eligibility. Holder secrets never need to leave the wallet. Keep both the wallet build and issuer software under your control. A compromised wallet host could replace the browser code.

## Prepare the issuer

The issuer needs Bun, Rust and a private encrypted volume. Build from the repository root. The key directory must be new and all paths absolute. Replace the example paths with locations on the protected volume. Do not use a terminal with input recording or put personal data in shell arguments.

```sh
cargo +1.96.0 build --locked --release --manifest-path crates/proofs/Cargo.toml
bun scripts/proofs.ts init /private/issuer /private/public.json
bun scripts/proofs.ts offer /private/issuer /private/offer.json
```

The first command after the build creates the issuer's long-lived secret key. Keep it private. Publish only public.json. Independently distribute the printed SHA-256 fingerprint over an authenticated channel to holders and verifiers. Use a shared issuer key for this credential class. A unique key per person can identify them.

The second command creates a fresh offer with a 15-minute lifetime. Send offer.json to the authenticated applicant. The issuer script refuses to overwrite files. Choose a new output path per invocation.

## Enroll

1. In **Enroll**, select offer.json and supply the trusted fingerprint. Save both results before leaving the page. Send only issuer-response.json to the issuer. Keep the encrypted private-state.json until the issuer responds.
2. The issuer verifies the applicant's identity and birth date independently. In the protected issuer environment, assemble an input file with the parsed issuer-response.json object as `response`, the verified calendar date as `birthDate` and the final valid day as `validUntil`. Both dates use YYYY-MM-DD. Never let the applicant choose the asserted dates. The credential is valid through at most 30 days after the UTC date of issuance.
3. Run the issuance command. Processing consumes the offer even if signing fails. Use a new offer on failure. Return issued.json privately to the authenticated holder. It contains the actual birth date.
4. In the same wallet, open **Accept credential** and select issued.json and private-state.json. Save private-credential.json. This encrypted file contains the holder secret. You can store a copy in the [DWN](dwn.md). Remove temporary sensitive files from issuer and holder devices according to the applicable retention policy.

```sh
bun scripts/proofs.ts issue /private/issuer /private/issued.json < /private/verified-input.json
```

The browser seals both private files with the wallet storage key using AES-256-GCM and a fresh random 96-bit nonce per file. It authenticates the profile `zweb.age.file/1`, wallet origin, wallet ID and file purpose (`state` or `credential`). Use the same wallet at the same origin to open the files. [Link another workspace profile](wallet-recovery.md#link-hosted-workspace-profiles) and confirm access to the files before clearing browser data. Anyone with access to the wallet’s storage key and the files can open them. Issuer and verifier exchange files have separate privacy requirements. In particular, protect issued.json in transit and at rest.

## Request and verify

1. In **Request proof**, the verifier selects the issuer's public.json and supplies the independently trusted fingerprint, purpose and minimum age. Save age-request.json and send it to the holder over an authenticated channel. Keep this tab open. The challenge lasts up to five minutes and ends at UTC midnight.
2. In **Prove age**, the holder selects age-request.json and independently enters the expected verifier origin including scheme and any non-default port. Verify the audience, threshold, issuer and purpose before unlocking private-credential.json. Send only age-proof.json to the verifier.
3. The verifier selects age-proof.json in the original tab. The wallet checks the proof against its own request and discards the pending challenge on success. Clearing or leaving the page invalidates the local request.

A malicious sender can lie about their origin in a file. Authenticate the exchange separately. The wallet restricts thresholds to 18, 21, 25 and 65 and blocks threshold changes per issuer and origin in the holder tab for that UTC day. New tabs and domains can bypass the latter protection. Repeated requests can narrow the inferred age.

## Release checks and limits

The wallet includes generated worker, JavaScript and WebAssembly assets under apps/console/public/assets. Follow the [Rust profile instructions](../crates/proofs/README.md) for the target and exact wasm-bindgen version. Run `bun scripts/proofs-build.ts` to regenerate assets from the locked crate, review the diff and rebuild the wallet. With the native release issuer, debug backend and wallet assets built, run `bun scripts/proofs-e2e.ts`. The standalone variant `bun scripts/proofs-e2e.ts --standalone` runs just this panel in two disposable Chromium contexts.

This classical, experimental profile is unaudited and provides expiration checks only. It cannot meet an online revocation requirement. It does not convert arbitrary JWTs to proofs. It does not authenticate liveness, prevent credential sharing, or hide transport metadata. A verified browser message is local evidence only. A service making a protected decision must verify its own pinned issuer, policy and proof and atomically consume its pending nonce with the action. No automatic marketplace decision depends on a browser-reported result.

## Marketplace age requirements

A marketplace operator can enable AgeAtLeast18, AgeAtLeast21, AgeAtLeast25 and AgeAtLeast65 by configuring one independently trusted age issuer. Verify the publisher's fingerprint independently before installing its public.json. Use an audited local verifier build when handling sensitive data. Run the following from the repository root for a native node with the verifier already built.

```sh
ZWEB_PROOF_BIN="$PWD/crates/proofs/target/release/zweb-proofs" \
ZWEB_AGE_ISSUER_FILE=/private/public.json bun run node
```

Use absolute paths to regular files with no group or world write permission. Install the executable and public configuration under trusted, read-only directories. On a separate host, copy only the public file. Keep the issuing key and holder credential away from the marketplace. Without these settings age offers are unavailable. A listing pins the issuer key. Replacing the configured key blocks affected applications, so drain existing listings and applications before rotation.

In the marketplace, start an application and select **Request age proof**. Check the audience, threshold and purpose against the application. Enter the independently received issuer fingerprint, unlock the encrypted credential in the browser and choose **Submit age proof**. Approve each command with your passkey. A new request supersedes the previous challenge for this application. Challenges expire in at most five minutes and at UTC midnight.

The service binds the challenge to the applicant, application, issuer, threshold and origin. It submits only the verify operation to a dedicated local process with a five-second deadline, a 96 KiB input limit and two simultaneous verifier slots. Configure external resource limits as well. A successful verification rechecks the current session, offer, issuer and challenge, consumes that challenge and records eligibility together. The eligibility evidence contains the method, threshold, issuer fingerprint and verification time. The source proof, holder secret and birth date are excluded from this record. The authenticated marketplace knows the application account. This is a private attribute check within an identified transaction. Meeting the age condition does not itself pay an invoice or authorize issuance.

### Issuer suspension and freshness

Marketplace eligibility lasts for five minutes from successful verification, ending sooner at UTC midnight. The marketplace checks the pinned issuer again before creating a purchase order and issuing a credential. Refresh Applications and prove again if the window closes. If a paid order settles after the window or during a suspension, its payment and provider credit are recorded once. The application returns to proof collection. After verification, claim the credential without a second payment, even if the listing expired. If the issuer cannot return, the provider must reconcile the paid application with the holder. There is no automatic refund.

For issuer-wide suspension use an independently pinned ML-DSA-65 status signer. The issuer creates a dedicated key once on a private host and publishes a short-lived signed snapshot for the entire age key. Use a fresh path for the key. Never distribute it to the marketplace.

```sh
bun scripts/age-status.ts init /private/status-key
bun scripts/age-status.ts active /private/status-key /private/public.json /publish/status.json
```

Deliver the printed status signer fingerprint independently. Refresh the signed status every minute while authorized. Disable the refresh job before publishing a suspension using `suspend` in place of `active`. The operator mirrors only the signed snapshot into a trusted directory, replacing it atomically. When using containers mount the directory read-only so file replacements are visible. Set all three variables on the workspace process.

```sh
export ZWEB_AGE_REVOCATION=issuer
export ZWEB_AGE_STATUS_PIN='sha256:REPLACE_WITH_THE_STATUS_SIGNER_FINGERPRINT'
export ZWEB_AGE_STATUS_FILE=/run/age-status/status.json
```

Snapshots cover the CL key fingerprint and the issuer's active decision with issuance and expiry times. They contain no applicant, credential, verifier or application identifiers. The verifier uses its local clock and accepts at most five minutes of validity. An earlier active snapshot can be replayed until its expiration. Protect the clock and mirror. Invalid, missing, suspended, future or expired snapshots block the issuer when configured. Omitting all three variables keeps the expiry-only CL policy. Any incomplete configuration fails closed.

This switch covers a whole issuer key. It cannot revoke a specific hidden source credential or retroactively invalidate issued marketplace credentials. Set `ZWEB_AGE_REVOCATION=individual` to block the unsupported CL profile when individual nonrevocation is mandatory. That policy needs a new issuer schema, witness updates, and compatible native and browser provers. Use the separate marketplace status endpoint to check an already issued derived credential.

## Verify the distributed proof assets

On a trusted review machine, check out the release commit. Install the pinned Rust target and wasm-bindgen CLI using the [crate instructions](../crates/proofs/README.md). Use the standard Cargo home under your home directory so dependency source paths match the remapped build paths. Run these commands from the checkout root.

```sh
cargo +1.96.0 fetch --locked --manifest-path crates/proofs/Cargo.toml --target wasm32-unknown-unknown
mkdir -p .local/qualification
bun --no-env-file scripts/verify-proofs.ts > .local/qualification/proofs-rebuild.json
```

If the CLI is outside PATH, set WASM_BINDGEN to its trusted absolute path. The verifier rebuilds committed source in a fresh temporary directory with Cargo offline and compares the WASM, JavaScript bindings and worker byte for byte against both the commit and the working files. It leaves the shipped assets untouched. Require a zero exit status and retain the JSON output with the release evidence. Discard partial output on failure. Investigate any drift before approving a release. A match establishes build reproducibility on that machine. Reviewers still need to audit the cryptography, dependencies, toolchain and deployed bytes.
