# Evaluating post-quantum operations

Use disposable identities and a separate browser profile on a trusted development machine. The Compose projects below use fresh wallet volumes ending in `-pq`. Keep earlier test volumes offline. Do not sign for a real wallet or transfer funds.

## Test a private workspace account

```sh
PORT=4198 docker compose -p zweb-pq-test up --build
```

1. Open <http://localhost:4198/workspace/> and choose **Create workspace account**. The browser creates a local ML-DSA-65 signer for the passkey and a separate random wallet storage key. Keep this origin and browser profile. Syncing a passkey alone cannot move the wallet.
2. Open a second browser profile at the same address. On the first profile choose **Passkeys → Set up another device**. On the second choose **Link this device**. Complete the [comparison and approval](wallet-recovery.md#link-hosted-workspace-profiles). Verify the same **Workspace account ID** and distinct enrollment fingerprints.
3. In **Private storage**, drag in a folder with nested paths and a file larger than 32 MiB. The wallet encrypts names, paths and contents locally. Approve the whole selection once. Check that the files appear together, compare a download with the original and inspect usage. The private loopback stack has [no lease cap](resource-leases.md).
4. Sign out of each profile and sign back in independently. Confirm both can open the same files. Remove a passkey from one profile using the other. Check both sessions end and the removed credential can no longer sign in.
5. To test the separate [optional recovery kit](wallet-recovery.md#prepare-a-kit), prepare and activate it with the remaining passkey. Use the archive and two distinct shares to replace all passkeys in a fresh profile. Verify file access and revocation of the previous sessions. Back up encrypted records separately.

## Test a solo controller

In the hosted workspace, open **DID & keys** (`/workspace/#/identity`) and select **Create portable DID**. See [portable identity and control](wallet-identity.md). Save the private DID backup and store each of its three successor shares separately. Export the public history. Verify the ML-DSA-65 key and head on another device or with the [CLI](identity-cli.md). Rotate using two shares and repeat verification against the prior head. Expect the same `did:zweb:solo:I…` identifier with a different active key. Never reuse the rotation kit on a second branch. The DID kit is separate from account recovery.

## Add offline co-approval

The hosted workspace already requires ML-DSA-65. To require a separately witnessed signing group for commands, start a separate, empty test instance.

```sh
ZWEB_REQUIRE_WITNESSES=1 PORT=4199 docker compose -p zweb-witness-test up --build
```

1. Open <http://localhost:4199/workspace/> and choose **Create workspace account**. The server blocks ordinary approvals and account recovery until the group is connected.
2. Follow the [offline ceremony](../crates/authority/operator.md) on separately protected hosts. Use private encrypted directories outside the repository. The software signer writes **unencrypted seeds**. Keep controllers, successors, recovery holders and witnesses under separate control.
3. Under **Passkeys → Offline co-approval**, select **Connect a signing group**. Compare the `did:zwebpq` identifier, network, epoch and head against an independent checkpoint. Download the exact intent. Verify the audience, account, action and expected digest independently before signing. Return only public proofs. Never upload a key file.
4. [Link a second workspace profile](wallet-recovery.md#link-hosted-workspace-profiles). Prepare an optional account recovery kit if you want to test total device loss. A bound wallet needs the controller quorum for approvals and replacement. Simultaneous loss of the passkeys and signing authority also requires a witnessed recovery event and replacement quorum. Advance one event at a time and keep independent checkpoints outside the server backup.
5. Publish the public history only if needed. Both lookup routes carry the same history. A signed locator lasts ten minutes. Refresh requires a new signature. Withdrawal cannot erase existing copies. An initial lookup cannot prove that no newer history exists.

## Reproduce the checks

Install the [release prerequisites](release-operations.md) including OpenSSL 3.5 or later with ML-DSA-65. Run from a clean checkout on macOS or Linux.

```sh
bun install --frozen-lockfile
bun run build:authority
bun run test:authority
bun run test:interop
bun --no-env-file crates/device-signature/browser.ts
bun run check:release --release
```

See [device signing](../crates/device-signature/README.md) for the WebAssembly rebuild. The [authority transcript](../crates/signature/README.md) binds a 1,952-byte public key, purpose, context and exact body. Each signature is 3,309 bytes. Transfer proofs as files. The [intent encoder](../crates/authority/src/lib.rs) requires canonical UTF-8 JSON and safe integers under `zweb.intent/2`. The host must check the intended operation and consume each challenge atomically. Browser approvals use their own [device transcript](../apps/verifier/PASSKEY.md).

| Surface | Runnable evidence | Remaining boundary |
| --- | --- | --- |
| Identity | [Solo histories](../crates/identity/src/lib.rs) and [witnessed groups](../crates/authority/src/identity.rs) enforce successor commitments and support lost-key recovery | Test witnesses on one host cannot demonstrate independent custody. |
| Wallet | [Browser drill](../scripts/pq-wallet.ts) exercises enrollment, replacement, replay rejection and simultaneous loss | Virtual WebAuthn cannot qualify physical device loss or software delivery. |
| Governance | [Journal checks](../apps/api/JOURNAL.md) verify service seals. The [archive verifier](../crates/authority/governance.md) replays versioned rules and witness handoff | Coverage is limited to the declared rules and evaluator. |
| Discovery | [Kademlia service](../crates/discovery/) checks histories, withdrawal, pins and fork quarantine | Independent routing, ongoing publication and metadata privacy need separate evidence. |
| Storage | [KEM tests](../crates/kem/README.md) and [DWN round trip](../scripts/pq-dwn.ts) exercise sealed records and offline recovery after provider loss | A sealed DWN package is capped at 512 KiB. The private drive can [split large files across requests](dwn.md#folder-transfers). |
| Credentials | [Federation](../apps/api/FEDERATION.md) checks signed and sealed messages. The [issuer and verifier](../crates/authority/credentials.md) exercise one-time age facts, suspension and reissue | Issuers can correlate use. The post-quantum private predicate path remains unavailable. |
| Agents | [Handoff verifier](../crates/authority/agents.md) binds grants, worker, inputs, artifacts and encrypted delivery | The host supplies the wallet snapshot, presence check and independent checkpoint. |
| Payments | The [consent journal](../crates/authority/payments.md) checks renewal caps and revocation. [Provider disbursement](disbursement.md) checks officer approvals and observer signatures | Tests use a fixture wallet. Separate approval custody and the external Zcash payment rail need independent evaluation. |
| Distribution | [Update verifier](../crates/authority/src/bin/zweb-update.rs) checks the artifact, counter, independent head and quorum rollover | Independently authenticate the installer, first root and latest checkpoint. Recheck the installed bytes. |

Check the [publisher signature](release-operations.md#release-evidence) and [independent reviewer signatures](production-readiness.md#signing-and-independent-verification) separately for a release. In the local drill, after generating the unsigned manifest for the qualified installation, run `bun --no-env-file scripts/pq-distribution.ts`. Its temporary roots cannot approve a release. Review changes to the [candidate inventory](../contracts/pq-candidates.json) before running `bun scripts/candidates.ts --write`. A source digest identifies tested code. Only the [launch process](post-quantum.md) can qualify a profile.

## Rust dependencies

Install `cargo +1.96.0 install --locked --no-default-features --version '=0.23.0' cargo-audit` and run `bun run audit:rust`. The check uses one current RustSec revision for all lockfiles without ignores. Vulnerability and unsoundness findings block even for optional dependencies. Unmaintained code blocks when selected in the all-target, all-feature graph. Registry yanks are outside this check.

The three treasury lockfiles record Chrono through `pczt → serde_with`. The latter's `alloc` feature mentions `chrono_0_4?/alloc`. Cargo's [conditional dependency feature](https://doc.rust-lang.org/cargo/reference/features.html#dependency-features) applies only when Chrono is enabled. No treasury target enables it. The gate reports the locked version and checks the actual selection on every run.

The [Postcard](../crates/treasury/vendor/README.md) and [if-watch](../crates/discovery/vendor/if-watch/NOTICE.md) manifest patches retain upstream Rust source, integrity checks, provenance and separate inventory entries. Revisit them on each upstream release.
