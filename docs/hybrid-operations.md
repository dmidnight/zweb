# Evaluating the hybrid candidates

These procedures use disposable identities on trusted development machines. They change real account authorization if applied to a real wallet. Use a separate Compose project and port. Do not enroll a live account or send funds.

## Reproduce

Install the [release prerequisites](release-operations.md). Run these commands from a clean checkout on macOS or Linux.

```sh
bun install --frozen-lockfile
bun run build:authority
bun run test:authority
bun run test:interop
bun run check:release --release
```

The OpenSSL interoperability drill requires OpenSSL 3.5 or later on PATH with ML-DSA-65 available. The Rust tests include actual CLI processes, loopback listeners and signed histories. The wallet exercise uses virtual WebAuthn and multiple local witness directories on one host. The DWN exercise replicates ciphertext and tests offline recovery after the original provider stops. The lease exercise uses a fixture wallet. After creating the unsigned manifest for the installed qualified image, run `bun --no-env-file scripts/pq-distribution.ts`. Its disposable update roots never approve a release.

### Try a new wallet

```sh
ZWEB_REQUIRE_HYBRID_APPROVAL=1 PORT=4198 docker compose -p zweb-hybrid-test up --build
```

1. Open <http://localhost:4198/> and create a passkey. This is still the local WebAuthn registration and login. With the above setting the server refuses unbound command approvals except for connecting a verified hybrid history. It also refuses unbound passkey recovery. Enabling this on a populated service could strand existing accounts.
2. Follow the [offline ceremony](../crates/authority/operator.md) on a separately protected host. Use an encrypted private directory outside the repository. The command writes **unencrypted software seeds** with restricted Unix permissions. Keep successor, recovery and witness signing material under separate control. The identity has a distinct `did:zwebpq` namespace.
3. In Wallet security, connect the public history. Independently compare the DID, network, head and epoch. Download the exact intent, confirm its audience, action, account and digest on the signing host and return only public proofs. Never upload a key file. A digest alone does not tell a signer the meaning of the underlying operation. Use an independently trusted source for the expected action and digest.
4. The account keeps the verified head. A passkey alone cannot remove or replace the binding. Each normal command using the wallet approval ceremony requires both the bound quorum and WebAuthn. Browser sessions and passive reads remain classical. Existing pilot credentials, old receipts, delegated tokens and unrelated services retain their own rules. First enrollment assumes the original account and client were trustworthy.
5. Advance one witnessed event at a time. An ordinary rotation requires the old and new authorities. A witnessed recovery can replace a lost controller. Prepare the account recovery kit before losing the passkey. Simultaneous loss requires that kit, a new verified passkey, a witnessed recovery history and the replacement controller's signature on the exact replacement. The server invalidates prior sessions and outstanding approvals on recovery and clears lease delegation. It cannot recall copied data. Keep an independent checkpoint outside the database rollback domain.
6. Publishing the public history is separate and opt-in. A signed locator is valid for ten minutes. Both lookup routes carry the same witnessed history. Publication reveals linkable public information and withdrawal does not erase copies. Refresh needs a new signature. Cold resolution cannot prove that the newest history is globally available.

## Coverage by surface

| Surface | Runnable evidence | Remaining boundary |
| --- | --- | --- |
| Identity | [Identity and witness journals](../crates/authority/src/identity.rs), independent successor commitment, threshold recovery, fork checks, pilot cutover verification | The witness journals require independent custody. A verified transition does not confer offices or authorize account reassignment. |
| Wallet | [Browser drill](../scripts/hybrid-wallet.ts) exercises enrollment, replacement, replay rejection and simultaneous loss | Physical device loss, trusted browser delivery and independent hardware key protection remain unverified. No blanket upgrade of pilot endpoints. |
| Governance | [Archive verifier](../crates/authority/governance.md) replays versioned rules, seals and witness handoff | The finite-state candidate covers its declared rules. Pilot ballots and all historical evaluator variants still need application-specific migration. |
| Discovery | [Two-route Kademlia service](../crates/discovery/src/hybrid.rs) checks bounded histories, withdrawal, pins and fork quarantine | Public routing, separate operators and continuous republication remain unverified. The transport still exposes metadata. |
| Storage | [File ceremony](../crates/authority/storage.md) and [DWN round trip](../scripts/pq-dwn.ts) restore signed, sealed bytes after source loss | 512 KiB per sealed DWN envelope. Existing data, sessions, federation channels and node receipts remain classical. Retained recipient keys do not give forward secrecy. |
| Credentials | [Issuer, status and verifier](../crates/authority/credentials.md) exercise one-time age facts, suspension, rotation and reissue | This fact hides the birth date. An online issuer can correlate usage. No post-quantum private predicate proof is available here. The candidate rejects that request. |
| Agents | [Handoff verifier](../crates/authority/agents.md) binds the grant, worker, input, artifact and encrypted delivery to durable state | The host must verify user presence and supply the correct wallet snapshot and independent fence. Legacy factory jobs remain separate. |
| Payments | [Consent journal](../crates/authority/payments.md) checks renewal caps, treasury authorization, revocation and independent observation | Requires an independent approval controller. Zcash consensus, spending keys and shielded proofs remain outside this assurance. End-to-end quantum-protected spending is disabled. |
| Distribution | [Update verifier](../crates/authority/src/bin/zweb-update.rs) stages the exact artifact from the manifest and checks a monotonic counter, independent head and quorum rollover | The first installer, initial root and latest checkpoint must come from independently authenticated sources. The command stages bytes without executing them. Recheck the installed digest. |

## Wire rules and change control

The shared [intent implementation](../crates/authority/src/lib.rs) uses UTF-8 JSON with recursively sorted keys, no extra whitespace and integers in the safe JavaScript range. Decode signed files canonically. The registered purpose, exact key pair and canonical intent are bound by the [hybrid transcript](../crates/hybrid-signature/README.md). A controller signs both halves. One public pair is 1,984 bytes and one signature is 3,373 bytes. A one-key JSON proof uses 10,739 bytes. Transfer files instead of assuming a single QR code can hold a proof. Challenges and operation IDs use 32-byte lowercase hex. Hosts consume operations atomically. Signature verification alone cannot enforce single use.

The [candidate inventory](../contracts/hybrid-candidates.json) commits to source bundles for all nine surfaces. An implementation digest identifies tested code and has no authority to promote its wire semantics. Changes require a diff review before `bun scripts/candidates.ts --write`. The release runner checks the pins and actual per-surface Rust results. Further requirements include cross-implementation testing beyond the signature pair, device and transport limits, service integration, review of the draft KEM profile, production custody and [D36 approval](post-quantum.md). Keep `qualifiedProfiles` empty for unapproved profiles.

## Dependency maintenance

Install with `cargo +1.96.0 install --locked --no-default-features --version '=0.23.0' cargo-audit` and run `bun run audit:rust`. The check uses one current advisory database revision for all lockfiles with no ignores. Vulnerability and unsoundness findings block even when a dependency is optional. Unmaintained code also blocks when selected in the all-target, all-feature graph. Registry yanks are outside this check.

The treasury lockfiles retain optional Chrono metadata through serde_with. The gate prints this finding and checks selection every run. [Postcard](../crates/treasury/vendor/README.md) has its embedded default features disabled. The Linux [if-watch dependency update](../crates/discovery/vendor/if-watch/NOTICE.md) uses an upstream proposal. Both are local manifest patches with original Rust source, integrity checks, provenance and distinct inventory entries. Revisit them on each upstream release.
