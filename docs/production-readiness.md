# Production readiness

The target is the full reference deployment. The [acceptance contract](acceptance.md) defines A01 through A32. [Coverage](local-coverage.md) describes each exercise and what remains for an independent reviewer. The generated matrix adds seven cross-cutting reviews and keeps automated outcomes separate from approvals.

## Run and interpret

Use the toolchain and isolated Docker host in [release operations](release-operations.md). With dependencies installed, run from a clean checkout.

```sh
bun run check:release --release
bun run readiness
bun run check:launch
bun run check:production
```

The first command uses disposable realms, synthetic payment evidence and test passkeys. It cannot spend or issue a production approval. The second writes Markdown and JSON under `.local/qualification/`. The third lists missing [post-quantum profiles](post-quantum.md) and exits nonzero for an incomplete launch contract. The fourth recalculates everything and exits nonzero until the evidence requirements are met. The Wallet acceptance workflow publishes a summary on every run and retains unsigned evidence on success. A successful workflow is compatible with a blocked production decision.

- **Automated** denotes named supporting checks from this checkout. A suite can cover part of an exercise. It does not establish all pass conditions.
- **Independent** requires an accepted review from a separately pinned key. Reviewers must inspect the full condition, including protected raw evidence. No private evidence goes to Actions.
- Missing reports, changed source, partial runs, dirty checkouts, stale signatures and unsupported evidence all block production. A source inventory covers tracked and nonignored untracked files at both ends of qualification. Rebuild the fingerprint with `bun run build` and commit reviewed changes before qualification.
- The release verifier checks the files in the release workspace and the supplied image digest. Compare that digest to the installed image independently. Key separation alone cannot prove different people, independent operation, honest measurements or absence of other incidents.

Use [offline review requests](review.md) to prepare each evidence packet, check returned signatures and import them privately. A reviewer key reused across gates cannot satisfy those gates. Pin the release key separately.

The production check runs against the selected Docker Compose project. It requires the reference web node, custody service and witness to run healthy with read-only filesystems using the same qualified image, matching runtime digests and byte-identical browser assets. Run `bun run check:deployment` for that comparison alone. On a separate deployment host, point the authenticated Docker context at the target project. Never grant the wallet access to a Docker socket. This deployment check cannot establish [wallet independence](acceptance.md#wallet-independence).

## Required field reviews

| Review | Required evidence |
| --- | --- |
| identity | Exercise [DID wallet](did-wallet.md) creation offline, QR pairing on separate physical devices with independent local passkeys, device revocation and [lost-device recovery](wallet-recovery.md) with distinct custodians. Verify continuity of encrypted files and credential reissuance. Check any [hosted account](account-recovery.md) separately. |
| independence | Complete the [wallet independence exercise](acceptance.md#wallet-independence) and retain [verification evidence](verification.md#wallet-evidence) with the original service offline. [Test rotation across disjoint peers](network-field.md) across independent operators, remove the initial nodes and verify a rotation. Complete [DWN migration](dwn-replication.md) and [remote custody failures](independent-custody.md) on separately managed infrastructure. |
| settlement | Verify [actual settlement](settlement.md), delivery, retries, reorganization and [successor treasury custody](provider-vaults.md) independently. Never send money as part of CI. |
| factory | Reproduce a [factory task](software-factory.md) with separate operators and review channels. Inspect the approved process, encrypted candidate digests, reviewer evidence and the loss of authority after revocation. |
| privacy | Review the client, issuer, [age proof and status policy](private-proofs.md), key backup, server-visible vault contents, metadata and data lifecycle. |
| operations | Verify [recovery](operations.md#recovery-and-releases) after zone and whole-site loss. Check fencing, receipt continuity and replay before allowing writes. |
| security | Require independent security and cryptographic review with remediation evidence, checked WASM rebuild, distribution signing and release provenance. |

## Signing and independent verification

Use the [release signing procedure](release-operations.md) on the same qualified, clean machine. Include the deployed image ID when signing. Use `WEB5_RELEASE_DIR` for the private release directory (default `.local/release`). A release owner pins an ML-DSA-65 public key as `release.pem` and a separate ML-DSA-65 reviewer public key per gate as `A01.pem` through `A32.pem` and `identity.pem`, `independence.pem`, `settlement.pem`, `factory.pem`, `privacy.pem`, `operations.pem`, `security.pem` in an independently protected directory. Export its absolute path in `ZWEB_REVIEW_PINS`. Each PEM file must contain exactly one [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html) SubjectPublicKeyInfo for ML-DSA-65. Authenticate the SHA-256 fingerprint of the DER bytes outside the repository. Reusing a reviewer key under multiple file names invalidates every gate using that key. Do not take pins from the submitted evidence.

Run `bun run readiness --json` and inspect the `binding` object. Each reviewer independently verifies the release manifest and the exact report before signing. Each gate G requires three private files in the release directory under `reviews/`.

- `G.evidence` holds the reviewed evidence or a signed inventory of retained evidence. For `operations` use the recovery exercise results and supporting receipts. For `settlement` use the redacted mainnet recheck JSON for this runtime, at most 24 hours old. Retain the other supporting records privately.
- `G.json` is a flat JSON object. Copy the exact four binding fields (`commit`, `image`, `manifest`, `report`) and add `profile` equal to `zweb.review/1`, `gate` equal to G, `decision` equal to `approved`, `evidence` equal to the lowercase SHA-256 hex of G.evidence, and integer Unix seconds `issued` and `expires`. The maximum interval is 30 days. The settlement evidence must remain current.
- `G.sig` holds a raw detached 3,309-byte ML-DSA-65 signature over the exact bytes of G.json. Reviewers sign only after checking the full requirements. Invalid or absent signatures leave the row open. Rotate or remove a compromised pin immediately.

Refresh the matrix before each release. Keep it private until reviewed. Verify each signer’s legal and operational authority independently. The checker never deploys software or initiates a transfer.
