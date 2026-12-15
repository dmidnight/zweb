# Zweb · Governed work across people, agents and systems

[Visit Zweb](https://dmidnight.github.io/zweb/) · [Wallet](apps/console/src/) · [Rust services](backend/src/) · [Cryptography and discovery](crates/) · [Consumer site](apps/site/) · [Architecture](docs/)

## Run the wallet

From the repository root with Docker Compose installed, run

```sh
docker compose up --build
```

Open <http://localhost:4180/> and create a passkey. A new installation starts empty. For local development with Bun and Rust, see the startup options below. The [public site](https://dmidnight.github.io/zweb/) runs independently of your wallet.

**Private evaluation only.** Every wallet enrollment, sign-in and approval requires a browser-held ML-DSA-65 key and WebAuthn user verification. Start with a fresh wallet. This build cannot sign in to accounts created before device signing. Public launch remains blocked on [post-quantum coverage](docs/post-quantum.md), [protocol review](docs/evolution.md) and independent audit. Use disposable data and keep real funds out of tests.

**Set up a second device while you have access.** In **Passkeys → Set up another device**, start a [device link](docs/wallet-recovery.md#link-another-device). A synced passkey alone cannot restore the local signing or storage keys. Test the second sign-in before clearing browser data. An optional recovery kit covers loss of every enrolled device. Back up encrypted files separately.

## Production readiness

Run `bun run readiness` to see which [acceptance gates](docs/production-readiness.md) have automated evidence for this checkout and which require independent review. `bun run check:production` exits unsuccessfully until the release passes qualification, deployment checks, independent approvals, signature verification and the public launch requirements.

- [Exercise device signing, witnessed approvals and sealed transfers](docs/pq-operations.md)
- [Migrate storage between providers](docs/dwn-replication.md) and [separate signing and witness custody](docs/independent-custody.md)
- [Review the Zcash integration and reproduce local tests](docs/zcash-review.md)
- [Recheck previously funded orders without sending another payment](docs/settlement.md)
- [Operate the software factory](docs/software-factory.md)

## How Zweb works

**Specification 1.5 · 15 December 2026**

The [DID-native wallet specification](docs/did-wallet.md) defines local ownership, independently authorized devices, private and public service discovery, and replaceable storage. A hosted workspace can issue a session for its own business operations. That session cannot control the wallet.

An organization defines the outcomes it wants, the actions that may advance them, who may act, and what evidence counts. The system coordinates execution and preserves enough history for an independent party to explain a decision, challenge it and verify what changed. A replacement model, employee or application can pick up the work without inheriting unbounded authority.

**The organization outlives its officeholders.** Founders agree to a single versioned constitution. Offices remain when appointments end. The constitution names who can replace leaders, resolve vacancies, authorize spending and amend the constitution itself. The existing rules govern every successor.

**Changing the rules is itself governed work.** People and agents can iterate on a versioned process together. An authorized human must sign the reviewed revision. Independent approval is the default. A disclosed exception permits a self-managed owner to sign only reversible, low-risk internal changes. The current change process governs its own successor.

**Each revision carries its verification evidence.** The existing rules determine the proof obligations. The publisher signs the exact reviewed package. A receiving organization checks the claims against its own requirements and the executable it will load.

**The defining demonstration** is a correction. Amend a permit application and preserve a valid payment while withdrawing reliance on the prior inspection. Change a build and prevent release under yesterday's approval. Change a supplier quote and reopen the cost analysis. All three must run on the same unmodified engine, with the reasons visible to the affected participants.

## Explore Zweb

Visit the [Zweb site](https://dmidnight.github.io/zweb/) or use `bun run site` for a local preview. See [site development and deployment](apps/site/README.md).

## Provider treasuries

Open <http://localhost:4180/#/treasuries> to register a vault with your organization. Configured paid sales target a specific provider vault. The marketplace operator collects listing fees separately. [Vault formation](docs/provider-vaults.md), [offline FROST signing](crates/treasury/README.md) and [withdrawal approvals](docs/disbursement.md) describe the custody boundaries and external wallet requirements.

## Credential marketplace

Open <http://localhost:4180/#/market> after starting the node. Browse local issuers, search connected peers by credential type, or publish on behalf of an organization you own. A fresh node has an empty catalog. A listing becomes visible only after its x402 fee settles. The local stack sends no messages and collects no payments until configured.

- [Marketplace specification and operator setup](docs/marketplace.md)
- [Agent discovery and delegated authorization](docs/market-agent.md)
- [Email, SMS, WhatsApp and postal challenges](docs/contact.md)
- [Private age proofs and derived credentials](docs/private-proofs.md)

Open <http://localhost:4180/#/proofs> to evaluate the Rust WebAssembly prover. Keep issuer keys outside the wallet host. The current CL age proof cannot meet the post-quantum release policy.

## Run the wallet

To run the [combined storage and discovery node](docs/node.md) use **`bun run compose:node`** or **`bun run node`** for a native build. Open **Network** at <http://localhost:4180/#/network>. Both start on loopback. Configure [peer addresses](crates/discovery/README.md) to join other nodes. Publication requires separate approval for each DID.

Open **Private storage**, drag in a folder or choose multiple files, and approve the whole selection once. The wallet encrypts names, relative paths and contents locally with your wallet key. No file password is needed. [Chunked transfers](docs/dwn.md#folder-transfers) let a single file span many requests. The files appear together after the last part commits. A private loopback installation has no lease or plan quota. Check disk space before a large upload.

Applications can [deliver to multiple providers](packages/dwn/README.md). Operators serving other tenants can configure [recurring x402 storage leases](docs/resource-leases.md). Users can renew manually or authorize a [bounded renewal agent](docs/renew-agent.md) backed by their own shielded wallet. The project-specific x402 scheme supports Ironwood. Automated tests use isolated fixtures. Funded settlement remains unverified. Tachyon payments are disabled.

Run `docker compose up --build` in this directory and open <http://localhost:4180/>. Compose starts PostgreSQL, the wallet API, an isolated signing service and a separate checkpoint witness. The first run creates empty storage and a random database password. The signer and witness have private storage and no network access.

**Storage boundary.** Compose opens a new set of wallet, database, key and witness volumes ending in `-pq`. Prior test volumes stay offline. There is no in-place import or sign-in fallback. Keep earlier volumes separate and preserve the new database, application secrets, vault keys, signing keys, witness ledger and IPC pins together. Follow the [recovery guide](docs/recovery.md) before moving data. Removing them can permanently destroy access to your wallet and credentials.

| Command | Environment |
| --- | --- |
| `docker compose up --build` | Loopback deployment with PostgreSQL. Stop with Ctrl+C or `docker compose down`. |
| `bun start` | Browser and API with encrypted SQLite in `.local/wallet-pq` when starting a new server. |
| `bun run desktop` | Open the [desktop wallet](apps/desktop/README.md) in its own Chromium app window. Build a macOS app with `bun run build:desktop`. |
| `bun run simulator` | The same web app in Safari on a simulated iPhone, using Xcode and an installed iOS runtime. Falls back to the desktop browser if the device is unavailable. A simulator may lack a usable passkey provider. |

Use Bun 1.4.5 and Rust 1.96.0 via rustup for local launchers. They install locked dependencies as needed and reuse the running wallet service on the selected port, including Compose. Set `PORT=4181` for another server or `WEB5_NO_OPEN=1` to suppress browser opening. SQLite and PostgreSQL have separate accounts. Use a stable origin and a fresh native data directory. Set `DATA_DIR` explicitly if you have an earlier native wallet.

### Wallet identity

Open **DID & keys → Create portable DID** to create a [single-controller identity](docs/wallet-identity.md) beginning with `did:zweb:solo:I`. Inspect the DID document, export the signed history and record its latest digest separately. Keep your private DID backup and store each successor share in a different safe place. Two shares can rotate the key without changing the DID. **These DID shares are separate from your wallet recovery kit.**

For a `did:zwebpq` group with independent witnesses, create an [offline identity](crates/authority/operator.md) and connect its public history under **Passkeys → Offline co-approval**. A [hosted identifier](docs/hosted-identity.md) uses the service’s ML-DSA-65 key and depends on its domain. None of these identifiers replaces the enrolled browser signing key or grants an office.

### First sign-in

1. For a new wallet, enter your display name and choose **Create wallet**. The default uses your device’s built-in passkey provider. Access requires a discoverable credential with user verification. A fresh installation starts without users, organizations, cases, balances or credentials.
2. Already enrolled in the browser and opening the [Mac app](apps/desktop/README.md#first-use)? Keep the same wallet service running. Start setup in the signed-in browser, choose **Link this device** in the app and follow the [comparison and approval steps](docs/wallet-recovery.md#link-another-device). Both profiles keep access. For protection against hardware loss, also enroll a separate physical device.
3. In **Credentials**, request a signed passkey enrollment credential. Check its issuer and status, export the JWT or revoke it. The [credential contract](apps/api/DCX.md) describes the limited claims. The [x402 setup](apps/api/X402.md) and [payment agent guide](apps/api/PAY-AGENT.md) cover paid issuance. Paid orders are disabled until the operator configures the issuer’s ZEC price, dedicated incoming viewing key and synced [Zakura connection](docs/zakura.md).
4. Choose **My wallet → New organization** to sign as the sole initial owner, or **Found together** for [joint formation](apps/api/FOUNDING.md). Pick the latter to establish constitutional succession, protected appointments and an independent recovery electorate. Only enable self-managed publication if you need to sign your own low-risk internal note processes.
5. Invite collaborators in **Members**. A code grants its listed roles to the first enrolled wallet that accepts it. Send codes privately. Every member can read the organizational journal, so keep sensitive files in the [access-controlled vault](apps/api/VAULT.md). Use **Process studio** to publish a process before opening cases. Independent publication requires three different controllers.
6. Use **Evidence** to replay a journal and export the full plaintext record. Store independent trust pins separately. Check the export with `bun run verify:passkeys export.json http://localhost:4180 pins.json`. The optional file contains `{ "fingerprint": "sha256:…", "head": "sha256:…", "witness": "sha256:…", "actors": { "wallet-id": ["sha256:…"] } }`. Obtain the service fingerprint, expected head and each participant’s [device binding fingerprints](apps/verifier/PASSKEY.md) independently. Embedded keys alone cannot authenticate the original enrollment or exclude rollback.

### Operator guides

| Area | Where to start |
| --- | --- |
| Governance | [Found together](apps/api/FOUNDING.md), [replace leaders or cover a vacancy](packages/governance/README.md), [migrate an existing process](packages/designer/MIGRATION.md) |
| Software factory | [Grant workload access](apps/api/MACHINES.md), [run workers](apps/api/WORKERS.md), [operate missions](packages/work/README.md), [deliver effects](apps/api/DELIVERY.md) |
| Organizational records | [Treasury and oracles](packages/resources/README.md), [handover and exit](packages/adoption/README.md), [retention and holds](apps/api/VAULT.md) |
| Independent credentials | [Exchange walkthrough](apps/console/EXCHANGES.md), [federation](apps/api/FEDERATION.md), [OpenID](apps/api/OPENID.md), [shielded ZEC checks](apps/api/CHAIN.md) |
| Integrity | [Custody](packages/storage/CUSTODY.md), [journal recovery](apps/api/JOURNAL.md), [witness](apps/api/WITNESS.md), [passkey verifier](apps/verifier/PASSKEY.md), [Rust verifier](apps/audit/README.md) |
| Publication checks | [Assurance policy](packages/designer/ASSURANCE.md), [isolated verifier](formal/README.md), [fourth-domain trial](docs/fourth-catalog.md) |
| Deployment | [Release evidence](docs/release-operations.md), [failover exercise](docs/ha.md), [live acceptance matrix](docs/local-coverage.md) |

### Deployment boundary

This is a wallet and credential issuer with separately operated signing and witnessing processes. WebAuthn confirms that the authenticator verified the user. An independent ML-DSA-65 key signs the wallet ceremony. The issuer, journal, witness and storage receipts use separate ML-DSA-65 keys. [Federation](apps/api/FEDERATION.md) uses ML-KEM-768 for recipient key establishment. The service can decrypt its database, including organization records. Files encrypted in the browser under a separate client-held key remain ciphertext inside that database. The wallet origin can serve code that accesses decrypted data. A separate shielded Zcash wallet authorizes payments. WebAuthn authenticators, transport security, the CL proof system and Zcash retain their own cryptographic assumptions.

The default is for local operation. An external deployment requires a fixed HTTPS `WEB5_ORIGIN` without a trailing slash, a TLS proxy preserving the exact Host header, secure key and backup management, and operator review of registration, traffic limits, recovery and payment reconciliation. Keep loopback ports private. See [storage](packages/storage/README.md) and [coverage and outstanding gates](docs/local-coverage.md). The Rust service runs the authoritative evaluator. The console uses strict TypeScript for projections and replay. The independent Rust verifier checks a narrower set of claims independently. A single-host deployment does not protect against a compromised host administrator. A user fingerprint, organization root and witness pin are only as reliable as the independent path used to obtain them. Configure peer trust and [watch-only ZEC receipts](apps/api/X402.md) explicitly. The acceptance matrix distinguishes reproducible tests from real-world qualification.

Keep independent [journal checkpoints](apps/api/JOURNAL.md). A blank witness must never certify a supplied history by default.

The isolated command `bun run simulate` runs historical synthetic test vectors. It cannot access the wallet database. No browser route starts the simulation.


## Complete product specification

| Document | Question answered |
| --- | --- |
| [Core and capability profiles](docs/profiles.md) | What is required everywhere, what depends on deployment and what can a solo operator sign? |
| [Decision semantics](docs/semantics.md) | How do missing facts, concurrent results, time and invalidation change a decision? |
| [Adoption and exit](docs/adoption.md) | How do we import open work and transfer it without losing authority or duplicating side effects? |
| [Proof-carrying processes](docs/proof-packages.md) | What must a revision demonstrate, who checks it and how is it tied to execution? |
| [Verification and formal methods](docs/verification.md) | What can we check with executable examples, Z3, model checking or Lean? |
| [Constitution and formation](docs/constitution.md) | Who agreed to the rules, how can they change, and who can replace leadership? |
| [Offices and succession](docs/succession.md) | What happens to access, work and decisions when a person leaves, disappears, returns or dies? |
| [Treasury and oracles](docs/resources.md) | Who may supply facts, commit resources, execute and reconcile? |
| [Decisions and technologies](docs/decisions.md) | What are we adopting from Web5, Enbox and DCX, and what do we own? |
| [Process governance](docs/process-governance.md) | How do people and agents safely change a process, including the change process itself? |
| [Process model](docs/model.md) | What can designers express and how does the engine decide which actions are valid? |
| [Worked permit trace](docs/permit-trace.md) | Which facts survive an appeal, a correction and a second decision? |
| [Architecture](docs/architecture.md) | Which components own state, concurrency, delivery, storage and consistency? |
| [Protocol and evidence](docs/protocol.md) | What crosses a trust boundary and how does a separate verifier evaluate it? |
| [Agents and organizational memory](docs/agents.md) | How do local and hosted workers cooperate under a common objective and budget? |
| [Federation and credentials](docs/federation.md) | How can independent organizations share verified claims without sharing control? |
| [Participant experience](docs/experience.md) | How do people design, simulate, approve, appeal and investigate work? |
| [Operations](docs/operations.md) | How does the service run on a laptop, in an organization or offline? |
| [Acceptance contract](docs/acceptance.md) | What must the completed system demonstrate? |

These documents describe one target system. The acceptance contract applies in full to the reference product. Each installation declares the subset it can actually support. Where a fixture is narrower than a product rule, the rule still applies. Wire shapes for the supplied contracts are defined by the JSON Schemas. Any disagreement between specification and fixtures blocks release.

## Development checks

Run from a clean checkout with Bun 1.4.5 and Rust 1.96.0.

```sh
bun install --frozen-lockfile
bun run typecheck
bun run test
bun run test:rust
bunx --bun playwright install chromium webkit
bun run e2e
```

Run `bun run check:release --release` for the full local check sequence. It requires Docker, Bun 1.4.5, Rust 1.96.0, OpenSSL, Z3, the Playwright browsers and a Unix-like host. It starts disposable services, runs multi-wallet cases and races, tests failover and invokes an independent Rust verifier. The results and private logs go under `.local/qualification/`. The passkey throttling checks take several minutes. Independent human review and funded payments are outside the automated run.

The [test harness](tools/conformance.test.ts) validates the [compact process](contracts/process.schema.json), [command](contracts/command.schema.json) and [event](contracts/event.schema.json) contracts. It runs a small in-memory oracle over [software release](examples/release.json), [permit](examples/permit.json), [procurement](examples/purchase.json) and [process change](examples/process-change.json) examples. It also runs [parallel execution vectors](examples/execution-vectors.json), [signed continuity scenarios](tools/continuity.test.ts) and [resource ledger examples](tools/ledger.test.ts). These bounded examples use synthetic records. They assume trusted directory and clock inputs and do not implement production evidence verification.

For the optional formal checks run `bun run check:formal` with Z3 available. The [constraint model](formal/continuity.smt2) checks four isolated rules, including a counterexample for each weaker assumption. Lean is not a runtime dependency. The [manifest checks](tools/manifest.test.ts) exercise package binding and required evidence with synthetic artifacts. They do not check Lean proofs or certify compiler correctness.

The [architectural review](reviews/v1.2-design-review.md) records the findings behind this revision. The [earlier Enbox review](enbox-dcx-review.md) is preserved for context.

## License and contributions

The repository owner's original code is available under the [MIT license](LICENSE). Third-party code, dependencies and generated bundles retain their applicable terms. The license grant covers code only. It does not grant rights to names, logos, photography, film or other non-code artwork. Bundled [fonts](apps/site/public/fonts/) have their own license notices.

See [contribution guidelines](CONTRIBUTING.md) and [private security reporting](SECURITY.md).
