# Zweb · Governed work across people, agents and systems

[Visit Zweb](https://dmidnight.github.io/zweb/) · [Wallet](apps/console/src/) · [Rust services](backend/src/) · [Cryptography and discovery](crates/) · [Consumer site](apps/site/) · [Architecture](docs/)

## Run the wallet

- **Browser** · Run `bun run wallet` from the repository root and open <http://localhost:4281/>. Bun serves the wallet files on this computer. You can use the wallet without a Rust service, a hosted account or a storage provider.
- **macOS** · Run `bun run desktop` with Bun, the locked dependencies and a supported Chromium browser installed. The [desktop app](apps/desktop/README.md) opens its own profile and serves the wallet locally at `http://localhost:4280`. It works independently of Docker, a database server or a hosted account.
- **Browser with a local node** · Run `docker compose up --build` from the repository root, then open <http://localhost:4180/>. For a native development build use `bun start`. The node also offers storage, a pairing relay and a [hosted workspace](#run-a-node-and-hosted-workspace). The [public site](https://dmidnight.github.io/zweb/) is a separate introduction.

Enter a display name, choose **Create wallet** and approve the passkey prompt. This creates a private `did:zweb:solo` identity, controller and successor keys, a device signing key and a file key locally. **DID & keys** shows your DID document and signed history. Once the app is available locally, you can create and unlock a wallet and work with local files offline. For offline browser use, allow the app to finish caching and test reopening it before disconnecting.

**Private evaluation only.** Use disposable data and keep real funds out of tests. Public launch remains blocked on [post-quantum coverage](docs/post-quantum.md), [protocol review](docs/evolution.md) and independent audit.

### Link a phone, browser or Mac

On a phone use a trusted client served over HTTPS. To serve just the client, run `bun --no-env-file apps/console/build.ts` and host the contents of `apps/console/dist/` at the root of a dedicated HTTPS origin. Serve `wallet-worker.js` as JavaScript and keep the origin stable. The host supplies executable code, so use one you trust. No wallet API or server-side configuration is required for enrollment. The optional hosted workspace link needs a separate node. The [Mac launcher](apps/desktop/README.md) serves the same files from the installed application.

Set up a second physical device while you have access. A synced passkey alone cannot restore device keys. Two profiles on one computer help you test pairing but share the risk of hardware loss.

1. On the unlocked administrator device, open **Devices**. Set **Relay origin** to a relay both devices can reach. The apps may run at different origins. For a browser and app on the same Mac you can use a running node at `http://localhost:4180`. For a phone, use a reachable HTTPS relay. A phone’s `localhost` points to the phone.
2. Choose **Show pairing QR**. On the new device, open your trusted wallet app, choose **Link this device** and scan the QR code or paste the invitation privately. Keep both apps open. The [single-use invitation](docs/did-wallet.md#pair-a-new-client) expires after five minutes.
3. Verify the DID, relay and any discovery gateway, then choose **Request access**. Read the comparison number directly from the new device and enter it on the original device. Review the grant before choosing **Approve device**. The new administrator can read, write and delete files, manage providers and authorize other devices.
4. On the new device, choose a wallet name and **Create passkey**. Check that the DIDs match and test unlocking before clearing any browser data. If setup fails after approval, remove the unfinished device entry.

The relay carries encrypted messages during pairing. The new device gets its own ML-DSA-65 signing key, the signed authorization history, provider pins and access to the file key. The controller, successor and original signing secrets stay on the original device. Pairing alone does not copy your files. After pairing, each device can contact the selected storage providers directly without the relay or the original app.

**Lost device.** A remaining administrator can remove a missing device. A provider enforces revocation only once it receives the signed change. Use **Refresh access** to retry failed updates. Without a shared node, devices cannot learn about later access changes. A removed device can retain data and keys it already obtained.

**Controller recovery.** Linking another device gives you another administrator. Only the controller device can rotate the DID keys or prepare a [recovery kit](docs/wallet-identity.md#rotate-recover-or-publish). To cover loss of that device, choose **DID & keys → Prepare recovery kit** in advance. Keep the encrypted archive, each share and a record of the latest DID history head separately. The archive and two shares restore control and the file key. Recovery resets the device list. Sync with providers and link your other devices again. Replace the kit after rotating the controller. Back up files separately.

### Store files and choose providers

In **Private storage**, drag in a folder or select multiple files and approve once. The wallet encrypts names, relative paths and contents locally without a file password. [Chunked transfers](docs/dwn.md#folder-transfers) let large files span many requests. Check available browser storage and disk space before importing a large folder.

Files start on this device. To share them across linked devices, open **Storage providers**, check the origin of a decentralized web node (DWN), compare its key fingerprint through an independent channel and choose **Add provider**. Add the first provider on just one device. If you linked a device before adding storage, verify the same provider and fingerprint there, then choose **Get existing settings**. Use **Sync providers** on both devices and check the results. Each needs network access to the DWN. You can run your own node without a paid lease.

Your DID and provider list stay out of public discovery by default. Pairing shares the signed information privately. To look up providers by DID during pairing, publish your endpoints first under **Storage providers**, then select **Use public discovery** before showing the QR code. Both devices disclose the DID to the selected gateway, and anyone resolving the DID can associate it with the published endpoints and keys. The wallet checks the signed history and service record locally. Discovery grants no file access. Published copies may persist after withdrawal.

An administrator can open **Storage plan** on a selected provider to manage an optional [shielded x402 lease](docs/resource-leases.md). Capacity belongs to the DID on that node. Spending remains with your external Zcash wallet. Self-hosting on a private local node needs no payment.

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

Open <http://localhost:4180/workspace/#/treasuries> to register a vault with your organization. Configured paid sales target a specific provider vault. The marketplace operator collects listing fees separately. [Vault formation](docs/provider-vaults.md), [offline FROST signing](crates/treasury/README.md) and [withdrawal approvals](docs/disbursement.md) describe the custody boundaries and external wallet requirements.

## Credential marketplace

Open <http://localhost:4180/workspace/#/market> after starting the node. Browse local issuers, search connected peers by credential type, or publish on behalf of an organization you own. A fresh node has an empty catalog. A listing becomes visible only after its x402 fee settles. The local stack sends no messages and collects no payments until configured.

- [Marketplace specification and operator setup](docs/marketplace.md)
- [Agent discovery and delegated authorization](docs/market-agent.md)
- [Email, SMS, WhatsApp and postal challenges](docs/contact.md)
- [Private age proofs and derived credentials](docs/private-proofs.md)

Open <http://localhost:4180/workspace/#/proofs> to evaluate the Rust WebAssembly prover. Keep issuer keys outside the workspace host. The current CL age proof cannot meet the post-quantum release policy.

## Run a node and hosted workspace

Compose starts a Rust node, PostgreSQL, an isolated signing service and a separate checkpoint witness. The first run creates empty storage and a random database password. The signer and witness have private storage and no network access.

| Command | Environment |
| --- | --- |
| `bun run wallet` | Standalone browser wallet served locally on port 4281. |
| `docker compose up --build` | Loopback deployment with PostgreSQL. Stop with Ctrl+C or `docker compose down`. |
| `bun start` | Local web app and node with encrypted SQLite in `.local/wallet-pq` when starting a new server. |
| `bun run desktop` | Launch the independent [desktop wallet](apps/desktop/README.md). Build a macOS app with `bun run build:desktop`. |
| `bun run desktop --workspace` | Open the hosted workspace on a running node or start a private SQLite workspace. |
| `bun run simulator` | The same web app in Safari on a simulated iPhone, using Xcode and an installed iOS runtime. Falls back to the desktop browser if the device is unavailable. A simulator may lack a usable passkey provider. |

Use Bun 1.4.5 for local launchers. Building a native node or packaging the Mac app also requires Rust 1.96.0 via rustup. The `bun start` launcher can reuse a running node on the selected port, including Compose. Set `PORT=4181` for another node or `WEB5_NO_OPEN=1` to suppress browser opening. SQLite and PostgreSQL have separate hosted accounts. Keep the origin stable and set `DATA_DIR` explicitly if you have an earlier native installation.

For a [combined storage and discovery node](docs/node.md), run `bun run compose:node` or `bun run node` for a native build. Both start on loopback. Configure [peer addresses](crates/discovery/README.md) to join other nodes. In **Storage providers** at <http://localhost:4180/#/network>, use a reachable directory gateway for public DID lookups. Only the controller can publish the public storage record. Renew it before expiry to keep it discoverable.

Applications can [deliver to multiple providers](packages/dwn/README.md). Operators serving other tenants can configure [recurring x402 storage leases](docs/resource-leases.md). Users can renew manually or authorize a [bounded renewal agent](docs/renew-agent.md) backed by their own shielded wallet. The project-specific x402 scheme supports Ironwood. Automated tests use isolated fixtures. Funded settlement remains unverified. Tachyon payments are disabled.

**Node storage boundary.** Compose opens a new set of wallet, database, key and witness volumes ending in `-pq`. Prior test volumes stay offline. There is no in-place import or sign-in fallback. Keep earlier volumes separate and preserve the new database, application secrets, vault keys, signing keys, witness ledger and IPC pins together. Follow the [recovery guide](docs/recovery.md) before moving data. Removing them can permanently destroy access to hosted credentials and stored records. Node backups do not include local wallet secrets.

### Hosted workspace

Open <http://localhost:4180/workspace/> for organizations, credentials, proofs and the marketplace. These applications use their own origin-bound account and session. To reopen an existing account, use its original service and enrolled profile. Creating or pairing a local wallet does not enroll a workspace user, import records or transfer leases. A workspace session cannot authorize a new device for the local DID.

For a `did:zwebpq` group with independent witnesses, create an [offline identity](crates/authority/operator.md) and connect its public history under **Passkeys → Offline co-approval**. A [hosted identifier](docs/hosted-identity.md) uses the service’s ML-DSA-65 key and depends on its domain. None of these identifiers replaces the enrolled workspace signing key or grants an office.

1. For a new hosted account, enter a display name and choose **Create workspace account**. Use a discoverable passkey with user verification. Each enrollment, sign-in and approval also requires a browser-held ML-DSA-65 key. Accounts created before device signing cannot sign in to this build.
2. To add another browser to that hosted account, follow the [workspace pairing instructions](docs/wallet-recovery.md#link-hosted-workspace-profiles) on the original service. This is separate from pairing the local wallet.
3. In **Credentials**, request a signed passkey enrollment credential. Check its issuer and status, export the JWT or revoke it. The [credential contract](apps/api/DCX.md) describes the limited claims. The [x402 setup](apps/api/X402.md) and [payment agent guide](apps/api/PAY-AGENT.md) cover paid issuance. Paid orders are disabled until the operator configures the issuer’s ZEC price, dedicated incoming viewing key and synced [Zakura connection](docs/zakura.md).
4. Choose **My workspace → New organization** to sign as the sole initial owner, or **Found together** for [joint formation](apps/api/FOUNDING.md). Pick the latter to establish constitutional succession, protected appointments and an independent recovery electorate. Only enable self-managed publication if you need to sign your own low-risk internal note processes.
5. Invite collaborators in **Members**. A code grants its listed roles to the first workspace account that accepts it. Send codes privately. Every member can read the organizational journal, so keep sensitive files in the [access-controlled vault](apps/api/VAULT.md). Use **Process studio** to publish a process before opening cases. Independent publication requires three different controllers.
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

The hosted workspace uses separate signing and witnessing processes. WebAuthn confirms that the authenticator verified the user. An independent ML-DSA-65 key signs each hosted account ceremony. The issuer, journal, witness and storage receipts use separate ML-DSA-65 keys. [Federation](apps/api/FEDERATION.md) uses ML-KEM-768 for recipient key establishment. The service can decrypt its database, including organization records. Files encrypted in the browser under a separate client-held key remain ciphertext inside that database. Trust the build and the origin serving the wallet. Compromised client code could read decrypted data even when the DWN only stores ciphertext. A separate shielded Zcash wallet authorizes payments. WebAuthn authenticators, transport security, the CL proof system and Zcash retain their own cryptographic assumptions.

The default is for local operation. An external deployment requires a fixed HTTPS `WEB5_ORIGIN` without a trailing slash, a TLS proxy preserving the exact Host header, secure key and backup management, and operator review of registration, traffic limits, recovery and payment reconciliation. Keep loopback ports private. See [storage](packages/storage/README.md) and [coverage and outstanding gates](docs/local-coverage.md). The Rust service runs the authoritative evaluator. The console uses strict TypeScript for projections and replay. The independent Rust verifier checks a narrower set of claims independently. A single-host deployment does not protect against a compromised host administrator. A user fingerprint, organization root and witness pin are only as reliable as the independent path used to obtain them. Configure peer trust and [watch-only ZEC receipts](apps/api/X402.md) explicitly. The acceptance matrix distinguishes reproducible tests from real-world qualification.

Keep independent [journal checkpoints](apps/api/JOURNAL.md). A blank witness must never certify a supplied history by default.

The isolated command `bun run simulate` runs historical synthetic test vectors. It cannot access the wallet database. No browser route starts the simulation.


## Complete product specification

| Document | Question answered |
| --- | --- |
| [DID-native wallet](docs/did-wallet.md) | How do independent clients pair, discover providers and authorize storage directly? |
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

Run `bun run test:wallet` for the eight [wallet checks](scripts/wallet-acceptance.ts). Install the locked dependencies, Rust 1.96.0, OpenSSL and Playwright Chromium first. The command builds temporary test services and uses isolated browser profiles, virtual authenticators, loopback peers and a synthetic shielded-payment fixture. It does not use your wallet, a live Zcash node or Docker.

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
