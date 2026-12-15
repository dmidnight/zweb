# Architectural decisions

15 December 2026. Proposed implementation baseline for this repository. Decisions apply to the complete product. Changes require a successor record with motivation, compatibility impact and the tests that distinguish the alternatives.

## Design lineage

The process model separates actors, scoped appointments, actions and evidence of outcomes. Authors begin with the object being governed. Execution records each action, its causal predecessors and the strength of its origin proof.

Web5 contributes portable authority and data. [DCX](https://github.com/TBD54566975/incubation-dcx) contributes asynchronous exchanges where a verified claim can qualify its holder for another claim. [Enbox](https://github.com/enboxorg/enbox) contributes an optional encrypted transport. [Prior review](../enbox-dcx-review.md) is background material only. The project owns its independent specifications and conformance examples.

## Choices and costs

| ID | Decision | Reason and accepted cost |
| --- | --- | --- |
| D01 | Design around objects, execute actions, reconstruct from events | A permit can have valid payment and invalid inspection simultaneously. Explicit dependencies require a compiler and correction tests. A global stage enum cannot represent this cleanly. |
| D02 | One writer per realm with signed federation | Local authority is unambiguous. Offline participants cannot finalize the same shared object independently. |
| D03 | Same action API for people, agents and systems | Models may propose plans. Deterministic rules decide eligibility. Human-only actions stay human-only even with excellent automation. |
| D04 | Scoped assignments plus bounded grants and live revocation | Identity, qualifications, authority and possession of tools are separate. Every sensitive dispatch incurs a fresh decision. |
| D05 | Seal accepted events and require origin proofs selectively | An internal fact and a portable issuer claim have different lifecycles. Keep original evidence and generate minimal external claims through governed actions. |
| D06 | PostgreSQL transaction plus outbox | Spend reservations, versions and authority must agree. External work needs reconciliation. Distributed mailbox sync cannot settle competing writes. |
| D07 | Modular monolith with isolated execution and verification | Share one transaction across invariants. Keep untrusted computation and independent audit outside the process. Split only with demonstrated isolation or scaling need. |
| D08 | Open contracts, replaceable integrations | No mandatory chain, model, hosted account, DID method or Enbox fork. Prove portability by switching provider and transport with unchanged business outcomes. |
| D09 | Separate memory, evidence and truth judgments | Retrieval can suggest information. Only supported, current facts satisfy a gate. Corrections and disputes propagate to dependent conclusions. |
| D10 | Minimize permanent content and witness commitments independently | Make tampering detectable while permitting protected payload expiry. Loss of a required artifact reduces assurance. |
| D11 | Explicit, signed autonomy limits | The default for consequential external commitments is independent human approval. Lower-risk recurring actions require bounded preauthorization. No model may rewrite its own constraints. |
| D12 | Measure business outcomes separately from execution | A valid release can still increase defects. Organizations choose how to evaluate outcomes and propose improvements. |
| D13 | Govern process changes through the same action engine | An agent can draft and compare alternatives. An authorized person signs the selected packet under the currently active rules. A successor cannot authorize itself. Stale drafts require renewed review. |
| D14 | Ratify a versioned constitution above the change procedure | Founding consent establishes institutional authority. Predecessor rules govern reserved actions and amendments. Collective decisions supplement mandatory independent human approval of protected changes. |
| D15 | Separate office from occupant | Replacing a person fences dependent powers without destroying completed work. Require succession drills and accountable custody independent of personal keys. |
| D16 | Separate trusted observations, appropriations and custody | Voting rights may be weighted without a token requirement. A reporting source cannot award itself spending rights. External control changes need independent confirmation. |

## Decisions following the [v1.2 review](../reviews/v1.2-design-review.md)

| ID | Decision | Consequence |
| --- | --- | --- |
| D17 | One typed, executable rule source | Generate policy, views and human review material. An unsupported rule blocks execution. Preserve dissent and interpretation disputes. |
| D18 | Portable core and [named profiles](profiles.md) | Specify the entire product without forcing every consumer to operate every service. The disclosed first-party exception narrows D13 only for eligible self-managed internal work. |
| D19 | Separate task coverage, expiry and human inquiry | A timer can activate prior bounded coverage. It cannot certify human absence, replace an incumbent or establish lost quorum. |
| D20 | Require completeness before asserting authority | A signature or inclusion proof alone cannot exclude an intervening revocation. Quarantine uncertain recovery windows. Separate durable transitions from expiring evidence. |
| D21 | Preserve authoritative ownership on adoption and exit | Admit incomplete history without forging certainty. Fence the old writer before changing responsibility. |
| D22 | Verify the smallest consequential rules separately | Keep theorem provers outside the execution path. Use [formal checks](verification.md) for precisely stated claims and test the implementation against the model. |
| D23 | Carry [verification evidence](proof-packages.md) with a revision | Bind obligations to predecessor policy and the exact executable. Admit optional independent proof backends without adding them to the business request path. |
| D24 | Settle paid DCX issuance with [native shielded ZEC](../apps/api/X402.md) | Use the x402 v2 headers with a unique Ironwood payment address using the Orchard receiver encoding and transaction reference. Each payer controls spending. A separate incoming viewing key permits receipt verification and exposes incoming data for the receiving account. The issuer must protect this key and run a synced Zakura. Retire a receiver after one order, including expired quotes. |
| D25 | Standardize on Rust services and strict TypeScript clients and tools | Compile the kernel, worker, signer, witness and payment verifier with one native toolchain. Use Bun for dependency management, bundling, tests and desktop packaging. Keep the offline audit implementation independent. |
| D26 | Offer an optional [hosted wallet DID](hosted-identity.md) | The host holds the ML-DSA-65 key and serves a did:web document. Relying parties must trust domain control and authenticate key history. |
| D27 | Use [portable self-certifying identities](wallet-identity.md) | A solo controller uses `did:zweb:solo:I…` with a precommitted successor. A witnessed group uses `did:zwebpq` with independently controlled quorums. A verified identity alone never grants an office or authorizes a payment. |
| D28 | Run [discovery and tenant storage](node.md) together | Use libp2p Kademlia to locate providers of signed public history. Keep publication opt-in, verify history on clients and keep private records off the DHT. |
| D29 | Bill hosted tenants for [renewable storage capacity](resource-leases.md) | Private self-hosting has no lease. One shielded x402 invoice per term amortizes confirmation costs across writes. Each invoice has a unique receiver. The holder can delegate limited renewals while an external wallet controls spending. |
| D30 | Use Zweb as the working product name | Separate the public name from exact wire identifiers fixed by each profile. Require name clearance before public distribution. |
| D31 | [Discover credential offers](marketplace.md) over a dedicated provider protocol | Sign terms at the issuer and recheck them at the pinned service. Separate listing fees, credential purchases and DWN leases. Count one rating per issued application and label its source. |
| D32 | Verify private predicates locally with [versioned suites](private-proofs.md) | Evaluate AnonCreds CL in Rust and WebAssembly for short-lived age credentials. Its soundness does not meet D36. Bind proofs to the exact policy and session challenge. Permit no raw attribute fallback. |
| D33 | Separate [evidence from delegated authority](market-agent.md) | An agent must present evidence from an accepted issuer and independently satisfy a current grant before acting. Channel challenges establish recent access only. |
| D34 | Operate [Zakura](zakura.md) as an optional mainnet service | Separate chain sync from paid services. Keep state and rotating RPC authentication on dedicated volumes. Reject stale tips or unknown branches and require separate authorization for spending. |
| D35 | Govern [protocol evolution](evolution.md) under predecessor rules | Freeze exact bytes and semantics per profile. Require migration, overlap, archival replay and authenticated downgrade protection before adoption. |
| D36 | Require [post-quantum authority at inception](post-quantum.md) | Use ML-DSA-65 for wallet and authority signing and ML-KEM-768 for recipient key establishment. Reject unsupported proofs. Fresh wallets require enrolled signing keys. Earlier test accounts remain offline. Independent review and recovery evidence remain mandatory. |
| D37 | Make the [self-certifying DID](did-wallet.md) the wallet identity | Keep control in independently installable clients. Every provider verifies portable authority. The cost is explicit handling of key loss, stale authority, forks, private discovery and replica availability. |

### D37 · Independence from a wallet operator

An account-first design binds enrollment, access and recovery to the operator that issued the account. Encrypted records alone cannot preserve access after that operator disappears. D37 requires local inception and independent verification of the DID and its device authorizations. Each device controls a distinct signing key and can use a local passkey for user verification. Devices may use different applications and origins. A QR scan starts a short-lived exchange that requires approval by existing authority. A new device gets only the keys and powers explicitly authorized.

D37 narrows D08 for the reference wallet and supersedes any reading of D26 that permits a hosted alias to control it. Realm integrations may accept other identity methods under their own rules. D28 permits co-location of storage and discovery. Neither service gets to select its own authority. Private discovery is the default. Publication requires controller consent. For either mode the client verifies the signed service authorization before selecting destinations.

Keep local account IDs, cookies and passkey registrations scoped to their applications. They cannot be reinterpreted as portable credentials. Preserve signed records under their original profiles and require evidence of control before binding a new DID to an existing realm principal. Verify the [replaceability test](architecture.md#wallet-and-network) and [device exercises](experience.md#interaction-acceptance-tests) independently of the original host.

### D36 revision · 15 December 2026

A new network has no installed base requiring multiple signature suites. A single accepted algorithm per purpose removes downgrade paths and makes rejection tests explicit. Witnesses can add independent signers under the same rules. Compose isolates this key generation in fresh `-pq` volumes. Keep older volumes offline. Treat WebAuthn, transport, CL age proofs and Zcash settlement as separate trust boundaries. The [operation checks](pq-operations.md) exercise fresh enrollment, invalid proofs, replay, recovery and independent signature verification. The same signing algorithm covers service journals, federation, treasury authorizations and release evidence. Keep independent keys and verification rules per role. D35 governs future changes to approved profiles.

## Provider custody

D34. [Provider vaults](provider-vaults.md) separate marketplace fees from issuance proceeds. Bind every paid offer and purchase to one vault. Signers approve a constitution-bound policy and separately control shielded spending shares. Withdrawals require an approved package and independent settlement evidence. Revoking an appointment stops new local authorizations. It cannot erase external shares.

D35. The [public site](../apps/site/README.md) is a standalone static application. Deploy only the site build from main. Keep private wallet operations on the user's own installation.

## Why Rust for the services

The earlier Go selection targeted small standalone service binaries, standard HTTP handling, request cancellation and a PostgreSQL workflow with generated queries. The decision record contains no comparative benchmark. Adding shielded receipt verification introduced a second native toolchain for the Zcash libraries. D25 replaces the earlier selection so the service and receipt verifier can use the same compiler, dependency review and release process. The receiver retains a separate process and key boundary. Budget for slower clean builds, explicit ownership at task boundaries and bounded execution of blocking work.

Test recovery from an encrypted snapshot and differential replay within the same signed profile. D36 changes the wallet protocol and requires new enrollment. Re-evaluate implementation-specific proofs when their target changes. A matching vector alone cannot extend a proof to a new binary.

## Reference technology stack

| Boundary | Selection | Contract |
| --- | --- | --- |
| Core and worker supervisor | Rust 1.96, Axum, Tokio and Serde | Native service and CLI binaries. Bound blocking work, apply per-call deadlines and propagate cancellation. No embedded model SDK in the kernel |
| Designer and operator console | Strict TypeScript, React, Bun 1.4 bundler, accessible table editor | Shared JSON Schema forms, generated OpenAPI client and server-authoritative validation |
| Desktop and tooling | Bun 1.4, strict TypeScript, Bun test and compiled desktop launcher | Keep a stable local origin for each web client that uses WebAuthn. Different clients can use independent origins. Run TypeScript checking separately from bundling |
| Public interfaces | OpenAPI 3.1, JSON Schema 2020-12, HTTPS, SSE, JCS, JWS | Versioned profiles. Additive optional API changes only. New signed meaning requires a new profile and migration tests |
| Persistence | PostgreSQL with the Rust postgres driver and versioned SQL migrations, SQLite via rusqlite for local operation, S3-compatible versioned objects, pgvector optional | Transactional queue and journal. No Redis, vector database or external broker on the correctness path |
| Policy | Rust evaluator, independent TypeScript vectors | Compile from the typed rule source. Unknown or failed evaluation cannot authorize. Pure evaluation over captured inputs. Forbid network, random, wall clock and uncontrolled built-ins. Pin interpreter and policy digest |
| Identity and secrets | ML-DSA-65, ML-KEM-768, device-local user verification, isolated key custody | Verify DID control and scoped device authority independently of the realm. Keep application roles and sessions local to the relying party. Separate controller, device, recovery, witness and encryption material |
| Tools and agent peers | [MCP](https://modelcontextprotocol.io/) tool adapters, [A2A](https://a2a-protocol.org/latest/topics/key-concepts/) peer task adapters, local inference HTTP and approved provider APIs | Translate tool calls into authorized actions. Bind external task IDs to local offers. Treat returned artifacts as untrusted until verified |
| Verification | Standalone Rust audit CLI plus independent TypeScript reference vectors using Bun and Ajv | Optional Z3 checks run separately from Bun tests. Share schemas and cryptographic standards. No production state reducer, trust database or RPC dependency in the independent verifier |
| Delivery and assurance | OCI images, Compose, Kubernetes, Playwright, Rust tests and fuzzing | Signed image digests, dependency inventory, reproducible build evidence, model-based replay and browser accessibility tests |

Pin exact compiler, runtime, image and library versions in lockfiles and signed release manifests when introducing each implementation dependency. Use Cargo.lock per native build and bun.lock for the TypeScript workspace. Inventory both ecosystems and the desktop runtime. Verify release images independently of local development builds.

## Compatibility and governance

The specification, schema fixtures, policy test vectors and negative cases travel together. An extension must declare its supported profile, required privileges and compatibility tests. A client encountering an unknown authority rule or proof suite must refuse to act. Test independent producers and consumers on the same vectors. A realm can replace the UI, planning model, scheduler strategy, worker, storage carrier or exchange peer without rewriting accepted history. A change to authority semantics requires a governed definition change.
