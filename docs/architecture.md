# Reference architecture

## Wallet and network

The [DID wallet specification](did-wallet.md) governs identity, device authorization, discovery and storage. The wallet is a local client. It creates a self-certifying DID, keeps the user's control material under local custody, verifies history, protects device keys and encrypts records. A fresh installation must be able to create and inspect an identity offline. No privileged wallet service, shared web origin, hosted account, chain or publisher is required to establish control.

```mermaid
flowchart LR
  M[Mac wallet] <-->|QR invitation and authenticated pairing| P[Phone wallet]
  M -->|public lookup or private route| D[Discovery peers]
  P -->|public lookup or private route| D
  M -->|signed requests| A[DWN A]
  P -->|signed requests| A
  M -->|signed requests| B[DWN B]
  P -->|signed requests| B
  M -->|scoped proof| R[Organization realm]
  P -->|scoped proof| R
```

The [portable identity core](wallet-identity.md) authenticates the DID from signed history. Every wallet checks the history, its own trusted checkpoints and the controller's authorization of a provider before releasing records. A discovery peer can find a copy of a public history. That role confers no authority to become a storage destination. Keep private histories and routing information out of public announcements by default. Explicit public discovery allows others to verify service information without gaining access to private data.

Each device generates its own signing key. An authorized controller or delegate approves the new device under current policy. A QR invitation starts the exchange. The clients authenticate each other, bind the grant to the new key and deliver only the permitted decryption material over an encrypted channel. A relay may forward opaque messages. It cannot enroll a device. Once paired, either authorized client can communicate directly with a provider while the other is offline.

The [node specification](node.md) allows an operator to combine a DWN, libp2p discovery, replication and resource leases in one deployment. Each function has separate permissions. A node verifies signed requests, scope, freshness and revocation independently. A provider may enforce its own capacity and payment terms. Its tenant records and availability cannot determine who controls the DID. Clients must distinguish locally saved records from acknowledged copies and report loss of all retrievable replicas.

**Replaceability test.** Take the original application host, operator and bootstrap peers offline. Given a surviving authorized device, an independent route and a surviving encrypted replica, pair a separately implemented client, verify the same DID, read an existing file, move to a replacement provider and verify a new write. Require no login to the former deployment and no trust in a replacement operator's assertion of ownership. Repeat with a stale history, a substituted provider and a revoked device. Each must fail closed where fresh authority is required.

## Organization authority

Each realm has exactly one logical authority for its own accepted facts. The organization kernel binds a verified principal to local roles and enforces its constitution. An application can issue a session for its own interface. That session cannot authorize a DWN request, add a wallet device or replace the required signature. Losing the application can interrupt its workflow while the wallet remains usable elsewhere.

A core installation runs locally with human participants and no network, model or third-party service. The diagram shows optional workers, external systems, witnesses and [deployment profiles](operations.md#deployment-profiles) alongside that core. Cooperation between authorities uses signed, explicitly accepted exchanges. No network partition creates two writers for the same history.

```mermaid
flowchart TB
  C[Console and CLI] --> A[Command and query API]
  W[Human and isolated agent workers] --> A
  D[Designer and compiler] --> A
  A --> P[Policy and lifecycle evaluation]
  P --> K[Signer and key service]
  P --> DB[(PostgreSQL event log and outbox)]
  P --> S[(Encrypted evidence store)]
  DB --> Q[Projections and work offers]
  Q --> A
  DB --> X[Effect dispatcher]
  X --> G[Tool and exchange gateways]
  G --> R[Peers and external systems]
  G --> A
  DB --> H[Checkpoint publisher]
  H --> I[Independent witness]
  DB --> V[Export and offline verification]
  I --> V
```

## Code and deployment boundaries

The reference service is a Rust crate with independently testable modules. Axum routes requests on Tokio. Bounded blocking tasks isolate synchronous database, cryptographic and external calls. Serde decodes versioned messages. Preserve canonical serialization and signature checks across Rust and TypeScript.

The strict TypeScript console, desktop launcher and simulation tools share a Bun build. A desktop installation can run a loopback node. The client must remain separable from that node. A web client uses a secure context and protects its own local keys within its origin. A native client can use platform key custody. A passkey's relying party governs that credential only. A signer on a different device may use a different relying party. Neither an application launch nor a synced passkey grants portable authority.

The signer, witness and watch-only Ironwood receiver run behind separate interfaces with purpose-specific secrets. The offline audit CLI is an independent Rust build and may share schema fixtures with the server. It must implement verification without linking the live reducer.

The API, projector, dispatcher and checkpoint publisher can share a process locally or run separately with narrower permissions. Keep the worker host and offline verifier separately deployable. The verifier takes files and trusted roots without database, administrator access, model or network. Module ownership describes boundaries for enabled capabilities. A minimal installation needs neither a treasury nor a federation service.

| Owner | Responsibility and exclusive writes |
| --- | --- |
| package verification | Isolated build and [evidence checks](proof-packages.md), checker trust catalog, content-addressed reports and revocation of cached findings. No activation rights |
| definitions | Compile declarative packages, immutable lock registry, approved capability manifests and migration plans. Switch active locks only inside the kernel transaction for an approved [change case](process-governance.md) |
| constitution | Formation mandate, ratified chain, office rules, proposal snapshots, tallies and transition plans. One current constitutional head per organization |
| directory | Principal bindings, membership, offices, seats, appointments, roster versions, authority epochs, assignments, grants, trust histories and revocations |
| resources | [Treasury](resources.md) accounts, custody mandates, oracle designations, commitments and reconciliation. Share reservation identities with work |
| kernel | Sole event append and revision allocator. Reconstitutes affected facts and invokes authorization, budgets and proof checks |
| artifacts | Stream quarantined uploads, validate type, classification, encryption, durability and retention before admission |
| work | Objective dependencies, budgets, offers, leases and attempts. Changes of authority or cost pass through kernel |
| effects | Transactional delivery intents, routing, retry, callback correlation, receipts and reconciliation |
| views | Checkpointed read models, search, notifications and current eligibility. Owns no authoritative facts |
| exchange | Credential offers, challenges, evidence normalization, peer binding and disclosure |
| assurance | Proof verification, signed exports, checkpointing and discrepancies |

No module may edit another module's tables. A unit of work passes one transaction to the relevant owners. Model plugins cannot run inside the authority. Capability manifests pin executable digest, typed input/output, allowed effects, required assurance, price bound, resource limits, data destinations and timeout. Execute in a disposable worker with a read-only base, scoped temporary volume, egress allowlist and no host secrets. Sign an execution manifest covering tool versions, model revision if disclosed, input and output commitments, operator and limits. Record unknown attributes as unknown.

## Durable data model

Use realm-qualified composite foreign keys throughout. PostgreSQL partitions and indexes are operational choices. The following constraints are mandatory.

| Relation | Key and correctness constraint |
| --- | --- |
| heads | (realm, object), last revision and digest, definition lock, dependency generation |
| events | (realm, object, revision), unique realm digest, immutable body and detached proof set. Index each typed causal edge both ways |
| requests | (realm, principal, requestId), canonical request digest, terminal receipt and response reference |
| bundles, evidence | (realm, digest), storage version, class, wrapping key reference, retention and availability. No mutable artifact replacement |
| seats, appointments | Unique IDs per organization. Allow at most one substantive seat holder and one effective holder per exclusive duty, scope and instant. Lock relevant roster, duty and authority generations at cutover, admission and dispatch |
| proposals, ballots | Immutable snapshot and unique (realm, proposal, entitlement). Bind each outcome to K and its independently verifiable count |
| memberships, grants, facts | Rebuildable indexes with source event, validity, supporting versions, revocation and coverage |
| attempts, reservations | Unique offer and fence, active owner and expiry, budget buckets and settled operation ID |
| outbox, inbox | Unique realm operation ID, destination, state, retry time, fence and receipt. Dedupe callbacks on peer and delivery ID |
| journal, snapshots | Ordered committed transaction groups, dense leaf indices assigned at checkpointing, immutable event digests, projector generation and verified high-water mark |

Require contiguous object revisions and stable ordering of committed transaction groups. Allocate an opaque group ID and deterministic event ordinal inside the transaction. A durable reader of the commit log emits whole groups in commit order, deduplicates by group ID and allocates consecutive tree indices outside the command path. A local serialized store can order groups directly. Do not infer commit order from timestamps or sequence allocation. Persist the reader cursor, group membership and index mapping together before releasing the source log. If coverage is lost, suspend checkpoints and report the gap. Never bridge it by sorting surviving records. Only typed edges and object chains imply causality. Reject edges to uncommitted or future groups. Apply each group atomically.

Every condition used for authority, including absence of a block or competing appointment, has a versioned scope or range guard. Writers that change a condition advance its guard in the same transaction. Readers for acceptance lock those guards through commit. This orders conflicting decisions and changes consistently with replay. Independent attempts use distinct streams and bind results to exact source digests. Join by those dependencies, then check the final decision revision strictly. Snapshot caches record covered heads, retention coverage and reducer digest. A fresh fold must yield the same retained state and explicit unavailable fields under the [retention contract](protocol.md#information-control).

## Authoritative write

1. Authenticate and bound request bytes. Resolve request key. For an existing identical request return the original receipt subject to current read access. A different digest under the same key is a conflict. Stage and validate immutable evidence before taking database locks.
2. Prepare a candidate from a consistent read, recording all dependency guards and a bounded validity interval. Obtain any remote seal before acquiring write locks. Keep provisional signatures private. A signature alone never proves commitment. Local signing may take place inside the transaction.
3. Use [serializable PostgreSQL transactions](https://www.postgresql.org/docs/current/transaction-iso.html) in the reference service. Lock affected heads and authority, lease, dependency and budget guards in canonical key order. Repeat the deterministic decision locally. Recheck relevant K, roster, duty and recovery epochs, nonce and request uniqueness, expected revision, proof freshness, current grant ancestors, policy and execution limits. Require the exact prepared bytes and still-valid time bounds at the final decision point. On drift discard the candidate, reject stale inputs and never silently rebase a decision. No provider, signer or model RPC while holding these locks.
4. Append the sealed group, links, replay facts and durable request result, update heads and required indexes, reserve resources and write delivery intents atomically. Retry serialization conflicts with bounded jitter, original request and original expected revision. Business refusals are typed outcomes. Access refusals go to protected audit streams without changing the target. After commit sign the commit receipt from that durable result. Retry receipt generation under the same group ID after interruption without reexecuting the command. Only committed groups with completed receipts may enter verified exports. Require the [recovery barrier](operations.md#recovery-barrier) before claiming protected finality or releasing a dependent external effect.
5. Publish views by committed group. Reprocessing a group is harmless. Build replacement generations beside live views, compare digests and atomically switch at equal coverage. Re-check visibility on every result, page, subscription and export.

## Effect discipline

One stable operation ID derives from the committed event digest and effect ordinal. An intent may address one endpoint or a frozen batch of independently receipted items. Resolve recipients through current verified relationships and compare them to the approved audience. A change in audience requires fresh approval. A valid claim or lease grants no external authority.

The dispatch gateway serializes its final release decision with revocations using the same authority guards. It verifies the current worker fence, recovery generation, duty scope, limits, audience and evidence. Commit the attempt and any required durable release record before I/O. If authority changes while waiting for a receipt, recheck it before release. Reject an expired or superseded ticket. A revocation after release cannot recall a request already in flight. Record residual exposure, seek cancellation and reconcile. A connector requiring stronger cutoffs must enforce the fence at the recipient or stay disabled.

Delivery states are queued, leased, sent, confirmed, failed, uncertain and cancelled. Record the send attempt before I/O. Acknowledgment proves delivery. Require the signed or independently reconciled business receipt before marking success. A retry reuses the provider idempotency key. If a crash can hide an external success and the provider has no reliable lookup or dedupe, move to uncertain and require reconciliation. Never promise distributed exactly-once execution. A reversal is another governed effect linked to the original. Bulk work fixes a selection snapshot and reports each row's success, denial or conflict. Cancellation stops undispatched rows.

## Storage and memory

Stream each private object through authenticated encryption with its own wrapped data key. Require the deployment's verified storage acknowledgments before committing its reference. In the replicated profile require two of three independently administered copies, track provider failure domains and verify periodic recovery reads. Restore missing ciphertext by digest. A disconnected or personal deployment must explicitly show weaker assurance. Search through authorized relational projections and PostgreSQL full-text indexes. Optional vector ranking uses a local embedding service and pgvector after access filtering. Never send the index, raw event store or unrestricted credentials to a planner.

## Credential marketplace

```mermaid
sequenceDiagram
    participant O as Organization owner
    participant I as Issuer node
    participant Z as Shielded receiver and Zakura
    participant D as Discovery peers
    participant H as Holder wallet or agent
    O->>I: Signed approval over offer terms
    I-->>O: Listing invoice
    O->>I: x402 payment evidence
    I->>Z: Verify receiver, amount, depth and inclusion
    Z-->>I: Confirmed settlement
    I->>D: Announce provider for signed catalog
    H->>D: Find credential type
    D-->>H: Candidate providers and signed offers
    H->>I: Confirm pinned issuer and current terms
    H->>I: Approve application
    alt Receipt credential
        I-->>H: Deliver a private channel challenge
        H->>I: Return code with signed authorization
    else Age credential
        I-->>H: One-time threshold challenge
        H->>I: Prove predicate locally and submit presentation
    else Custom credential
        O->>I: Independent review and decision
    end
    opt Paid issuance
        H->>I: Settle a distinct issuance invoice
        I->>Z: Verify payment
    end
    I-->>H: Issue signed credential
    H->>I: Optional rating for the completed application
```

See the [marketplace protocol](marketplace.md) for the proof, payment and reputation boundaries. Wallet actions in the diagram require explicit authorization. An agent may find an issuer and check eligibility evidence for a delegated action. A discovery token alone confers no right to submit an application, answer a challenge or make a payment.
