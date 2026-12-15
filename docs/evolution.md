# Protocol evolution and the public launch boundary

**Decision D35 · Public issuance is closed.** The current wallet is a private pilot. No user should have to abandon an identity, trust a silent algorithm change, or accept a weaker proof to keep their records. The first public release requires the [post-quantum floor](post-quantum.md) and migration tests below. The [launch inventory](../contracts/launch.json) records blockers. Its names are local policy labels, never identifiers on the wire. This decision supersedes conflicting assumptions in older profiles.

## What survives an implementation change

| Invariant | Replaceable implementation |
| --- | --- |
| Control follows a verified, ordered history from a trusted inception. Conflicting successors freeze action. | DID method, KEL encoding, key type, discovery network, witnesses |
| The [wallet](did-wallet.md) retains its DID across changes of app, device and storage host. A device grant cannot expand when moved. | User verification mechanism, pairing transport, relay, discovery gateway, DWN operator |
| Evidence is exact bytes, purpose, issuer, scope, evaluation time, dependencies and a verifiable chain of custody. | Hash, signature, timestamp provider, disclosure proof |
| Authority comes from the effective predecessor rules. Identity, office, delegation and proof of a claim are separate. | Constitution, voting model, workflow language, runner |
| Each portable decision can be replayed under the exact rules that decided it. | Database, VM, compiler, projection, user interface |
| A side effect has one stable operation ID across retries and upgrades. Unknown settlement is reconciled before another attempt. | x402 scheme, chain, pool, fee schedule, treasury |
| Private records have an owner-authorized export, restore and re-encryption path. Disclosure is explicit. | Host, replica set, envelope, key provider |

The semantics above are the compatibility promise. No central Zweb administrator, maintainer, DHT majority or token vote may replace a user's root. An organization may decide its own acceptance policies under its constitution. A fork chooses its own namespace and trust roots. Neither branch inherits the other's authority by naming it.

## Exact profiles

A profile is an immutable specification plus its closed schema, conformance vectors, resource limits, cryptographic suites and dependencies. Pin the content digest of this bundle with its name. A label alone is ambiguous. Each new profile defines its exact byte grammar, signing domain, audience, key uses, expiry and clock policy, limits, replay scope, critical extensions, errors, recovery and retirement. Changing any validity condition, accepted value, signed byte, default, side effect or meaning requires a new profile. A patch can correct prose or implementation behavior without changing valid transcripts. No package version, network advertisement, remote schema URL or database migration defines validity.

Keep protocol families separate. Routing, identity, witness, envelope, credential, proof, status, payment, governance and evaluator can evolve independently. A signed transaction selects a closed composition of exact dependencies. Combinations require explicit positive tests. Never infer compatibility from matching major numbers. Unrecognized requirements produce unsupported, no side effect. Preserve unknown optional data only as bounded opaque bytes inside a signed extension container whose semantics explicitly permit ignoring it. An extension affecting authority, privacy, cost or interpretation is always critical. Never bolt a critical flag onto a parser that ignores it.

### Deterministic bytes

For new portable JSON objects use restricted [JCS](https://www.rfc-editor.org/rfc/rfc8785) with UTF-16 member ordering, UTF-8 and no Unicode normalization. Require exact canonical bytes at ingress. Reject BOM, duplicates including escaped aliases, lone surrogates, floats, negative zero, unsafe integers, whitespace variants, nesting beyond 64 edges or objects over 1 MiB. Use decimal strings with a profile-specific grammar for amounts. The initial structural digest is SHA-256 over ASCII profile, one zero byte and the canonical object. The local expected profile is mandatory. Embedded profile must match. A typed digest records the hash family. A new hash requires a new verifier and overlapping commitments before deprecation. The structural digest alone never authorizes a signature.

[Shared byte vectors](../contracts/portable-vectors.json) cover the Rust and TypeScript implementations. This codec is additive. Existing wallet journal hashes use different rules including numeric array-index key ordering. Preserve all original bytes with their original verification algorithm. Never convert a legacy digest to a new one by changing its prefix. Verify and quarantine ambiguous legacy records before attaching a new countersignature.

## Choosing a version

1. Authenticate the peer's capability assertion under an already trusted authority and bind a fresh challenge, audience, network, purpose, policy epoch, expiration and exact profile digests. A first encounter needs an independently trusted root and a pinned bootstrap floor. Advertise only necessary capabilities.
2. Apply the intersection of constitutional, organization, user, local software and previously acknowledged minimum requirements. Use explicit ordered lists of allowed complete profiles per purpose. Do not compare algorithm names or count bits to infer strength. Reject lower epochs, conflicts at the same epoch, expired evidence, duplicates and missing dependencies.
3. Pick the first mutually supported profile in the authorized order. Bind both advertisements, the choice, issuer, audience, epoch, challenge, operation ID and terms to the authenticated transcript, ciphertext associated data and receipt. A timeout, invalid signature or mismatch cannot trigger fallback. A changed selection requires new consent. Retries preserve bytes and operation ID.
4. The authenticated policy sequence and selected minimum survive restarts and backup restores. Reconcile with independent checkpoints before resuming from stale storage. Unknown future objects remain exportable but cannot grant authority. Report historical validity, current acceptability and completeness independently.

The [selection model](../packages/protocol/policy.ts) exercises policy after authentication. It does not authenticate the peer. It is forbidden to use its output alone as consent.

## Governing changes

Use the governed change process itself. A proposal pins predecessor policy, proposed bundle, affected populations, privacy and size impact, test evidence, migrations, recovery exercise, activation checkpoint, sunset and emergency contacts. Publish test vectors and require independent implementations to agree on both acceptance and rejection. Record human approval from authorized predecessor offices, independent security review and evidence of functioning recovery. Neither a proposed policy nor a new key can approve itself. A registry publication is a proposal until locally adopted.

Each profile proceeds through experiment, candidate, active for writing, verify-only and retired. A quarantined profile immediately stops new authority and disclosure. Retired bytes remain available to an isolated archival verifier with their historical assumptions. If the last acceptable suite fails, stop and recover. Never automatically lower the floor. Local veto is immediate. Reopening needs predecessor-authorized fresh evidence or a previously established independent recovery mandate.

Activation is at an exact witnessed boundary, never whichever binary starts first. During overlap, readers validate both histories and writers emit one authoritative operation. A secondary encoding references that operation and cannot create a second spend or approval. Replay against both implementations before switching. Roll back software only to a reader that understands every committed event and still enforces the floor. After activation, change history by a successor transition or explicit compensation. Never truncate, double-sign conflicting heads or turn back the epoch.

## Required migrations before public launch

| Family | Required drill |
| --- | --- |
| Identity and witnesses | Exercise last supported rotation, lost device, old and new witness quorums, fork and disconnected old reader. Require the continuity protocol in [D36](post-quantum.md). |
| Wallet and device authority | Repeat the [wallet independence exercise](acceptance.md#wallet-independence) with a replacement client. Preserve the DID, authorization limits, revocations, pinned history and ability to verify earlier receipts. Replacing a passkey relying party requires fresh local enrollment. Never import its account, cookies or synced passkey as proof of DID control. |
| Discovery | Keep routing separate from payload protocol. Advertise distinct streams on the same overlay when possible. For a new lookup key, dual publish, query and deduplicate by verified history. Never use a DHT timestamp or replica count as authority. Test cold retrieval and revoked stale advertisements. |
| Storage | ZDW1 ciphertext IDs refer to exact old bytes. Re-key into a new authenticated envelope and new ID. Privately bind old and new commitments, compare recovered plaintext locally, collect independent quorum receipts, test restoration and retain deletion high-water marks before retiring old copies. Replica copy is insufficient. |
| Federation | Replace expiring root-bound transport chains with authenticated root transitions and bounded history pages. Require proof of continuity back to the reader's pin. A compact checkpoint cannot silently bootstrap authority. Retain deduplication across epochs. |
| Governance | Archive genesis bytes, definition, schema, rule tables, evaluator semantics, policy and dependencies. Pin the evaluator separately from build provenance. Migrate at exact revision and head with old and new state roots, deterministic transform digest, signed exceptions, witness and a disposition for every in-flight case. Missing old evaluator means unavailable replay. Never execute an old case with the latest reducer by default. |
| Credentials and proof | Bind issuer authority independently of origin, schema digest, proof suite, status and challenge. Test status history, expiration, selective disclosure and explicit reissuance. A signature upgrade cannot repair a compromised original claim. |
| Marketplace and treasury | Bind offer digest and revision, exact receiver, terms, settlement verifier, network, pool, expiry, fee ceiling and renewal limits before consent. Keep old verifiers for open orders. Reconcile incompatible upgrades manually. Require fresh approvals for changed terms or treasury keys. A new branch cannot authorize automatic re-signing or rebroadcast. |

Exercise old/old, old/new, new/old, new/new, malicious negotiation, interrupted migration, restore from each side, stale or partitioned peers and independent cold verification. Require positive and negative fixtures at every limit. Current implementation ceilings include 1,024 identity events, 1 MiB KEL replies, 128 federation entries and 16,384 inline storage IDs including tombstones. [Folder transfers](dwn.md#folder-transfers) use separately stored records and can span many bounded requests. Replace lifetime ceilings with bounded authenticated segments or successor epochs. Keep per-request limits. Never drop tombstones or old pins to regain capacity.
