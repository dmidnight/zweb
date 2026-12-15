# What an implementation can claim

The specification describes a complete product. Interoperability depends on a small common contract. The reference product must support all listed capabilities, but a deployment only enables what it needs. Scope every claim to a build, declared profiles, tested configuration and evidence. These are combinations of capabilities, never rollout stages.

## Portable core

A conforming authority accepts a versioned definition and a history of typed inputs. It must agree with another implementation on the principal, effective authority, object, action, evidence, event and dependency set. These seven concepts carry the domain meaning. The core includes time and coverage, human authorization, scoped duties and epochs, deterministic decisions and reasons, invalidation, replay, bounded effect intents, receipt deduplication, access controls, correction and export. It supports formation from an already established mandate or a founding agreement and can change definitions under predecessor rules. A minimal constitution may name just an owner, permitted duties, limits, publication rules and the presence or absence of a succession route. No ballot is required for that model.

A human must be able to author, execute, challenge and export a local process without an AI account, blockchain, external identity network or third-party storage. Core verification checks supplied facts and exposes missing coverage and the trust placed in the local authority. It cannot independently exclude a malicious operator rewriting all local copies. The reference stack in [decisions](decisions.md) is one implementation choice. A compatible verifier needs none of its database, transport or framework choices.

## Cryptographic requirements

[D36](post-quantum.md) applies to every deployment claiming public conformance, including core alone. Require ML-DSA-65 for Zweb authorization and ML-KEM-768 for recipient key establishment. Reject unsupported suites, key substitution and missing proofs. Witness quorums add independently held keys. The web wallet also checks WebAuthn user verification locally. No optional profile can lower this requirement.

Any wallet implementation must meet the [DID wallet contract](did-wallet.md). Create the identity and hold keys locally. Each linked device proves possession of independent keys and exercises only its delegated rights. A synced passkey, a provider account or a copy of a QR invitation alone grants no rights. Each DWN verifies the DID, current authorization and request without contacting the original wallet vendor. A verifier that only consumes evidence need not implement a wallet.

The reference product must pass the [wallet independence exercise](acceptance.md#wallet-independence). Specify which services a disconnected client can use, what evidence it retains and which actions require fresh network state. A provider outage can prevent retrieval of the last copy of a file. It cannot reassign the DID.

## Assurance policy

Every realm declares a signed minimum policy, per-action overrides that can only strengthen it and a registry of allowed destinations. Effective restrictions are the intersection of the current realm floor, constitutional limits, applicable definition and live grants. An unknown required capability or unprovable condition cannot enable an action. No runtime fallback to lower assurance.

- **Governed** is the default. Publication requires an independently authorized person distinct from the author and controllers of drafting agents. Controller history, not account count, determines accountability. Require a viable replacement and recovery path to claim institutional continuity.
- **Self-managed** must be explicitly selected at formation. An authenticated owner may sign their own or their agent's low-risk internal process revision with a fresh, explicit human origin proof. Eligible work is limited to internal, reversible, nonprivileged record transformations with no external effects or change to access, retention, protected classes, credentials, money, leadership, governing rules or assurance. Check the transitive capabilities of all reachable steps, including triggered workflows and imports. Unknown impact disqualifies. Record first-party approval visibly on every receipt and export. This exception cannot approve a deployment, constitutional amendment or change of G. A sole operator can use preauthorized capabilities but may have no qualifying publisher for a protected change. Freeze that change until a genuinely independent appointment through an existing mandate. Never allow changing the classification of the same proposal to escape rejection.

A separate runner, different model family, different upstream source and separate accountable controller establish different properties. Report each as established, failed or unknown with supporting evidence. Never substitute one for another.

## Technical evidence levels

The [four cumulative levels](proof-packages.md) are independent of the distinction between governed and self-managed approval. Core requires standard evidence. Declare the maximum supported level and supported verification methods in the signed deployment manifest. Reject higher or incompatible requirements. The full reference product must support all four levels for its declared formally modeled subset and report unsupported constructs explicitly.

## Additional conformance profiles

| Identifier | Additional contract | Acceptance evidence |
| --- | --- | --- |
| independent-verification | Independently held roots and witness, current authority proof and off-site finality for consequential operations | Omitted revocation, conflicting history, latest accepted head and lost-tail recovery |
| collective | Multiple bodies, delegation, weight snapshots, constituency rules and recovery when quorum is impossible | A18 and quorum cases in A19 |
| agents | Delegated execution, provider restrictions, reservations, placement and governed memory | A04, A11 and parallel work |
| treasury | Resource accounts, custody, independent reporting and reconciliation | A21 and ledger invariants |
| federation | Authenticated partner exchange, portable credentials, controlled disclosures and status | A08 over HTTPS |
| enbox | Federation plus an encrypted mailbox | A08 over both carriers |
| anchoring | Independent verification plus optional public timestamp commitments | Receipt displacement and privacy tests |
| replicated | Independent object failure domains and repair | Clean recovery with one provider unavailable |
| high-availability | Independent verification, replicated storage, failover and recovery procedures | A09 including region loss and receipt reconciliation |
| disconnected | Local dependencies, controlled transfer and stale-authority handling | Partition, replay and expiry tests without external calls |
| adoption | Existing-system discovery, import, reconciliation, transfer and exit | A25 using an independently supplied dataset |

## Compatibility

Record profile identifiers with exact supported versions and digest locks in the release manifest. Enabled profiles and the assurance floor belong in the governing evidence. Each definition and export enumerates the minimum required subset. Before enrollment, migration or opening an object, resolve the union of requirements and their dependencies. Reject incompatible mandatory versions. Permit opaque preservation of unsupported material only in explicitly incomplete, read-only archives. Never label them executable or independently verified.

The complete reference product must demonstrate each profile and the supported intersections, including a local self-managed factory, a governed disconnected agency and an organization using independent verification with external integrations. A deployment claiming only core must still run the same action and correction semantics, handle expiration, and report unavailable duties honestly. A disconnected deployment cannot claim external finality during a partition without a qualifying independent recorder inside its boundary.
