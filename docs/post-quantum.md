# D36 · Post-quantum launch policy

**Required from the first enrollment. Public release remains blocked.** Every wallet has an ML-DSA-65 signing key in its enrolled browser. The Zweb authority signs with ML-DSA-65. Recipient encryption uses ML-KEM-768. There is no negotiation down to another suite. The Compose service starts with fresh `-pq` volumes. Keep old test data offline. Accounts created without device keys cannot sign in.

These rules cover specific [implemented operations](pq-operations.md). They do not establish end-to-end security for every service. Use disposable data and keep real funds out of tests.

## Authorization

- **Wallet** — WebAuthn verifies the user. A separate [ML-DSA-65 signer](../crates/device-signature/README.md) signs the origin, ceremony, request ID, challenge, complete authenticator response and device public key. Require both checks at registration, login, passkey addition, command approval and replacement. Pin the enrolled key for subsequent use. Reject missing, substituted and replayed proofs. Bind each approval to the exact command digest.
- **Key custody** — The browser stores independently generated signing seeds and a wallet storage key wrapped under non-exportable Web Crypto keys in IndexedDB. WebAuthn does not synchronize those keys. A malicious page at the wallet origin can use them. Hardware isolation, independently authenticated software delivery and safe session handling require separate evidence.
- **Recovery** — The [wallet kit](wallet-recovery.md) contains encrypted recovery material and the storage key. Require pre-enrollment, an ML-DSA-65 recovery signature binding the new device key and a confirmed replacement passkey. Revoke prior sessions and approvals. Replacing the kit cannot invalidate copies of the storage key. Back up the ciphertext separately.
- **Witnessed authority** — Use independent [ML-DSA-65](https://csrc.nist.gov/pubs/fips/204/final) keys for controllers, successors, recovery holders and witnesses. Count distinct approved signers per quorum. Require a committed successor opening for rotation or the pre-enrolled recovery quorum for loss. Verify the prior head, next epoch, new controller and witness continuity. A quorum adds independent custody to wallet approval. It cannot replace the device proof or transfer an office, treasury share or grant automatically.

## Identity continuity

A [single controller](wallet-identity.md) starts a `did:zweb:solo:I…` history with a precommitted successor. The successor signs each rotation with ML-DSA-65 and commits the next key. Keep the latest public history and a separate trusted head. Two of three successor shares recover the next seed. A fresh [witness checkpoint](identity-witness.md) requires three of four independently pinned responses. It cannot arbitrate competing branches.

A `did:zwebpq` [signing group](../crates/authority/operator.md) commits a policy at inception. Pin the initial network, identifier, authority epoch, suite, successor commitment and witness policy independently. Accept only a valid continuation of the stored head. When a witness policy changes, require outgoing and incoming witness quorums on the same transition. Reject conflicting, retired or rolled-back history. The newest history supplied by a single directory can still be stale.

A future change of identifier must bind the old and new histories, authority proofs, cutoff epoch, policy, audience and expiry. Require independent approval under the preceding rules and proof of possession by the new controllers. Check both witness sets, persist one successor atomically and invalidate affected grants. This is a requirement for future released profiles. It provides no conversion path for test identities.

## Service and release signatures

Require independent ML-DSA-65 keys for each role. Authenticate the expected issuer, key epoch, usage and current head separately from the signed material.

- [Journal](../apps/api/JOURNAL.md) events, transitions and seals verify against a pinned signing history. An [independent witness](../apps/api/WITNESS.md) countersigns checkpoints. [Storage receipts](dwn.md) authenticate specific writes and deletions. Each requires its own pin.
- [Federation](../apps/api/FEDERATION.md) checks signed transport bindings and messages. [Issuer](../apps/api/DCX.md) and [hosted identity](hosted-identity.md) signatures do not transfer account control. Verify each exact `AKP` public key and `ML-DSA-65` algorithm in profiles that use JWK.
- [Treasury approvals](disbursement.md) and observer receipts bind instructions and settlement evidence. The on-chain spending protocol remains separate.
- [Release manifests](release-operations.md#release-evidence) and [review statements](review.md) require distinct independently pinned signing keys. Verify exact file bytes. CI builds and test keys cannot authorize a release.

## Confidentiality

The [private drive](dwn.md) uses a random 256-bit wallet key and AES-GCM for local file and metadata encryption. It has no recipient key exchange. For [sealed recipient transfers](../crates/authority/storage.md), authenticate the recipient's [ML-KEM-768](https://csrc.nist.gov/pubs/fips/203/final) public key, derive a content key with HKDF-SHA384, encrypt with AES-256-GCM and verify the sender's signature before opening. Check the object, version, audience, purpose, policy and recipient against independently trusted state.

Apply that protection to every recipient, replica, recovery export and agent handoff. One weaker route to the same key defeats the claim. Static recipient key compromise can expose recorded ciphertext. Re-encryption cannot recall previous copies. Traffic analysis, session credentials and plaintext endpoints require separate protections.

## Unresolved boundaries

The browser still depends on its origin, WebAuthn authenticator and TLS stack. Libp2p uses separate transport identities. A signed payload cannot protect a compromised endpoint or hide routing metadata. A signed release file cannot authenticate its own initial trust root.

The current CL age proof does not have post-quantum soundness. A signed one-time age fact can hide the date while revealing usage to its issuer. It cannot satisfy a request for an unlinkable private predicate proof. Reject an unsupported proof requirement without disclosing the birthday.

A payment approval binds the order, amount, output, operator, expiry and applicable renewal limits. Zcash consensus, shielded proofs and RedPallas spending keys, including FROST shares, remain external. Decline policies requiring post-quantum settlement. Treat any future pool as a new reviewed payment profile.

## Release decision

Run `bun run check:launch`. Each of the nine [launch requirements](../contracts/launch.json) needs reviewed, pinned profile definitions and mandatory end-to-end release evidence. Require independent review of the exact constructions, current standards and errata, randomness, key separation, side channels, recovery and authenticated failure handling. Exercise key substitution, replay, rollback, malicious peers and incompatible successors. Measure real browser, mobile and transport limits and prove recovery outside the original operator's failure domain.

Use [governed evolution](evolution.md) for future changes. Preserve independently authenticated checkpoints and reject unapproved versions. Never infer prior authorization by re-signing an old record. The [release gate](production-readiness.md) also requires full qualification, a matching deployment, a signed manifest and independent approval.
