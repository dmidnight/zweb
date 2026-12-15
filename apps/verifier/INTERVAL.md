# Independent authority interval check

Run `bun apps/verifier/interval.ts evidence.json trusted.json` with Bun 1.4. This command answers two narrow questions under a fixed exclusive-seat rule. Was the named actor eligible for a specific duty immediately before a particular decision group? Does that same appointment and authority generation remain eligible at the supplied cutoff?

The inputs are external attestations. This format is separate from the application’s wallet journal. A passkey signature, membership snapshot, old export or a list of selected appointment receipts cannot supply this evidence. The workspace service currently has no producer for these independent declarations. The verifier never fetches a missing proof. The [executable test vectors](interval.test.ts) generate test-only signatures.

## Trust and use

The reviewer provides a separate trusted JSON file containing exactly these fields.

| Field | Value |
| --- | --- |
| `authority`, `witness`, `status` | Distinct independently authenticated ML-DSA-65 public JWKs with exactly `kty` set to `AKP`, `alg` set to `ML-DSA-65` and `pub` encoding the public key. Verify operator independence separately. |
| `query.scope` | Object with realm, seat, duty, unit and policy. Pin one disjoint scope unit and the exact policy digest. |
| `query.binding` | Object with appointment, actor, epoch and generation. Identify one appointment, its grant epoch and recovery generation. |
| `query.index`, `query.action` | Zero-based decision position and digest of the exact independently reviewed action. |
| `root`, `size` | Independently retained Merkle root and positive group count through the comparison horizon. |
| `cutoff` | Inclusive comparison clock bounds as earliest and latest integer ticks. Supply the correct checkpoint and trustworthy clock bounds for the question asked. |

Identifiers use 1–256 ASCII letters, digits or the characters `._:-`. Times, epochs and indices are safe nonnegative integers. Use a single common clock unit. Digests are `sha256:` followed by lowercase hexadecimal SHA-256 of UTF-8 canonical JSON. The [canonical helper](witness.ts) uses compact JSON with recursively sorted keys for this restricted vocabulary. Encode 3,309-byte signatures and 1,952-byte public keys as unpadded base64url. All signed records contain exactly `body` and `signature`. The signer signs the canonical bytes of the body directly. Derive `context` by hashing the trusted scope, and `request` by hashing the object containing query, root, size and cutoff.

## Evidence file

- `receipts` is an array of authority-signed groups in order from genesis. Each body has type `web5.seat.group/1`, context, index, previous, time and events. Previous is null at index zero, otherwise the digest of the previous signed envelope. Time has inclusive earliest and latest ticks. Clock windows must be ordered. Every group has a nonempty ordered event array.
- Compute each leaf as SHA-256 of byte 0 followed by the canonical object containing realm, index and digest of the signed group envelope. Combine leaves using the RFC 9162 tree split and byte 1 for internal nodes. See `intervalRoot` in [the CLI](interval.ts).
- `complete` is the authority’s signed declaration with type `web5.seat.coverage/1`, context, start equal to zero, size, root and through equal to the latest cutoff tick. It attests that all transitions for this exact scope through that time were recorded.
- `checkpoint` is the independent witness’s signed declaration with type `web5.seat.checkpoint/1`, context, authority equal to the authority public JWK digest, size, root and through equal to the same cutoff. A trusted independent observer must retain and compare checkpoints. A witness signature cannot detect suppression before inclusion.
- `historical` and `current` are status-source signed bodies with type `web5.seat.status/1`, request, mode, at, start, end and status. Mode is historical or current, matching the enclosing key. At is query.index for the pre-decision state and size for the post-prefix state. The interval [start, end) must contain the entire applicable clock window. Status is active, revoked or unknown. Missing or stale status gives no positive authority verdict.

## Strict event vocabulary

Each event has a type and only the extra fields given here.

| Type | Extra fields and semantics |
| --- | --- |
| tick | None. The authority attests no relevant change in this group. |
| appoint | binding, start, end. The seat must be vacant. Appointment IDs cannot repeat. The first epoch is 1 and the initial generation is 0. |
| revoke, vacate | binding. End the exact appointment and increase the epoch. |
| suspend | binding. Suspend eligibility and increase the epoch. Explicitly vacate before a fresh appointment. |
| restoreFence | generation. Advance the recovery generation by one, clear the seat and increase the epoch. |
| approve | binding and action digest. Check the target decision against the pre-group state. Exactly one approval must occur in the target group. |

Every appointment advances the epoch by one. Group changes take effect together after evaluating the target approval. A revoked or vacant appointment cannot authorize. An expired term cannot authorize even if no timer event arrived. Any clock uncertainty crossing a term boundary prevents a positive finding.

Exit 0 means both duty eligibility checks passed. Exit 1 indicates a contradiction or a denied finding, including a valid historical decision followed by a later revocation. Inspect both fields. Exit 2 means insufficient evidence and exit 3 covers invocation or trust-input errors. The result makes no claim about identity proofing, external action delivery, full authorization policy, physical truth, automatic restore safety or absent dependencies outside this single-seat rule. Do not apply this verifier when delegated authority, changing rules, multiple units or key rotations could affect the decision. Those need additional independently verified evidence.
