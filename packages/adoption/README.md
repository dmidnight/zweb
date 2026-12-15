# Writer handover

Handover uses current wallet approvals in one organization journal. An owner, reconciler and publisher must be independent people. Historical rows cannot satisfy a process action or activate an old grant. Use only data approved for disclosure to every member of the recipient organization. Preserve external object permissions, evidence holds and erasures separately.

## Admit a complete offline extract

Publish a matching business process first. An owner stages a JSON document in Handover and supplies the fingerprint of the authorized origin public key through an independent channel. The format uses a full version stream for each object from version one. Example shape, with values to replace before use:

```json
{
  "source": "source-namespace",
  "process": "published-family-id",
  "cutoff": "2026-01-01T00:00:00.000Z",
  "controls": {"objects":1,"pendingCents":2500},
  "rows": [{
    "key":"source-key","version":1,"observed":"2025-12-31T00:00:00.000Z",
    "title":"Original title","deadline":"2026-02-15T00:00:00.000Z",
    "history":"Describe gaps and retain a stable reference.",
    "appeal":true,"hold":true,
    "obligation":{"id":"source-operation","provider":"reference","cents":2500}
  }]
}
```

Use UTC milliseconds and USD cents. Use null for an absent obligation. The adapter accepts at most 100 rows. Identical deliveries deduplicate. Conflicting versions, gaps, changed unresolved obligations and control discrepancies block admission. Discard a flawed stage and prepare a reconciled replacement. Do not transfer if unsupported units, fields or duties would be lost.

The source must independently stop accepting writes. After confirming exclusive cutoff, its signing service signs the exact body shown on the staging screen. Canonicalize JSON with lexicographically sorted object keys, UTF-8 and no whitespace. Sign the resulting bytes directly using ML-DSA-65 with an empty context. Submit a JSON object with `body`, `signature` and `publicKey`. The public JWK has exactly three fields, `kty` set to `AKP`, `alg` set to `ML-DSA-65` and `pub` containing the 1,952-byte public key. Encode both the public key bytes and the 3,309-byte signature in unpadded base64url. The fingerprint is `sha256:` plus lowercase hexadecimal SHA-256 of the canonical public JWK.

The reconciler verifies the key independently and supplies the receipt and an evidence reference. A different publisher then signs admission. An active owner can open one fresh review per key. Settlements record a previous provider disposition and never submit payments.

## Exit a Zweb realm

1. Verify the destination realm ID and external arrangements. Resolve active leases, holds on treasury funds, in-flight effects and staged imports. The owner signs the proposal. The source journal rejects changes until cancellation by the owner or finalization by an independent reconciler.
2. Verify the transfer inventory, obligations and deadlines. Final cutoff permanently fences this journal, including membership changes. An approved transfer cannot be cancelled.
3. In the receiving wallet select **Handover → New import → Receive a sealed exit → Show my recipient code**. The wallet derives a realm-specific ML-KEM-768 key locally. Store a wallet recovery kit before clearing site data. For an offline receiver, generate an independent code using the first command below. Keep the resulting 64-byte owner-only seed file on a protected POSIX volume. Share only the public recipient code.
4. In the source wallet paste that code and check its fingerprint with the recipient over a separate trusted channel. Encrypt one copy of the full journal per receiver. An offline verifier and a receiving wallet have separate keys, so they each need a copy. Each export uses a fresh ML-KEM-768 encapsulation, HKDF-SHA384 and AES-256-GCM. Encryption binds the destination realm, recipient, purpose and encapsulation. Review copies open only in the originating wallet and cannot be admitted as a sealed exit.
5. Check the transfer using independent service and actor pins as described in the repository README, retaining the final head and witness key where configured. Each actor pin is the binding fingerprint for the enrolled passkey and ML-DSA-65 device key together. The offline receiver needs no API, source database or model.

```sh
bun packages/adoption/receive.ts keygen target-realm private.seed
bun packages/adoption/receive.ts encrypted-exit.json https://issuer.example target-realm pins.json private.seed
```

6. In the destination Handover screen, verify the journal using the independent root fingerprint and final head. Stage each authorized batch and confirm its source key as reconciler. The receiver checks the source seal, target realm, immutable batch digest and matching definition. The destination publisher approves the new writer generation. Reconcile the resulting references against the independent report before opening fresh reviews.

The journal does not fence unrelated external systems. Handover requires separate transfer of providers, files and credentials. Native cases, mission histories and other records remain archive-only. This path resumes the admitted source batches using fresh assignments. The independent receiver can accept a review duty. More complex native workflows require a separate operational cutover. If any essential obligation lacks coverage, keep the transfer paused.

## Independent review destination

Use this option when moving review duties to a single offline custodian. The source must choose the recipient before exit. The receiver identifier is `review-` plus the 64-character lowercase SHA-256 hex digest of the custodian's canonical ML-DSA-65 public JWK. This target cannot be a generated Zweb realm UUID.

Run the comparison above first. Compare the received duties and open cents against source controls. Confirm the source is fenced and archive pins are independently trusted. Place a private receiving directory on one durable POSIX filesystem with exclusive access and mode 0700. Maintain exactly one such ledger per destination. Never restore an old copy or grant two operators independent writing directories.

Use an independent signer to construct `assignment.json` under the same canonicalization and ML-DSA-65 signature rules as above. See [the executable example](cutover.test.ts) for field construction.

- `mandate` contains the custodian's `publicKey`, `body` and `signature`. The body has type `review.assign.v1`, the final `head`, destination `receiver`, original `source` and record `key`, the new reviewer's public JWK as `reviewer`, and UTC `from` and `until` timestamps. The mandate starts after source cutoff and lasts at most one day.
- `acceptance` contains `body` and `signature` signed by that reviewer. The body has type `review.accept.v1`, the `mandate` digest of the assignment body (including the `sha256:` prefix) and acceptance timestamp `at`.

```sh
bun packages/adoption/receive.ts encrypted-exit.json https://issuer.example review-DIGEST pins.json private.seed assignment.json private-directory
```

Replace the DIGEST placeholder with the custodian key digest. The receiver independently verifies the journal and signed permissions. It accepts one assignment using an atomic create-if-absent receipt per duty. Exact retries return the original result during the approval window. Conflicting writes fail. The receiver cannot execute a payment, infer historical authority, authenticate an expired assignment or dispatch a case effect. Review assignments are retained locally as evidence. No external actions are emitted.
