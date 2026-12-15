# Governed shielded disbursements

A [provider vault](provider-vaults.md) has a named human roster, an immutable signing threshold, a fingerprint of its incoming viewing key, a RedPallas group key and a rolling spending ceiling. The workspace service records decisions. A separate threshold wallet owns the actual signing shares. A quorum of external key holders can bypass application controls if they sign outside the approved procedure. Use independently administered devices. Keep the signing tool, observer and wallet under distinct control.

## Propose, approve and release

All operations use authenticated JSON POST under `/api/treasury/spend/` with a fresh WebAuthn user verification and ML-DSA-65 device approval bound to the precise command. Read the current officer view from `/api/treasury/status`. Every transition returns a spend object under `spend`.

1. A current signer submits `propose` with realm, vaultId, recipient, amount, maxFee, reason, expiryHeight and expiresAt. Use an Orchard-only mainnet Unified Address, positive decimal strings in zatoshis, a trimmed reason of 1–240 characters, an integer consensus expiry height and a UTC ISO timestamp within 24 hours. The initiating signer counts as the first approval. Check status before resubmitting an uncertain proposal. A fresh proposal is a distinct request.
2. Other signers each call `approve` with realm, vaultId, id and digest. Compare the recipient and amount independently with the source obligation. The service requires distinct controllers, the current constitution, current appointment epochs and a live active vault. The approved package digest is `sha256:` followed by the lowercase hexadecimal SHA-256 of the canonical UTF-8 JSON package. All keys in the flat payment package sort lexically.
3. Any current named signer or owner can `cancel` with those same four fields before export. A frozen vault blocks routine proposals, approvals and releases. The only exception is a fresh [succession sweep](provider-vaults.md#changes-and-recovery) bound to the pending approved successor ID and its exact shielded address. Each step rechecks that destination, current predecessor signing authority, successor enrollment and observer pin. The payment row records the successor as `migration`. The signed payment package retains its existing format and binds the destination address. Existing pre-export reservations can still be cancelled and exported obligations can still be reconciled.
4. A current signer authorizes `handoff` with the same four fields. This checks the quorum and remaining policy ceiling again, requires a synchronized Zcash node, verifies an expiry 1–1440 blocks ahead and pins the configured settlement observer. Only one release is accepted. Retrieve the identical package from the exported row in status if the connection fails.
5. On each independent signing device verify the authenticated exported status and exact digest against the proposed PCZT. Never trust an exported JSON file alone as evidence of approval. Check expiry, network, recipient, amount, maximum fee and change. Maintain a durable per-instruction signing journal and reuse the same proposed transaction on retries. Do not sign a second transaction for the same obligation. A local cancellation cannot retract a released package or a transaction in flight.
6. Reconcile with the independent signed observation below. The server never broadcasts a transaction. Expiry prevents new approval or signing. An exported instruction remains reserved until reconciliation, even after expiry or succession. A missing observation requires investigation rather than a replacement payment.

The ceiling is enforced per vault across all open reservations including fees, unresolved exports and actual reconciled amounts plus fees in the preceding 24 hours measured from reconciliation. The agent purpose uses the same human signing threshold and a separately funded vault. No machine can authorize or sign through this endpoint. The ceiling is a policy limit and says nothing about chain liquidity. Pay attention to aggregate organizational budgets across multiple vaults.

## Independent settlement observation

Set `ZWEB_OBSERVER_JWK_FILE` to an absolute path to a trusted, read-only, regular JSON file containing the [independent observer](../crates/treasury-observer/README.md) public JWK. Require exactly three fields. Set `kty` to `AKP`, `alg` to `ML-DSA-65` and `pub` to the 1,952-byte public key in unpadded base64url. No group or world write permissions are allowed. Pin the file through an independent deployment channel. Key replacement affects future releases. Retain access to the original observer for unresolved exports.

The observer independently validates the exact transaction against the exported package, including source, recipient, amount, fee, expiry and return of change. It signs the following object with ML-DSA-65 over canonical UTF-8 JSON.

```json
{
  "profile": "zweb.vault.settlement/1",
  "digest": "sha256:<package digest>",
  "transaction": "<64 lowercase hexadecimal txid>",
  "fee": "10000"
}
```

An authorized officer submits `reconcile` with realm, vaultId, id, digest, transaction, fee and signature (4,412 unpadded base64url characters encoding the 3,309-byte ML-DSA-65 signature). The service verifies against the public key saved at release, checks the fee bound and independently requires a shielded transaction on the active Zcash mainnet chain, mined after handoff by expiryHeight, with configured depth of at least ten confirmations. Each txid can settle only one outgoing instruction. The receipt retains the signature and chain evidence. Shielded contents rely on the trusted observer. Inclusion alone cannot verify a hidden recipient. Monitor deep reorganizations and suspend affected custody operations during investigation. No automated reversal or release of uncertain exports is implemented.
