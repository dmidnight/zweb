# Organization vaults and provider settlement

## Authority and custody

An organization can register multiple segregated shielded vaults. The operator receives marketplace listing fees and DWN leases. The provider receives purchases directly into the selected revenue vault. Paid publication binds an immutable beneficiary to the signed offer. Omit it for free issuance. Each x402 purchase uses a fresh diversified receiver derived from that vault. Never fall back to the operator. Preserve the quoted receiver for outstanding invoices through succession. Stop offering new work on frozen or stale vaults. Old unbound paid listings require withdrawal and republication. External custody shares, viewing keys, signing nonces and wallet seeds never enter a wallet command, public listing, DHT advertisement or marketplace database.

A vault belongs to one realm. A current owner proposes a policy naming distinct human controllers. Each signer confirms the exact policy and independently checks its group key, incoming key fingerprint, threshold, address and operator configuration against the external wallet ceremony. At least two signatures are mandatory. All named signers enroll before activation. The registry verifies the configured receiving endpoint but cannot infer the signing threshold from an incoming viewing key alone. A policy or roster change requires a fresh vault. A removed officer or emergency freeze blocks new business. Successor activation requires a fresh ceremony and approval from the predecessor quorum. Keep the old receiver and its independent scanner online for reconciliation. Moving funds requires actual threshold authorization. A governance vote cannot recover lost shares or neutralize copied ones.

## Registry contract

Use authenticated JSON POST under /api/treasury/. Status is read-only. Mutations require command helper passkey approvals. User IDs are organization actor IDs. Amounts are decimal strings in zatoshis.
- status {} returns {organizations:[{realm,name,owner:boolean,members:[{id,name,roles}]}],vaults:Vault[],payments:[],revenues:[]}. Members must be current persons holding owner, board, director or custodian. Limit data to these officers. Revenue rows {vault,kind,id,invoice,transaction,amount,at,confirmations} describe actual settlements, never spendable balance.
- create {realm,name,purpose,receiver,groupKey,threshold,signers,dailyLimit,predecessor?} returns {vault}. purpose in revenue, operating, reserves, payroll, agent, emergency. receiver is SHA256 of raw 64-byte incoming viewing key in lowercase hex. groupKey is 32-byte normalized RedPallas public key in lowercase hex. threshold integer 2..signers.length, signers array of 2..16 officer IDs. dailyLimit positive decimal string. predecessor optional frozen vault id. The owner may be a signer. The proposal is separate from enrollment.
- Vault includes these fields plus id (UUID), status (pending, active, frozen, retired), digest (sha256:...), address (index zero probe), approvals (array of signer IDs), succession (array of predecessor signer IDs), createdAt, creator. approve {id,digest} by a named signer, succeed {id,digest} by a predecessor signer and freeze {id,digest,reason} by any signer or owner. Returns {vault}. A fresh vault binding is immutable. Pending signup requires all signers.
- Market status includes vaults. Paid publish requires vaultId. A paid offer and application include beneficiary {id,receiver}. Purchase terms under extra.market.vault carry the same fingerprint. Listing fees have no such field. The signed credential carries credentialSubject.beneficiary when paid.

## Operator runbook

The base stack can run without payments. Enable [shielded payments](../apps/api/X402.md) and [marketplace pricing](marketplace.md) before accepting any paid offers. Keep private files outside the checkout. Do not use production keys during qualification.

1. Run the [offline signing ceremony](../crates/treasury/README.md) on separately administered devices. Compare the complete confirmation digest across devices. Map each participant index to a current officer and independently review the threshold, member count, group key and vault fingerprint. Use 2–16 members for this registry. Keep each member file on its own encrypted device. The viewing file contains full viewing authority and must stay off the provider service.
2. Follow the [wallet export guide](../crates/treasury-wallet/README.md) and [receiver provisioning requirements](../apps/orchard/IMPORT.md). Give only the incoming key to the isolated receiver. Set ZWEB_VAULT_KEYS_DIR to the absolute directory containing these keys. The directory must be mode 0700, readable by the receiver UID, with files named by the incoming fingerprint and an .ivk suffix. The separately configured operator key must be distinct.
3. Select **Provider vaults** and prepare the proposed policy. The operator must independently verify the public registry entry against the organization and ceremony before enabling enrollment. Set ZWEB_VAULT_REGISTRY_FILE to the absolute path of the reviewed JSON object. Its keys are lowercase incoming key fingerprints and each value contains realm, groupKey, threshold and signers. The signers array contains the enrolled officer IDs. Keep this registry private to the operator and web service even though it contains no viewing or signing keys. Use a regular file readable by the web service with no group or world write access.
4. For spending, separately initialize the [independent observer](../crates/treasury-observer/README.md). Authenticate its public key outside the application and set ZWEB_OBSERVER_JWK_FILE to the absolute path of the bare public JWK. Apply the observer overlay only when this key is ready. No observer signing key, member share, or full viewing key belongs in Compose.
5. With those variables set, start the configured stack. Omit the observer overlay for receipts only.

```sh
docker compose -f compose.yaml -f compose.node.yaml -f compose.zec.yaml \
  -f compose.vaults.yaml -f compose.observer.yaml up --build -d --wait
```

6. Propose the vault with your passkey. Each signer must verify the receiving address at index zero and the policy against their independent wallet before approving. Confirm that an active revenue vault appears in the marketplace publishing form. Pin the signed beneficiary independently in the [agent policy](market-agent.md) before purchase.
7. Use the [payment procedure](disbursement.md) for spend proposals, approval, external signing and observer reconciliation. A compatible external wallet constructs the PCZT, completes proof generation, extracts the final transaction and broadcasts it. The web node does none of those operations. Each signer should verify the package against their own authoritative approval record.

### Changes and recovery

Freeze the vault before changing appointments or custody. Reconcile open quotes, pending transfers and unsettled exports using their original bindings. Keep historical incoming keys loaded while claims remain possible. After updating the key directory and reviewed registry, recreate the orchard and web services with the same overlays and preserved volumes. The receiver loads keys at startup. A replaced bind-mounted file may still refer to the previous inode until recreation.

Activate a successor through the documented approval procedure. Withdraw superseded offers and publish fresh ones with the new beneficiary. Verify the old and new receiving addresses on independent devices. An old quorum retains authority over old funds until a separate threshold transaction moves them. Loss of quorum requires a recovery arrangement set up in advance. Never treat governance succession or an observed income total as proof of available balance.

### Build evidence

Run `bun run check:release --release` in a private test environment. The locked Rust suites include a synthetic Ironwood PCZT and isolated chain observations. Production binaries are built without the wallet fixture feature. Build evidence includes all three treasury executables, their source inputs, lockfiles and the dependencies in the CycloneDX inventory. Real custody requires separate independent review, controlled recovery exercises and validation with the intended external wallet.
