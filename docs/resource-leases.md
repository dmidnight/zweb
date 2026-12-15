# Self-hosted storage and recurring shielded leases

The [DID wallet](did-wallet.md) works without purchasing or registering with a storage provider. A lease buys capacity at a particular node for an authorized tenant. It gives the operator no power to issue identities, register devices or recover file keys. A device must prove access independently of payment. Agents need separate authority to renew, spend funds and access records.

A portable client authenticates the [provider endpoint and key](node.md#finding-storage-from-a-did) before accepting a quote. Bind each invoice to that provider, tenant, exact plan and term. Keep private routing and tenant identifiers off chain. A device can change DWNs under the same DID. Capacity and outstanding invoices remain with the issuing provider. [Verify the replacement copy](dwn-replication.md) before retiring a paid replica.

## Running your own DWN

The local launcher and the default loopback-only Compose stack give private wallets self-hosted storage. Your wallet reports the bytes you use. There is no plan, payment, expiry or lease cap. [Folder transfers](dwn.md#folder-transfers) split large files across requests. Leave room on disk for encrypted records, signatures, staging and backups.

Keep this private configuration restricted to the machine you control. Set `ZWEB_STORAGE_MODE=hosted` before accepting other people's wallets. A public service origin, a trusted proxy, or an explicit storage price or allowance also selects hosted storage. The native launcher defaults to `auto`, which requires a loopback listener and loopback origin for self-hosting. Compose specifies `self-hosted` because the container binds internally and publishes the wallet port only to host loopback.

An operator sharing a node may exempt a specific authenticated owner from metering. For an independent wallet set `ZWEB_STORAGE_OWNER` to the exact verified `did:zweb:solo:…`. For the hosted application, set `ZWEB_STORAGE_OWNER` to the exact local account ID returned as `user.id` by its signed-in `POST /api/session`. This setting selects a billing exemption within the application. It cannot establish control of a DID. Never accept an unverified tenant string as owner proof. The server does not elect the first account as owner. Reconcile any outstanding payments and revoke renewal grants before changing modes. A change in mode preserves previous receipts and records.

## Hosted storage

For an independent DID open **Storage providers**, verify and add the provider, then open **Storage plan** on its card. Only a current administrator can manage capacity. A node with no free allocation can reject uploads until the lease is active. Check the selected provider, plan, receiver and amount before using your external shielded wallet. Do not send a second payment if the first is unresolved. Use the existing invoice to check the transaction. Once confirmed, sync with that provider again. A policy change invalidates a previously issued DID renewal grant. Review the new policy and authorize a new grant if needed.

Only hosted workspace accounts receive a default 10 MiB allowance. Portable DIDs on shared hosts have zero free capacity unless the operator explicitly configures a positive allowance or designates that DID as owner. The [signed lease commands](did-wallet.md#paid-capacity) use a selected provider and the DID as tenant. A workspace lease does not move to that DID. A confirmed payment increases the byte limit for a fixed number of 24-hour days. Renewal before expiry preserves the unused time. Renewal after expiry starts at settlement. Expiry restores the free allowance and preserves read, export and deletion access.

The service checks capacity for the entire upload at the start and again during transfer. The allowance covers live encrypted records, including file manifests and index pages. A smaller request size cannot bypass the allowance. Staging consumes disk space but does not reserve a lease or increase reported usage. If the lease expires and the selection no longer fits, the service rejects the transfer without publishing a partial folder.

Paid leases are disabled until the operator supplies a shielded receiver, private Zcash node connection and lease price. Use the [receiver setup](../apps/api/X402.md) and [shielded Compose overlay](../compose.zec.yaml). Set the following variables on the provider node. The credential price is independent and can remain unset.

| Setting | Meaning | Default |
| --- | --- | --- |
| ZWEB_STORAGE_MODE | `auto`, `self-hosted` or `hosted` | Native `auto`, Compose `self-hosted` |
| ZWEB_STORAGE_OWNER | Exact solo DID or workspace account ID exempt from hosted metering | Unset |
| ZWEB_FREE_BYTES | Total hosted allowance outside a lease, including 0 | 0 for DIDs, 10485760 for workspace accounts |
| ZWEB_LEASE_BYTES | Total allowance during a lease, greater than free | 104857600 |
| ZWEB_LEASE_DAYS | Period in days, from 1 to 365 | 30 |
| ZWEB_LEASE_ZATS | Exact shielded ZEC amount per period, in zatoshis | Disabled |
| ZWEB_LEASE_POOL | Only ironwood is supported | ironwood |
| WEB5_ZEC_CONFIRMATIONS | Required chain depth, from 10 to 1000 | 10 |

The node uses a distinct diversified receiver per invoice. Order metadata stays off chain. No memo or transparent payment fallback is needed. Selecting Tachyon disables new quotes until an independent receiver and verification path exists for that pool. Drain outstanding invoices before changing the receiver, origin or pool. If the capacity changes, a tenant with an active lease must wait for its expiry before starting a different capacity.

### Admission before payment

The default node limits the signed inner lease command to 16 KiB. It reserves up to 4,096 compact unpaid checkpoints, each with up to 128 replay entries. Eight entries remain available for operations other than status, order or grant requests. A new admission can reclaim an uncommitted price inquiry after ten idle minutes and expiry of all associated signatures. Keep durable rollback protection for withdrawals, invoices, grants and established tenants.

New unpaid admissions and new order or grant requests use separate per-minute limits of 12 per peer and 2,048 per process. Unconfirmed DID quotes issued within 24 hours are limited to 16 per DID and 512 per node. Do not abandon pending payments to work around admission limits. Keep operator capacity for metadata such as transfer proofs, receipts and deletion markers beyond the ciphertext allowance.

## Recovery of paid invoices

An authorized empty lookup or identical payment retry returns the original stored receipt. A different transaction for that paid invoice returns 409. Substituted x402 terms return 422. Neither changes the expiry. The [reviewer walkthrough](zcash-review.md) exercises lost responses and restarts without spending funds.

## Holder and agent protocol

The route examples below describe the hosted application. Its cookie identifies a session within that application only. A portable DWN must verify the holder's proof according to the [DID wallet protocol](did-wallet.md) without requiring that application or its session. A renewal-only grant must remain unusable for storage operations.

Use POST with JSON. The signed-in holder reads `/api/lease/status`. Both status and `/api/dwn/list` return `storageMode`, `usedBytes` and `quotaBytes`. For `self-hosted`, the quota and plan are null and new lease orders and grants return 409. For `hosted`, status includes the effective quota, expiry, renewal allowance, outstanding invoice, last receipt and a plan or null. The plan contains bytes, days, amount as a decimal string, pool and confirmation depth. Request a manual invoice by approving `/api/lease/order` with the exact plan in the plan field. Retrying while the invoice remains open returns it again.

For recurring payments, approve `/api/lease/grant` with the exact plan and 1 to 12 cycles. The node returns a bearer token once, renewal URL, plan, cycles and expiry. Keep the grant private. A grant lets the agent request and settle invoices for this tenant. It cannot access records or spend ZEC. Configure an external wallet separately with a fee ceiling and spending controls. See the [renewal client](../scripts/renew-lease.ts). A trusted scheduler invokes this client repeatedly. No service automatically withdraws funds from a wallet.

- POST an empty object to the renewal URL with the bearer token. The first cycle is available immediately if no lease is active. Otherwise the final fifth of the current period is the renewal window. The grant lasts for the authorized number of periods plus one from issuance.
- A changed plan, exhausted allowance, unresolved different invoice or early request returns 409. The holder can replace the grant or revoke it with a fresh passkey approval at `/api/lease/revoke`. Revocation blocks further agent calls. Payments already transmitted cannot be recalled. The holder can still reconcile a paid invoice.
- POST an empty object to `/api/lease/pay/{id}` for the x402 challenge. A holder uses the wallet session. An agent uses the same bearer token and may only operate on its own invoices. Compare the origin, exact resource URL, invoice, destination, amount, remaining quote time and all plan fields before paying.
- The 402 PAYMENT-REQUIRED and PAYMENT-SIGNATURE formats match the [exact-zec profile](../apps/api/X402.md). The resource is a DWN storage lease and the accepted terms include the lease plan in extra.lease. The 15-minute quote limits initial submission. Sign and broadcast once through the external wallet. Submit the transaction ID with the exact accepted terms. Never rebroadcast in response to a timeout.
- A 202 result leaves the transfer pending. Poll the same payment URL with an empty object. The node checks chain inclusion, confirmation depth, canonical block and decrypted note. A 200 result carries PAYMENT-RESPONSE and a receipt with invoice ID, period dates and total capacity. A repeat submission returns the existing receipt. A confirmed transaction cannot credit another invoice.
- On a mistaken transaction ID, the holder may approve `/api/lease/correct` with id and transaction, then poll again. If the connection failed during submission, the latest expired invoice can also be reconciled before generating a replacement. Only reconcile an already broadcast transfer. Never pay an expired invoice. This exception verifies funds on chain but cannot prove the original broadcast time.

This profile relies on the operator for storage and availability. Confirmation depth reduces reorganization exposure. A later deep reorganization or a payment to a superseded invoice requires operator review. Neither x402 nor the storage receipt guarantees future retention. Keep independent backups.
