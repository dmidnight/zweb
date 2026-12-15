# Renewable storage with a separate wallet

A renewal grant lets one payment agent ask a DWN to extend a lease for a fixed price, term, capacity and maximum number of periods. The grant cannot sign a transaction. The spending authority stays with an independently configured wallet. The node can correlate payments to the lease. A distinct shielded receiver identifies each invoice without requiring an encrypted memo. Only the Ironwood settlement profile is enabled.

## Set up a bounded policy

1. Open **Storage lease** and approve the desired plan and cycle limit with your passkey. Copy the grant to an owner-only regular file outside this repository and any synced folder. Remove clipboard copies. The token is a secret.
2. Independently verify the exact HTTPS provider in `renewUrl`, including its `/api/lease/renew` path. Check `expiresAt`, `cycles` (1–12), prepaid `plan.bytes`, `plan.days`, `plan.confirmations`, `plan.pool` and `plan.amount`. Set `maxFee` to a positive decimal string in zatoshis. Both amount and fee apply per cycle. The maximum anticipated spend in zatoshis is `cycles × (plan.amount + maxFee)`. A grant is supplied by the provider, so the copy alone is insufficient evidence of consent. Approve those limits and the provider separately in the external wallet.
3. Use exactly the grant fields shown by the wallet and the fee cap. Timestamps use UTC with millisecond precision. The agent accepts only the current DWN storage lease challenge, with one approved alternative and the same terms, invoice and receiver across the order and HTTP 402 responses. Unexpected grant or challenge fields stop the tick before spending.
4. Set grant permissions to 0600. Assign a single payer and a single durable home directory to this lease. Disable parallel human payments. Never allow untrusted content to select the executable, policy or state directory.

A scheduler invokes this command once per check. **With an authorized adapter, this command can spend real mainnet ZEC.** Use absolute paths and a trusted local Bun installation.

```sh
bun run renew --grant /private/lease.json --wallet /absolute/path/wallet-adapter
```

Alternatively, keep one foreground agent running. This command has the same spending authority. Do not run a separate scheduler for the same grant.

```sh
bun run renew --watch --grant /private/lease.json --wallet /absolute/path/wallet-adapter
```

The agent checks every 15 minutes and retries pending evidence every two minutes. It exits when all cycles settle or an error requires review. It installs no background service. Stop it with Ctrl+C. Stopping the process leaves the grant valid.

A five-minute schedule is sufficient for typical terms when using an external scheduler. A lapsed or absent lease may be billed immediately. Subsequent invoices can be requested during the final fifth of the period. Early renewal adds time after the paid-through date. Successful output contains a status and, after payment, the new expiry. Inspect failed runs promptly.

| Status | Action |
| --- | --- |
| waiting | The local renewal window has not opened. |
| not-due-or-blocked | The provider refused a new invoice. Check existing orders, terms and remaining authorization if this persists. |
| pending | The transaction ID is saved. A later tick submits the same evidence again without asking for another transfer. |
| paid | The node's response and x402 receipt match the invoice, transaction, duration, capacity, amount and required depth. |
| complete | All locally authorized periods settled. Disable this schedule. |

## Wallet contract and revocation

The wallet adapter follows the [shielded wallet subprocess contract](../apps/api/PAY-AGENT.md). It also receives `provider`, `invoice`, `cycle`, `cycles` and `lease`. The provider supplies a fresh Unified Address for each period. Independently enforce the approved provider, pool, destination policy, cumulative spending limit, wallet fees and the idempotency key **before** broadcasting. A malicious provider could substitute an address on its own domain. An adapter unable to validate the intended payee should decline. The CLI verifies the adapter's declaration after broadcast and relies on the node for chain observations. It never receives a spending key.

Revoke the grant at the node and disable authorization in the wallet to stop future payments. Stop the scheduler as well. Revocation cannot recall a transfer already in progress. Verify any outstanding payment under the original account. Use a new grant for a changed plan or fee policy.

## Failure recovery

The private journal at `~/.zweb-renewals/leases.sqlite` reserves a period, invoice and recipient before wallet invocation. Preserve this directory. Multiple hosts, snapshots, restoring old state or a replacement grant can bypass local deduplication. The wallet must also deduplicate durably. When an invocation times out without returning a transaction ID, automatic spending halts for that grant. Check the original wallet's history and the DWN invoice first.

A recovery tick checks the saved invoice ID and receiver against the original reservation. If two responses for one transaction disagree, the first stored receipt is preserved and the conflicting response fails. Investigate with the provider and verify the transaction against the canonical chain before continuing. Never delete the journal to clear a conflict.

Only after matching the exact transaction to the interrupted invoice, write the original lowercase 64-character transaction ID alone to an owner-only file and submit it without running the wallet.

```sh
bun run renew --grant /private/lease.json --recover-tx-file /private/transaction.txt
```

If the grant or quote expired, use the authenticated lease screen to reconcile the original transaction. Missing evidence is never permission to send again. In tests, `bun test scripts/renew-lease.test.ts` uses synthetic responses and simulated wallet calls with no funds.
