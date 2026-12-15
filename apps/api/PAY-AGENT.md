# Paying a credential order with native ZEC

A holder opens a credential order, then copies the private grant under **Delegate to an x402 payment agent**. The separate [payer client](pay-agent.ts) handles one order. Only the holder can retrieve the credential. The issuer associates the transaction ID with an order. Only shielded Ironwood payments are supported. Ironwood uses the Orchard receiver type. Treat the receiving address, transaction ID, grant and payment details as sensitive. This custom `exact-zec` scheme uses x402 v2 headers and requires a compatible client.

## Report a payment already made

Add a `transaction` field to the private grant containing the wallet's 64-character hexadecimal transaction ID, without a prefix. Leave `maxFee` blank. This mode never invokes a wallet.

```sh
bun apps/api/pay-agent.ts --txid < /private/path/grant.json
```

## Authorize an external wallet

This command can spend real ZEC on mainnet. Use a single trusted payer. Never authorize both a human and an automated wallet for the same order. Confirm each field independently and approve the fee ceiling before running. The grant has no independent proof of payer consent. A model, remote message or HTTP response must never select the executable, state directory or approved spending policy.

| Field | Required value |
| --- | --- |
| origin | Exact issuer HTTPS origin or local HTTP loopback origin, without a trailing slash |
| orderId, agentToken | The holder's order and private payment capability |
| network, payTo | `zcash:mainnet` and the order's unique Unified Address with an Orchard receiver |
| maxAmount | Positive decimal string capping the payment in zatoshis |
| maxFee | Positive decimal string separately capping the miner fee in zatoshis |
| dcxNonce | Exact 64-character hexadecimal nonce from the reviewed order |
| minHeight, confirmations | The order's earliest acceptable block and required depth as integers |
| expiresAt | UTC ISO timestamp ending in Z, between 45 and 900 seconds away |

Keep the grant out of logs, model prompts and version control. Expiry limits local execution. The issuer enforces its own bearer lifetime.

```sh
bun apps/api/pay-agent.ts --wallet /absolute/path/to/trusted-wallet-adapter < /private/path/grant.json
```

The executable receives one JSON line on stdin containing `pool` set to `ironwood`, `orchardOnly` set to true, `idempotencyKey`, `network`, `payTo`, `amount`, `maxFee`, `expiresAt`, `dcxNonce`, `minHeight` and `confirmations`. It runs without a shell and only with a minimal PATH. The adapter must independently approve the destination and limit, select only Ironwood funds and the Orchard receiver, send all change to Ironwood, reject any transparent or Sapling inputs or outputs, enforce the fee before broadcast, deduplicate the idempotency key durably across all clients, and return one JSON object within 30 seconds. The response must include `pool` set to `ironwood` and `orchardOnly` set to true, `transaction` as a 64-character hex transaction ID and `fee` as a decimal string in zatoshis. The agent checks this declaration and the reported fee after broadcast. It cannot inspect wallet coin selection or reverse a payment. Use an adapter that enforces these rules before broadcast. Spending keys stay in the external wallet. A chain node alone cannot authorize a payment.

## Crash recovery

The client records the order and recipient in a private SQLite database under `~/.web5-zec-agent` before invoking the wallet. Do not delete, roll back or share this directory between unrelated users. After a lost HTTP response, a repeat invocation can submit the stored transaction ID without invoking the wallet again. If the wallet timed out, check its own history. Use `--txid` to recover a known transaction. Missing evidence does not establish that funds were never sent. A different host or a restored database can bypass local deduplication, so wallet-side deduplication is essential.

HTTP 202 means the issuer has yet to verify the payment. Monitor the original order and reconcile there. Once issued, the client compares the response header and body to the submitted transaction, amount, network and required depth. The client relies on the issuer's chain checks. Never send another payment to resolve an uncertain outcome.

Run `bun test apps/api/pay-agent.test.ts` for isolated policy, wallet subprocess, concurrency and restart tests. The CLI test uses a loopback HTTP issuer with simulated receipts. Tests use no live keys or funds.
