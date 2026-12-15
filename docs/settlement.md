# Recheck shielded settlement

Use this read-only command to reconcile four **already paid** mainnet orders on one provider installation. It cannot submit payments or modify an order. Use it again after a chain warning or recovery. Never resend funds to make a failed check pass.

## Inputs and trust

Use the same independently administered [Zcash node connection](../apps/api/X402.md), operator receiver and [provider vault receiver](provider-vaults.md) as the issuer. The isolated receiver reads incoming viewing keys. The verifier only needs the private receiver socket, authenticated RPC connection and public policy. A compromised receiver or node can lie. Repeat on independent infrastructure for independent confirmation.

Collect the following four records from the original authorized sessions. Use a controlled test account and preserve evidence of the approved quotes independently of the issuer. Capture only these fields, never a HAR file or authentication headers.

| Record | Expected observation |
| --- | --- |
| `listing` | Marketplace listing fee accepted by the default receiver |
| `purchase` | Credential payment to the independently pinned provider vault |
| `lease` | First DWN lease accepted by the default receiver |
| `renewal` | Later payment from the same account extending that lease, with the same plan and no gap |

Each record has three JSON objects.

- `required` is the original decoded 402 challenge, also available as `order.required` on the quote.
- `receipt` is the final HTTP 200 response's `receipt` object, equivalent to the decoded PAYMENT-RESPONSE header. Pending responses are insufficient.
- `retry` is the receipt from a second read of the **same paid** invoice using the same wallet session. Submit an empty JSON object to the original same-origin payment path after settlement. Send no payment header or wallet transaction. Use the account holder session for a paid lease. Save the first lease receipt and retry before renewing.

Store each record in a private 0600 file outside the repository with these three keys. The files contain linkable payment metadata. The following command assembles the four files in memory. Keep the terminal and shell tracing private.

```sh
cd /private/path/to/observations
umask 077
bun -e 'const input = {}; for (const key of ["listing","purchase","lease","renewal"]) input[key] = await Bun.file(key + ".json").json(); console.log(JSON.stringify(input))' > batch.json
```

The verifier accepts up to 128 KiB via standard input. Use a protected file redirection. Never put the payment records, RPC credentials or keys in command-line arguments.

## Run

Export the canonical HTTPS service origin with no trailing slash as `ZWEB_CHECK_ORIGIN`, the provider receiver fingerprint (64 lowercase hexadecimal characters) as `ZWEB_CHECK_VAULT`, and the approved credential price in integer zatoshis as `ZWEB_CHECK_PURCHASE_ZATS`. Obtain these from the reviewed provider policy, independently of the batch. The existing web service supplies `ZWEB_LISTING_ZATS`, `ZWEB_LEASE_ZATS`, `ZWEB_LEASE_BYTES`, `ZWEB_LEASE_DAYS`, `WEB5_ZEC_CONFIRMATIONS`, `ZWEB_ZCASH_RPC_URL`, `ZWEB_ZCASH_COOKIE_FILE` and `WEB5_ORCHARD_SOCKET`. Use the approved prices, quota and duration at quote time when checking historical evidence. For the legacy external adapter, replace the Zakura overlay with `compose.zebra-external.yaml` and retain the matching legacy RPC settings as a pair.

From the repository root on an already configured installation, run

```sh
docker compose -f compose.yaml -f compose.zakura.yaml -f compose.zec.yaml -f compose.vaults.yaml exec -T \
  -e ZWEB_CHECK_ORIGIN -e ZWEB_CHECK_VAULT -e ZWEB_CHECK_PURCHASE_ZATS \
  web zweb-node settlement-check < /private/path/to/observations/batch.json
```

For a native installation set the same variables and use `backend/target/release/web5 settlement-check`. Run `zweb-node zcash-tip` separately to check node synchronization without disclosing receipts.

## Interpret

Exit zero emits a redacted `zweb.settlement-recheck/1` summary with runtime, timestamp, counts and `batchSha256`. This digest binds the exact private batch bytes including any trailing newline. Retain the original batch and summary privately. Reviewers must compare the digest with `shasum -a 256 batch.json` on the retained file and independently repeat the check before signing. Reformatting the file changes its digest.

All four receipts must have reached their recorded depth by the start of the check. The initial tip block must remain canonical through the final read. The command requires distinct invoices, transaction IDs and receivers, matching resource paths, vault and amounts, exact matching retry receipts and two consecutive lease periods. Two complete verification passes independently reread each transaction, check the shielded note with the selected receiver, refresh confirmation depth and require the original canonical block. A later tip may add confirmations. A changed inclusion block, depth below the recorded count or mismatched evidence fails closed.

A failed run requires reconciliation. Preserve the original evidence, check node synchronization, compare canonical history independently and investigate any services already delivered. Reorganization after issuance does not automatically revoke a credential, undo storage or refund a transaction.

The report is unsigned and conditional on the operator's inputs. It cannot authenticate the supplied off-chain fields, prove that a retry was actually performed, identify a payer, establish same-account ownership, prove a credential was delivered, or certify permanent finality. Independently review authenticated application logs, provider status, issued credential and quota before and after retry. Do not treat a synthetic receiver or RPC fixture as funded acceptance. The automated Rust tests exercise rejection of a descendant rollback during decryption, changed inclusion on the second pass, reused evidence, wrong beneficiaries and inconsistent periods without broadcasting anything.
