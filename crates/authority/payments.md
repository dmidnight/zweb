# Hybrid payment consent

`zweb-pay` is an offline, single-writer approval journal. Each spending instruction needs a hybrid signature quorum from the owners or treasury officers and a separate hybrid operator quorum. An observer quorum records settlement. The three rosters cannot share either public key component. The operator must independently check that different people hold those roles.

**Chain boundary.** Explicit `HybridConsentOnly` permits Zweb consent for the current shielded Zcash profile. `RequirePostQuantumRail` always fails. This tool has no spending keys, never broadcasts, and cannot protect a spending key outside Zweb. The Zcash chain, external wallet, deposit receiver and settlement observer retain their own trust assumptions. An installation that still allows a classical wallet path around this journal lacks hybrid enforcement.

## Local exercise

Run from the repository root on macOS or Linux. The tests create isolated keys, use the same mainnet address fixtures as the renewal client, exercise two periods and simulate ambiguous handoff. They never move funds.

```sh
cargo +1.96.0 test --locked --manifest-path crates/authority/Cargo.toml --lib payments::
cargo +1.96.0 test --locked --manifest-path crates/authority/Cargo.toml --bin zweb-pay
cargo +1.96.0 build --locked --manifest-path crates/authority/Cargo.toml --bin zweb-pay --bin zweb-authority
```

## Provisioning and operation

Use the binaries in `crates/authority/target/debug`. Input files use canonical JSON with sorted keys, integer numbers, no whitespace or trailing newline. Keep them in an owner-only directory on a trusted local filesystem. Payment details and the journal are confidential metadata stored in plaintext. Use independent encrypted storage and backups.

1. Provision an authenticated policy for one lease grant or one active vault. Verify each participant's key, office, policy epoch and active status independently of the request. Use a separate `zweb-authority keygen KEYFILE` ceremony per role. Build each quorum from the authenticated public keys using `zweb-authority quorum THRESHOLD PUBLIC...`. Protect the signing devices separately from the journal.
2. Run `zweb-pay init DIR POLICY` once. Use a new absolute directory in a private parent. Independently retain the returned head. A fresh journal has a new random incarnation and an empty budget history. Never reinitialize to clear an unresolved instruction or reset spending limits.
3. Run `zweb-pay prepare DIR HEAD PURPOSE PAYLOAD`. Verify the full intent against the active mandate, current checkpoint, invoice and actual proposed transaction. Each required signer reviews these exact bytes before running `zweb-authority sign KEYFILE INTENT`. Prepared intents expire within 60 seconds. Each binds both key algorithms, purpose, epoch, network, audience, operation, challenge, expiry, prior journal head, complete policy and payload.
4. Run `zweb-pay apply DIR HEAD INTENT APPROVALS`. The approvals file always contains three arrays named `approvers`, `operators` and `observers`. Each holds the proof objects for its role. Leave unused arrays empty. The CLI locks the writer, compares the independently supplied head, verifies signatures, synchronizes the new file and atomically replaces the old state. Only a successful return provides the new head, event digest and payload. Archive the intent and approvals privately. Update the independent checkpoint before proceeding.
5. Only `payments.renew` and `payments.disburse` can lead to handoff. A spending adapter must accept the exact committed payload once, confirm the deadline and active mandate again, validate transaction outputs and fees, and enforce a durable idempotency key. Treat any interruption or uncertain outcome as a stop. Reconcile the original wallet history, transaction and checkpoint before continuing. Never retry a transfer based on elapsed time.
6. Use `payments.record` after independent settlement verification. Use `payments.revoke` to stop new instructions. Revocation preserves existing reservations for later reconciliation. A journal accepts up to 1,024 reservations. Policy changes and replacement journals require separate authority and reconciliation of all prior exposure.

## Wire fields

Policy fields are `network` (Zweb deployment), `audience` (signing wallet), `epoch`, `expires` (Unix seconds), `maxFee` (positive decimal zatoshi string), `assurance`, the three quorums, and `rule`. Each quorum has `keys` and `threshold`. The signed destination is a canonical mainnet unified address with one shielded Orchard receiver. The spending wallet must also validate the receiver and reject transparent paths.

| Purpose | Payload | Signers |
| --- | --- | --- |
| `payments.renew` | Exact [renewal wallet callback](../../scripts/renew-lease.ts) object including provider, invoice, nonce, minimum height, confirmations, expiry, destination, amount, fee cap, cycle and plan. No bearer token. | Approvers and operators |
| `payments.disburse` | Complete [vault payment package](../../backend/src/disbursement.rs) under `zweb.vault.payment/1`. The active vault fingerprint, group key, policy digest and threshold must match. | At least two approvers according to the vault threshold, plus operators |
| `payments.record` | `reservation` (original event digest), `transaction` (64 lowercase hex digits), `fee` (positive decimal zatoshi string) and, only for leases, `serviceUntil` (Unix seconds). | Observers |
| `payments.revoke` | Empty object | Approvers |

For a lease, use a rule with `type` set to `lease`, a canonical HTTPS `provider` origin, `plan` containing `bytes`, `days`, `amount`, `confirmations` and `pool` set to `ironwood`, plus `cycles` (1–12) and `totalLimit` (zatoshi string including fees). Each period requires explicit consent. Only a confirmed period can advance to the next invoice in its renewal window. A changed plan needs a new mandate.

For a treasury, set `type` to `treasury` and provide `realm`, `vault`, `vaultFingerprint`, `groupKey`, `policyDigest` and `dailyLimit` (zatoshi string including fees). Unresolved exports count against the limit indefinitely. Confirmed amounts and actual fees count for 24 hours after reconciliation.

The observer must verify canonical inclusion, confirmations, sender intent, exact output, fee and service dates before signing. This journal verifies the observer authorization, without querying the chain. Protect the current checkpoint outside the journal's restore domain. An attacker who can replace both checkpoint and journal, or operate two copies with independently diverging heads, can defeat the local budget. Multi-host use requires an independent linearizable checkpoint service with fencing and a single idempotent spending boundary.

## Connect the renewal agent

The agent supports this journal through an explicit `--hybrid-wallet` option. This invocation **can spend real mainnet ZEC** when configured with a spending wallet.

```sh
bun run renew --grant /private/lease.json --hybrid-wallet /private/adapters.json
```

The private adapter file contains exactly four absolute paths. Use `wallet` for the [existing spending adapter](../../docs/renew-agent.md), `binary` for `zweb-pay`, `journal` for the initialized journal and `controller` for an independently trusted approval program. The agent pins the selected mode and journal per grant in its SQLite state. Preserve that state and enforce the same mandate in the spending wallet. The original `--wallet` mode remains available to pilot grants.

The controller receives one JSON object on stdin per invocation and has 30 seconds to return one JSON object on stdout. A nonzero exit, timeout, verification error or conflicting checkpoint stops the tick. All messages contain the local `journal` path. The controller gets no bearer token or spending key.

| Action | Request fields beyond action and journal | Expected controller behavior |
| --- | --- | --- |
| `head` | None | Consult an independent latest checkpoint and return an object containing `head`. |
| `approve` | `intent` | Authenticate the mandate and the invoice independently, collect both quorums and return the three approval arrays. |
| `commit` | `previous`, `head`, `event` | Atomically advance the independent checkpoint only from `previous`. Retain `event` for settlement. Return exactly the new `head` field. |

The agent verifies and persists consent before wallet invocation. Reconciliation of an already submitted transaction does not call the wallet. Independent observers still need to approve `payments.record` and advance the external checkpoint before a subsequent renewal. A failure between journal updates requires manual reconciliation. Automatic controller implementation, custody and observer finality remain operator responsibilities.

For a no-funds integration exercise, build the two binaries above with `--release` and run `bun --no-env-file scripts/pq-payments.ts`. The script uses the real renewal agent and both Rust binaries, with a disposable controller, wallet and HTTP fixtures.
