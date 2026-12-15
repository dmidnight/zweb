# Reviewing Zweb's shielded service payments

**Question.** If a customer loses a response after paying for storage, can they recover the same result without making a second payment? This guide exercises a specific paid service on a private pilot. It covers two different failures, an agent losing the reply and a browser losing the reply before the provider restarts.

## Reproduce from a clean commit

Use a disposable checkout on Linux or macOS with Git, a native build toolchain, Rustup and Bun 1.4.5. Record the exact commit. The [dedicated workflow](../.github/workflows/zcash-review.yml) runs this path on Ubuntu 24.04. Use a normal developer account without wallet credentials.

```sh
git clone https://github.com/dmidnight/zweb.git
cd zweb
git rev-parse HEAD
rustup toolchain install 1.96.0 --profile minimal
bun install --frozen-lockfile
bunx --bun playwright install chromium
bun --no-env-file run review:zcash
```

On a clean Ubuntu runner use `bunx --bun playwright install --with-deps chromium` to install system dependencies as well. For a past review check out the recorded commit before installing. Rust builds need registry and pinned upstream Git dependencies on first use. The exercise runs local processes and a virtual passkey in headless Chromium. It needs no Docker daemon, real account, funded wallet, synced chain or live payment endpoint.

A successful run exits zero and writes an unsigned [local report](../scripts/review-zcash.ts) to `.local/zcash-review/report.json`. Check its commit and source digest before comparing results. A failure leaves the run incomplete. A report is evidence of the executing environment's claims. Reproduce it independently. Never upload credentials or raw payment records. The [full release workflow](../.github/workflows/checks.yml) separately checks the wider system. Its published build inventory is unsigned. Verifying a signed candidate also requires the qualified local workspace, retained logs, binaries and independently trusted public keys.

The [DID lease exercise](../scripts/edge-lease.ts) uses a separate static client, a fresh device and a metered node. It verifies the receiver challenge, paid storage, two periods, transaction correction, restart, replay denial and revocation. The receiver uses synthetic evidence. This test makes no claim about mainnet acceptance.

## What to inspect

| Reviewer question | Code and test | Expected result |
| --- | --- | --- |
| Can a retry trigger a second payment? | [Renewal client](../scripts/renew-lease.ts) and [negative cases](../scripts/renew-lease.test.ts) | Reserve before calling the wallet. After a known broadcast reuse its transaction. If the outcome is unknown, stop until the original transaction is reconciled. Changed terms, receiver or conflicting receipts fail. |
| Can a second transaction claim a paid invoice? | [Provider](../backend/src/lease.rs) and [browser drill](../scripts/lease-e2e.ts) | A matching retry or authorized empty lookup returns the original result. Changed terms return 422, a conflicting transaction returns 409, and neither extends service. A revoked grant cannot request another period. |
| What survives a lost reply? | [Browser drill](../scripts/lease-e2e.ts) | The real renewal client retries after a dropped response with one fixture wallet invocation. Next, the browser loses a committed manual payment response. The harness restarts the service, signer and witness with retained storage and browser session. The recovered response header and receipt match the original. The second period adds exactly 30 days. |
| What does the node verify? | [RPC adapter](../backend/src/zebra.rs) and [settlement recheck](../backend/src/zebra/acceptance.rs) | Controlled RPC responses exercise canonical block membership, confirmations, branch changes, transaction substitution and inconsistent evidence. The [observer](../crates/treasury-observer/src/main.rs) separately checks treasury evidence. |
| What is actually encrypted? | [Receiver tests](../apps/orchard/src/main.rs) | Native Rust decrypts a constructed shielded note. Tests check the intended output, amount, receiver and transaction ID and reject transparent activity. The constructed transaction is not a funded or consensus-confirmed transfer. |

## Trust boundaries

- The browser exercises a real local service and its durable state. The [wire fixture](../backend/examples/zec_fixture.rs) stands in for chain RPC and the receiver socket. A mainnet identifier in a test challenge describes the quoted profile. It is not evidence of mainnet use.
- Zweb uses a project-specific [x402 payment scheme](../apps/api/X402.md). It cannot spend from a renewal grant alone. The external wallet must independently approve the provider, terms, fees and spend limits. A crash during an ambiguous wallet call may require human reconciliation. Never resend blindly.
- The provider sees the invoice, recipient, amount, transaction ID and service account. Its settlement record contains private transaction details. An incoming viewing key reveals incoming activity. The service authenticates receipt lookup. A lease response is not a portable, independently verifiable service credential. Cryptographic journal and witness receipts cover their own statements. They do not prove future storage availability.
- A reorganization can invalidate previously observed settlement. Review uncertain orders and reconcile against the active chain. A restart with intact storage does not demonstrate recovery from total provider loss. The current payment path does not claim Tachyon support, post-quantum funds protection or universal x402 compatibility.

## Before relying on this in production

Obtain independent reproduction, review by intended wallet and service maintainers, authorized [funded settlement evidence](settlement.md), incident and reorganization drills, and independent security review. See [launch obligations](post-quantum.md) and the [production decision](production-readiness.md). Do not send funds for this walkthrough. Report sensitive findings [privately](../SECURITY.md).
