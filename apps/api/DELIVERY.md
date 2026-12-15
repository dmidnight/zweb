# Signed delivery worker

Use an independent worker with a separately controlled machine key and mTLS certificate. The authority records release before the worker performs network I/O. Every delivery route pins an immutable destination and an ML-DSA-65 receipt key. Execution requires a recipient that implements the protocol below. There is no generic HTTP success fallback.

## Provision

1. Obtain the HTTPS endpoint and public ML-DSA-65 receipt JWK (kty, alg and pub only) directly from the provider through an authenticated channel. In **Delivery**, register the effect ID, destination and public key as owner. Use a new ID for a new key or endpoint. Denied effect steps use the dedicated `decision-notice` route.
2. In **Process studio**, assign this effect ID to a human step. Publish through independent review. Each approved delivery releases the case ID, action, outcome and the evidence entered on that step. Use opaque references when needed. Do not place secrets in approval evidence.
3. On the delivery machine run `web5 keygen /private/path/worker.json`. Keep the private file on that machine. Give the public key to an owner for a distinct workload under a controller independent of the authorizer. Grant role `runner`, the explicit permitted case IDs and actions `dispatch.claim`, `dispatch.release` and `dispatch.receipt`. Complete this before the person authorizes the delivery. Roster or policy changes can invalidate outstanding unissued intents.
4. Supply a local JSON settings file with `origin` (authority HTTPS origin), `realm`, `endpoint` (exact provider HTTPS URL), `keyFile` (machine JSON path), `cert`, `key` and `ca` (PEM paths for the client certificate, client private key and provider CA). Use mode 0600 on both private key files. Run this process on a separate host with egress limited to these two services. Do not accept settings from journal content or model output.
5. List work with `web5 dispatch settings.json`. To execute a selected delivery run `web5 dispatch settings.json CASE_ID EFFECT_ID`. This can perform a real external action. Verify the precise endpoint, case and effect before executing.

## Provider contract

Use TLS 1.3 with mutual authentication. Authorize the client certificate for the expected authority and effects. A POST sends JSON with `operation`, `kind`, `caseId`, `action`, `outcome`, `evidence`, `fence` and `release`. The `Idempotency-Key` header equals the operation. Atomically deduplicate using this key. Refuse different request bytes under a previously seen key. A release can be in flight when authorization changes. For stricter cutoffs, require additional recipient-side checks before applying the request.

Return status 200 with a JSON business receipt under 16 KiB. Include `operation`, `digest` (hash of POST payload), `outcome` (`confirmed` or `cancelled`), `reference` (1 to 256 characters) and `signature`. Sign the receipt excluding its signature using ML-DSA-65 and encode the 3,309-byte signature as unpadded base64url. Use the deterministic sorted JSON from [the kernel](../../packages/kernel/index.ts) for signature input and its `hash` function for payload digests. See [the dispatcher](../../backend/src/dispatch.rs) for response validation. HTTP acknowledgment alone cannot confirm business success.

## Recovery

The CLI makes at most one POST per release. A transport failure, lost response, invalid signature or competing state change leaves release uncertain. Rerun the same command to perform only a GET with `?operation=` and the encoded key. It must return the same signed terminal receipt. Never automatically resend on a missing response. If the release crashed before POST, the provider must independently investigate and durably fence the operation before certifying cancellation. A revoked worker cannot publish, so provision an independent replacement with receipt authority. A prior delivery invalidated by a later correction requires provider reconciliation. Only a signed cancellation can clear a confirmed superseded delivery. This adapter cannot undo irreversible effects or create a compensating business decision on its own.
