# Wallet credential exchange

A new wallet contains no credentials. The issuer is the application origin. Configure a stable HTTPS origin and protect the service signing key and encrypted database together. Changing the origin changes the issuer and invalidates existing presentation checks.

## What the issuer certifies

- **PasskeyEnrollmentCredential** records that an authenticated account approved enrollment using a passkey. Issuance is free. It expires after 365 days and the holder can revoke it earlier.
- **ActiveEnrollmentCredential** records that the issuer verified an active enrollment for the same account. The credential lasts 24 hours and revocation of its input invalidates it. Paid issuance stays unavailable until the operator configures x402. The underlying enrollment must have more than 48 hours left when the order opens.

Neither credential certifies legal identity, an address, employment, creditworthiness or ownership of the paying Zcash wallet. The subject identifier is a stable issuer-local pseudonym, so two recipients can correlate disclosures. Public status lookups disclose the credential identifier to the issuer. Use the configured issuer only if you trust its operation.

## API

All private operations use JSON POST. The holder authenticates through a passkey session. Enrollment, order creation, settlement reconciliation and revocation each require fresh WebAuthn verification and a device ML-DSA-65 signature bound to the command. The payment grant conveys no right to obtain credentials, approve other commands or access an account.

| Route | Result |
| --- | --- |
| `/api/dcx/list` | Returns the current holder's credentials and orders, including sensitive payment grants. |
| `/api/dcx/enroll` | Issues the free enrollment, or returns the existing active one. |
| `/api/dcx/order` | Present the compact token in `credential`. Verify its exact original bytes, signature, local ownership, issuer, type and status before opening an order. |
| `/api/dcx/pay/{id}` | Send an empty JSON object for the x402 challenge. Retry with the order-bound transaction reference in `PAYMENT-SIGNATURE`. The holder receives a credential and receipt. An agent presenting the order-specific bearer token receives only the settlement result. |
| `/api/dcx/reconcile` | Supply order `id` and optionally a `transaction` hash. Checks independent chain evidence for the previously authorized payment. The issuer never resubmits the transfer. |
| `/api/dcx/revoke` | Supply the credential `id`. Cancels open dependent orders and invalidates all derived credentials together. |
| GET `/api/dcx/jwks` | Current and historical public issuer verification keys. Obtain a trusted fingerprint separately for independent verification. |
| GET `/api/dcx/status/{id}` | Send a fresh 32-byte random challenge as unpadded base64url in `X-Zweb-Nonce`. Require a signed response for this credential UUID. |

The export uses compact ML-DSA-65 JWS with a [VC 2.0](https://www.w3.org/TR/vc-data-model-2.0/) payload and [JOSE](https://www.w3.org/TR/vc-jose-cose/) media type. Enrollment type and status terms belong to this application. A verifier must check the issuer, trusted key, algorithm, signature, expected subject and type, dates and current status. The raw export alone cannot prove current holder control. This implementation accepts its own issued credentials only. External issuer trust, interoperable presentation protocols, selective disclosure, and hardware-backed issuer custody remain separate work.

## Signing custody and current status

When the [custody service](../../backend/src/custody.rs) is enabled the issuer delegates ML-DSA-65 signatures over the exact JWS signing input to the DCX signing purpose. Before accepting a result the issuer verifies the signature against the expected public key. A concurrent rotation requires retry with a new key. The service validates the signed key transition chain and records its root identifier in encrypted application storage. Subsequent signing requires that root. Disabling custody or losing the signing service will block issuance. A wallet holder can still list and revoke existing credentials.

Public issuer keys use the [RFC 9964 AKP format](https://www.rfc-editor.org/rfc/rfc9964.html#section-6). Each key has exactly `kty`, `alg`, `pub`, `use` and `kid`. For the key ID append the unpadded base64url SHA-256 thumbprint of the canonical public fields `alg`, `kty`, `pub` to the issuer’s `/api/dcx/jwks#` URL. The current key is last. Protect the initial public key pin independently. Keep historical public keys to check credentials issued before rotation. Offline verification alone cannot establish current status.

The issuer signs canonical JSON of the status document excluding `signature`. Require the exact profile `zweb.credential-status/1`, kind `EnrollmentStatus`, expected `issuer`, credential UUID in `id`, current trusted key ID in `kid` and the fresh request challenge in `nonce`. Verify the ML-DSA-65 signature and require `active` true, `revokedAt` null and `expiresAt` equal to the credential’s unexpired `validUntil`. Discard the challenge after this check. Unknown keys, missing proofs and unavailable endpoints must fail closed. A signer outage prevents public status confirmation even if the holder can still revoke locally.

## Payment safety

The [shielded x402 profile](X402.md) requires an mainnet Ironwood payment using an Orchard-protocol receiver and native ZEC. New payment grants last 15 minutes. The holder can submit the original transaction ID for reconciliation after grant expiry. Expired addresses are never reassigned. The service sends no transaction. Only the paying wallet may authorize a spend.

[A confirmed receipt](CHAIN.md) is unique across orders. Pending transactions block automatic replacement orders. An authorized holder can correct an erroneous ID with a passkey. The service rechecks enrollment and settlement before committing issuance. A second successful retrieval returns the existing result. If an input expires before completion, retain the order and transaction ID for issuer review. No failed lookup justifies a second payment.
