# OpenID enrollment exchange

This adapter implements a constrained profile of [OpenID for Verifiable Credential Issuance 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html) and [OpenID for Verifiable Presentations 1.0](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html). Its only claim is a source account’s active passkey enrollment. A recipient proving control of the newly bound holder key may present this claim. Possession says nothing about the person's legal identity or continued control of the source passkey.

## Setup

1. Use stable HTTPS endpoints as described in [Federation](FEDERATION.md). For each node, sign in, open Federation → OpenID and copy its local issuer fingerprint. Confirm the full issuer URL and key fingerprint through a separate trusted channel.
2. Set `WEB5_FEDERATION_PEERS` to the comma-separated list of approved remote HTTPS origins. Set `WEB5_OPENID_PINS` to a JSON object mapping each remote origin to its enrollment issuer fingerprint, for example `{"https://issuer.example":"sha256:<64 lowercase hex digits>"}`. Restart the service. The wallet and verifier require the issuer's origin and pin. The wallet also needs the verifier's origin in both lists. Verifier trust uses the configured endpoint's HTTPS certificate and explicit user review. The request uses the unsigned redirect URI client identifier profile.
3. Allow signed-in clients to reach the local wallet routes. Permit HTTPS server-to-server access to issuer metadata, the public DCX status endpoint and `/api/openid/wire/*`. Disable access logs containing request bodies, authorization headers or response data. Enforce traffic limits on these public routes.

## Issuance

In Credentials request a free enrollment. On the OpenID page, choose the enrollment and approve the offer with a passkey. Move the private URI and eight-digit transaction code separately to a trusted wallet. **Anyone with both can redeem the offer**. It expires after five minutes and allows three attempts. Paste the private URI, check the issuer, enter the transaction code, consent and sign the import. The wallet retrieves a one-time access token and uses a holder ES256 JWT proof with a one-time nonce to obtain a holder-bound JWT credential. A failed or lost response after consumption requires a new offer. The credential expires within 24 hours and never outlives the source enrollment. Revoking the source blocks future verification.

## Presentation

The verifier selects the expected issuer and signs a request. Pass the five-minute private request URI to the wallet holder. Review the verifier and full signed payload before consenting. A presentation shares the complete enrollment credential, including holder alias, source status reference and validity period. A status check contacts the issuer. Recipients may correlate these identifiers. The wallet signs a short-lived JWT presentation bound to the exact nonce and verifier and replies over direct POST. The verifier checks the issuer pin and signature, holder key, audience, nonce, credential type, dates and active status. A successful request is consumed once. The verifier records a subject identifier, timestamp and presentation digest. This point-in-time finding grants no local permission.

## Interface and limits

The issuer provides `/.well-known/openid-credential-issuer` and `/.well-known/oauth-authorization-server`. The pre-authorized grant uses `/api/openid/wire/token`, `/nonce` and `/credential` under the same wire prefix. The presentation endpoint is `/api/openid/wire/present`. Use the paired wallet for the exact by-value URI encoding, DCQL query, `web5_issuer` extension, embedded metadata JWKS, did:jwk holder identifier, cnf.jwk binding and issuer-specific status URL. The JWT-VC JSON representation is separate from the [DCX](DCX.md) VC 2.0 record. There is no OAuth authorization-code flow, selective disclosure, paid credential export, third-party wallet certification or automatic trust rollover. Signature keys use the custody service when enabled. Recovery requires both signer and wallet data.

Run `cargo +1.96.0 test --locked --manifest-path backend/Cargo.toml openid::` for native protocol checks. Validate issuer pins, competing redemptions, holder isolation, signed presentations, replay handling and revocation with each external wallet.
