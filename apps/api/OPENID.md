# OpenID enrollment exchange

This adapter uses a constrained profile of [OpenID for Verifiable Credential Issuance 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html) and [OpenID for Verifiable Presentations 1.0](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html). Its only claim is a source account’s active passkey enrollment. A recipient proving control of the newly bound holder key may present this claim. Possession says nothing about the person's legal identity or continued control of the source passkey.

Issuer credentials, holder proofs and signed presentations require ML-DSA-65. Partners must implement the exact exchange profile below, including [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html) public keys. The local wallet requires both passkey verification and a separate ML-DSA-65 signature from the enrolled browser to authorize an offer, import, request or presentation. The issuer and holder keys are independent of the browser key.

## Setup

1. Use stable HTTPS endpoints as described in [Federation](FEDERATION.md). For each node, sign in, open **Exchange → OpenID → Local issuer fingerprint** and copy the fingerprint. Confirm the full issuer URL and key fingerprint through a separate trusted channel.
2. Set `WEB5_FEDERATION_PEERS` to the comma-separated list of approved remote HTTPS origins. Set `WEB5_OPENID_PINS` to a JSON object mapping each remote origin to its enrollment issuer fingerprint, for example `{"https://issuer.example":"sha256:<64 lowercase hex digits>"}`. Restart the service. The wallet and verifier require the issuer's origin and pin. The wallet also needs the verifier's origin in both lists. Verifier trust requires the configured endpoint’s HTTPS certificate, a signed confirmation under its separately pinned key and explicit user approval. The request uses the unsigned redirect URI client identifier profile.
3. Allow signed-in clients to reach the local wallet routes. Permit HTTPS server-to-server access to issuer metadata and `/api/openid/wire/*`. Disable access logs containing request bodies, authorization headers or response data. Enforce traffic limits on these public routes.

### Verify an issuer pin

Read the issuer's public JWK from `/.well-known/openid-credential-issuer`. The embedded JWKS must contain a single signing key with `use` equal to `sig`. Require `kty` equal to `AKP`, `alg` equal to `ML-DSA-65` and `pub` containing exactly 1,952 bytes encoded as unpadded base64url. Reject a public key containing `priv`.

Compute the [AKP thumbprint](https://www.rfc-editor.org/rfc/rfc9964.html#section-6) using SHA-256 over the UTF-8 bytes of `{"alg":"ML-DSA-65","kty":"AKP","pub":"<public key>"}`. Replace the placeholder with the actual `pub` string. Preserve that field order and omit all other members, whitespace and trailing newlines.

| Where the digest appears | Encoding |
| --- | --- |
| Local issuer fingerprint and `WEB5_OPENID_PINS` | `sha256:` followed by the 64 lowercase hexadecimal digits |
| Issuer JWK and JWT `kid` | Unpadded base64url of the same 32 digest bytes |

If the configured pin and published key disagree, stop the exchange. Confirm any replacement through an independently authenticated channel before changing the pin.

## Issuance

In **Credentials**, request a free enrollment. On the OpenID page, choose the enrollment and approve the offer. Move the private URI and eight-digit transaction code separately to a trusted wallet. **Anyone with both can redeem the offer**. It expires after five minutes and allows three attempts. Paste the private URI, check the issuer, enter the transaction code, consent and sign the import. The wallet retrieves a one-time access token and signs an ML-DSA-65 holder proof bound to the issuer and its one-time nonce. The issuer returns a signed JWT credential bound to that holder key. A failed or lost response after consumption requires a new offer. The credential expires within 24 hours and never outlives the source enrollment. Revoking the source blocks future verification.

## Presentation

The verifier selects the expected issuer and approves creation of a five-minute private request URI. The URI itself is unsigned. Pass it to the wallet holder through a trusted channel. Review the verifier and full signed payload before consenting. A presentation shares the complete enrollment credential, including holder alias, source status reference and validity period. A status check contacts the issuer. Recipients may correlate these identifiers. The wallet signs a short-lived JWT presentation bound to the exact nonce and verifier and replies over direct POST. The verifier checks the issuer pin and signature, holder key, audience, nonce, credential type, dates and active status. A successful request is consumed once. The verifier records a subject identifier, timestamp and presentation digest. This point-in-time finding grants no local permission.

### Confirm the verifier

After the holder approves sharing and before disclosing the credential, the wallet sends `{"state":"<request state>","nonce":"<fresh challenge>"}` to the verifier’s `/api/openid/wire/confirm` endpoint by HTTPS POST. The challenge is 32 random bytes encoded as unpadded base64url. The verifier reconstructs the URI from a pending request and returns `{"confirmation":"<signed JWT>"}`. A consumed or expired request cannot produce a confirmation.

Check the ML-DSA-65 signature against the verifier’s pinned key and require `typ` equal to `zweb-presentation-check+jwt`. Verify the exact issuer and challenge. The `request` claim is `sha256:` followed by the lowercase hexadecimal SHA-256 digest of the canonical JSON string encoding of the full private URI, including the surrounding JSON quotes. The issue time must be within 120 seconds of local time. The expiration must be in the future and at most 300 seconds after issue. This additional exchange is specific to paired Zweb wallets and leaves the [redirect URI request](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#section-5.9.3) unsigned.

## Signed enrollment status

The credential's `credentialStatus.id` identifies `https://issuer.example/api/openid/wire/status#<uuid>` under the pinned issuer origin. The fragment identifies the source enrollment. To check remote status, send an HTTPS POST to `/api/openid/wire/status` on that origin. Supply JSON `{"id":"<uuid>","nonce":"<challenge>"}` with a fresh 32-byte random challenge encoded as unpadded base64url. The response is `{"status":"<signed JWT>"}`.

Require `typ` equal to `zweb-enrollment-status+jwt`. Verify the ML-DSA-65 signature with the pinned issuer key and check the issuer, enrollment identifier, exact challenge, issue time and expiry. Require an active enrollment. Treat an unavailable, stale or mismatched response as a failed verification. A fresh challenge prevents reuse of a previous positive response. The issuer still learns which enrollment was checked.

## Interface and limits

The issuer provides `/.well-known/openid-credential-issuer` and `/.well-known/oauth-authorization-server`. The pre-authorized grant uses `/api/openid/wire/token`, `/nonce` and `/credential` under the same wire prefix. The presentation endpoint is `/api/openid/wire/present`.

Use paired Zweb wallets only. Both sides require the exact by-value URI encoding, DCQL query, `web5_issuer` extension, issuer metadata, `did:jwk` holder identifier, `cnf.jwk` binding and signed status exchange. Encode JWT headers and payloads as unpadded base64url of canonical UTF-8 JSON objects. The verifier rejects duplicate members and alternate encodings, even if the signature verifies. The same encoding rule applies to the JWK in the holder identifier.

The JWT-VC JSON representation is separate from the [DCX](DCX.md) VC 2.0 record. There is no OAuth authorization-code flow, selective disclosure, paid credential export, third-party wallet certification or automatic trust rollover. Signature keys use the custody service when enabled. Recovery requires both signer and wallet data.

Run `cargo +1.96.0 test --locked --manifest-path backend/Cargo.toml openid::` for native protocol checks. Validate issuer pins, competing redemptions, holder isolation, signed presentations, replay handling and revocation between paired wallets.
