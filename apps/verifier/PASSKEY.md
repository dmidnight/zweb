# Verifying a wallet journal offline

Run with Bun 1.4 from a trusted checkout after installing the locked Bun dependencies. The verifier uses SimpleWebAuthn, Bun’s crypto APIs and the Rust ML-DSA-65 WebAssembly module in `apps/console/public/assets/device_signature*` through `packages/pq`. It does not call the issuer or journal service.

```sh
bun run verify:passkeys history.json https://wallet.example pins.json
```

Obtain the exact expected WebAuthn origin independently. Use `http://localhost:4180` for the default local installation. A trailing slash is invalid. The optional third argument is a JSON object. Replace every placeholder with the corresponding complete value before verification.

```json
{
  "fingerprint": "sha256:<journal-root-key>",
  "head": "sha256:<expected-event-head>",
  "witness": "sha256:<witness-key>",
  "actors": {
    "<wallet-id>": ["sha256:<binding-fingerprint-hex>"]
  }
}
```

- The journal fingerprint identifies the first ML-DSA-65 public JWK. Each rotation must carry an authorization from the preceding key. The verifier rejects events signed with an older key after a newer generation has appeared.
- A retained head identifies the expected history. A valid old prefix may otherwise pass. Obtain a fresh checkpoint through a trusted channel independent of the export.
- The witness fingerprint identifies the separate ML-DSA-65 countersigner. Supplying this pin makes a matching witness mandatory. Without this pin the verifier checks an embedded witness for mathematical consistency only.
- The actor map binds each user identifier to its enrolled passkey and ML-DSA-65 key pairs. Retain each device’s `bindingFingerprint` independently at enrollment, including the historical pairs needed for accepted actions. It is SHA-256 over the UTF-8 JSON array `["zweb.device-binding/1", publicKey, devicePublicKey]` without whitespace. The fields are unpadded base64url encodings of the COSE passkey and raw ML-DSA-65 public key. A passkey-only fingerprint cannot serve as a binding.
- An independently reviewed signed grant binds a raw ML-DSA-65 machine key. A grant can have ancestors. The verifier checks the signature over the canonical `zweb.machine/1` request, target, action, expiry against journal time, controller presence and identified grant revocations. Machine identifiers do not go in the passkey map.

The journal and witness public keys contain exactly `kty` set to `AKP`, `alg` set to `ML-DSA-65`, and `pub` encoding 1,952 bytes. Derive their fingerprints by hashing the compact UTF-8 JWK with keys in sorted order. Encode public keys and 3,309-byte signatures with unpadded base64url.

Every wallet approval must pass both checks. WebAuthn verifies user presence and verification for the reconstructed command challenge. ML-DSA-65 authenticates the sorted UTF-8 JSON transcript `["zweb.device/1", origin, "approve", requestId, challenge, assertion, devicePublicKey]`. This includes the complete WebAuthn response. Without an independent actor map these checks establish possession of the supplied keys only.

A joint genesis needs consent from each listed participant on the same packet digest and an activation assertion. The event report can include multiple approvals per sequence. Invitations, revocations and removals require an approval covering the preceding journal head. A detached assertion file has fields `proof`, `path` and `input` and accepts only the actors pin option.

Exit status 0 means all requested checks passed. Unpinned checks remain explicitly qualified in the JSON report. Exit status 1 signals verification failure. Usage errors return 3. The verifier checks proof binding, journal continuity and selected membership transitions. It does not replace full policy replay, establish the identity of a real person, determine the trustworthiness of the recorded clock, check historical authenticator revocation coverage or prove external effect delivery.
