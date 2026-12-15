# Verifying a wallet journal offline

Run with Bun 1.4 after installing the locked Bun dependencies. The verifier uses local files, the SimpleWebAuthn library and Bun’s crypto APIs. It does not call the issuer or journal service.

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
    "<wallet-id>": ["sha256:<credential-public-key>"]
  }
}
```

- The journal fingerprint identifies the first P-256 key. Each rotation must carry an authorization from the preceding key. The verifier rejects events signed with an older key after a newer generation has appeared.
- A retained head identifies the expected history. A valid old prefix may otherwise pass. Obtain a fresh checkpoint through a trusted channel independent of the export.
- The witness fingerprint identifies the separate Ed25519 countersigner. When supplied, a missing witness fails verification. An embedded witness with no matching external pin is checked for mathematical consistency only.
- The actor map binds each user identifier to SHA-256 fingerprints of their passkey public keys in COSE format. Obtain the enrollment fingerprints independently. Include every historical credential used to sign accepted actions. The verifier checks user verification and the exact reconstructed command. Without this map, a valid signature only proves possession of the key that accompanies it.
- An independently reviewed signed grant binds a machine key. A grant can have ancestors. The verifier checks the machine signature, target, action, expiry against journal time, controller presence and identified grant revocations. Machine identifiers do not go in the passkey map.

A joint genesis needs consent from each listed participant on the same packet digest and an activation assertion. The event report can include multiple approvals per sequence. Legacy membership approvals may lack the previous head. The report calls out these entries with `predecessorBinding` set to `service only`. A detached assertion file has fields `proof`, `path` and `input` and accepts only the actors pin option.

Exit status 0 means all requested checks passed. Unpinned checks remain explicitly qualified in the JSON report. Exit status 1 signals verification failure. Usage errors return 3. The verifier checks proof binding, journal continuity and selected membership transitions. It does not replace full policy replay, establish the identity of a real person, determine the trustworthiness of the recorded clock, check historical authenticator revocation coverage or prove external effect delivery.
