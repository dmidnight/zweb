# Exchange between wallets

The **Exchange** page under **Trusted partners** operates on the signed-in wallet. It does not grant membership or write to an organization’s journal. A plain HTTP localhost deployment leaves peer exchange disabled. Each operator must configure a stable HTTPS origin and allow the other origin in `WEB5_FEDERATION_PEERS`. A connection requires trust on both sides.

1. Choose **Create connection card** and approve with a passkey. Exchange the public JSON cards with your intended partner. The alias can link your exchanges.
2. Paste the remote card and choose **Review partner**. Verify its origin, alias and root fingerprint with your partner over a separate authenticated channel before signing. A copied card alone cannot establish who controls the wallet. Have your partner verify your card the same way.
3. In **Credentials**, obtain an active enrollment credential. In **Federation**, select a partner and a credential and write the disclosure purpose. The recipient receives the issuer, a statement identifier, claim type, expiry and purpose. The full credential JWT remains private.
4. Review the disclosure and sign. A queued exchange can retry within its delivery window. Use **Retry delivery** to retry the same exchange. A delivery receipt proves transport only. The recipient reviews the claim and signs an acceptance or decline separately. Use **Check decision** in the outbox to retrieve that receipt.
5. Use **Check status** in the inbox to refresh a claim before relying on it. A stale claim may have expired, lost freshness or come from a suspended partner. **Suspend** blocks further exchange but cannot erase data already shared.
6. **Rotate transport DID** replaces your transport binding and preserves the pinned root. Partners verify successor bindings at exchange time. An unresolved conflict freezes the connection. Operator intervention is necessary to investigate and recover.

## Payment recovery

If a credential payment is pending or uncertain, avoid another transfer. In **Credentials**, locate the existing order and review its network, payee and amount. Enter the original Zcash transaction ID. **Check settlement** uses a passkey to request verification of an existing payment. This operation does not request a Zcash transfer. If the service cannot establish settlement, keep the order ID and receipt for reconciliation with the issuer.

## Reproduce the UI check

Build the Rust service and the console first. From the root, run `bun run test:federation` with OpenSSL and Playwright Chromium installed. The Bun runner starts two temporary Rust authorities, each with separate SQLite storage, key custody and witness processes. A temporary CA signs the loopback TLS certificate. The test pins the certificate's public key in an isolated browser. Each 375px browser context uses a separate virtual WebAuthn authenticator to enroll and approve real requests. Both origins verify disclosures, decisions and OpenID presentations, then check credential withdrawal and peer suspension.

## OpenID offers and presentations

Select **Exchange → OpenID**. The service operator must enable HTTPS and configure the intended endpoints and signing key pins. Verify **Local issuer fingerprint** through an authenticated independent channel. This flow supports the Web5 enrollment credential only. Exchanges here carry the full signed credential when presenting.

- To authorize an offer, choose a local enrollment credential and **Sign and create offer**. A person with both the private URI and the eight-digit transaction code can import a holder-bound credential. Use separate trusted channels and confirm the recipient independently. Offers expire after five minutes. The resulting credential can be used for up to 24 hours unless the source expires or is withdrawn.
- To import, paste the URI in **Offer or presentation request URI**. Select **Review request** and compare the origin with the expected issuer. Enter the transaction code and consent before signing. Review the stored claims under **Imported credentials**.
- To request a presentation, choose the issuer you trust and **Sign and create request**. Send the request privately to the intended wallet. Refresh **Presentation requests** to see verification status.
- To respond, paste the presentation request URI. Review the verifier origin and required issuer. Choose an imported credential and review every disclosed claim, including the holder key alias, enrollment type, source status identifier and validity interval. Share only if you expected the request and agreed on the purpose separately.
