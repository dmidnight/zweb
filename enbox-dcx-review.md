# DCX on Enbox · engineering decision record

14 December 2026 · Proposed experiment · Public source review only

## Decision

Own the credential exchange specification, policy engine, test vectors and client experience. Pin Enbox behind an adapter for the first implementation. Keep its DWN tenant, module definitions and transport grants out of the signed business contract. Use synthetic credentials throughout the experiment.

The key question is whether an independent issuer can accept a minimal presentation and return a portable credential to an offline holder without either party exposing its vault or depending on a specific DWN host. A successful exchange should be verifiable after Enbox is disconnected, subject to the verifier's explicit rules for fresh status checks.

## Evidence and implications

| Evidence | Design consequence |
| --- | --- |
| [Original DCX issuer verification](https://github.com/TBD54566975/incubation-dcx/blob/ff9c5860bbb8bbdb6d46c861597260520edea2e9/packages/issuer/src/issuer.ts#L133-L170) and [issuance flow](https://github.com/TBD54566975/incubation-dcx/blob/ff9c5860bbb8bbdb6d46c861597260520edea2e9/packages/issuer/src/issuer.ts#L517-L551) | Keep the provider interface and manifest semantics. Require every mandatory input to pass after filtering. Stop before the provider call on any unmet condition. Keep presentations and issued tokens out of logs. |
| [Enbox module fixture](https://github.com/enboxorg/enbox/blob/0ae95f0cefebab4a9ac591da16dcaf4453bab198/packages/dwn-sdk-js/tests/vectors/module-definitions/credential-issuance.json) and [handler test](https://github.com/enboxorg/enbox/blob/0ae95f0cefebab4a9ac591da16dcaf4453bab198/packages/dwn-sdk-js/tests/handlers/records-write.spec.ts#L3127-L3199) | Useful reply authorization pattern. No actual credential validation or mandatory encryption in this fixture. Compare two separately encrypted inbox writes against a nested reply. |
| [Encryption policy](https://github.com/enboxorg/enbox/blob/0ae95f0cefebab4a9ac591da16dcaf4453bab198/packages/dwn-sdk-js/src/core/module-authorization-validation.ts#L114-L127), [record fields](https://github.com/enboxorg/enbox/blob/0ae95f0cefebab4a9ac591da16dcaf4453bab198/packages/dwn-sdk-js/src/types/records-types.ts#L25-L40), [cross-DWN tests](https://github.com/enboxorg/enbox/blob/0ae95f0cefebab4a9ac591da16dcaf4453bab198/packages/agent/tests/dwn-api.spec.ts#L5107-L5178) | Require encrypted types on both sides. Validate the destination module against the expected version and policy before sending. Use neutral paths and keep all claims inside the envelope. |
| [Grant key coverage](https://github.com/enboxorg/enbox/blob/0ae95f0cefebab4a9ac591da16dcaf4453bab198/packages/dwn-sdk-js/src/utils/grant-key-coverage.ts#L74-L77) | A context-limited permission is excluded from this key-delivery mechanism. Send a one-use presentation, avoid broad wallet read access. |
| [Multi-endpoint convergence test](https://github.com/enboxorg/enbox/blob/0ae95f0cefebab4a9ac591da16dcaf4453bab198/packages/agent/tests/sync-feed-convergence.spec.ts#L1145-L1201) and [recovery](https://github.com/enboxorg/enbox/blob/0ae95f0cefebab4a9ac591da16dcaf4453bab198/packages/auth/src/connect/recovery.ts#L121-L149) | Measure recoverability on a clean device. Explicitly register the exchange module for restoration. Check each provider independently. |
| [Vault creation](https://github.com/enboxorg/enbox/blob/0ae95f0cefebab4a9ac591da16dcaf4453bab198/packages/agent/src/hd-identity-vault.ts#L1020-L1059) and [endpoint update](https://github.com/enboxorg/enbox/blob/0ae95f0cefebab4a9ac591da16dcaf4453bab198/packages/agent/src/identity-api.ts#L285-L301) | Keep the holder proof key distinct from the routing DID. Prove control of both for this transaction. Moving a tenant may require re-encryption and reauthorization. |

## Minimum interoperable exchange

1. An issuer publishes a signed, versioned offer specifying acceptable authorities, input predicates, proof formats, freshness limits, output semantics, validity, price if any and expiry. Start with one free offer.
2. The wallet verifies the offer and shows exactly what each party learns. The user selects evidence and approves a single presentation. Bind the challenge, issuer audience, offer digest, holder proof and return destination together. A signed challenge with a bounded lifetime lets the holder go offline after submission.
3. The issuer verifies the complete policy against the final accepted inputs, including subject or authorized representation, status and freshness. Treat unavailable required status as pending. Persist an idempotency decision before calling a provider that can have side effects. Retry with the same idempotency key.
4. Return a signed credential or minimal decline in an encrypted response. Cache one decision per exchange. The offline holder later authenticates the issuer, validates the reply binding and imports the credential. Keep the transport receipt separate from the credential itself.
5. A second independent client verifies the output against its own issuer trust policy. No public source credential IDs, global holder ID or evidence graph. Use a short-lived as-of assertion for the pilot. If the product promises continuing validity, design dependency monitoring, suspension and reissuance separately.

## Acceptance tests

| Experiment | Pass criterion |
| --- | --- |
| Two issuers and a verifier | Issuer B consumes A's synthetic credential and issues a narrower claim. The verifier learns no exact income, account identifiers or input token. |
| Offline reply and duplicate delivery | Disconnect the holder after sending. Deliver the request twice through separate replicas. One provider operation and one distinct credential result. |
| Invalid evidence | Wrong issuer, missing second required input, stale status, subject mismatch, wrong audience, expired challenge and tampered return key each produce zero issuances. |
| Host inspection | Review raw rows, object data, transport traces and logs for known synthetic markers. Document residual identifiers, sizes and timestamps. Reject unexpected plaintext module configuration before disclosure. |
| Recovery | Stop the primary after confirmed replication. Recover on a blank device using the surviving provider. Decrypt and verify the original result. Repeat before replication to measure the loss window. |
| Identity migration | Change the routing DID, disable the old endpoint, re-grant access selectively, and present an existing credential with the original holder proof. Record what needs issuer reissuance if the holder key itself changes. |
| Exit | Run identical signed exchange vectors through a simple HTTPS adapter. No Enbox client or DWN administrator should be needed by the independent verifier. |

## Fork threshold

Keep Enbox unchanged if the public SDK supports encrypted delivery and recovery. If a necessary change is small, isolate it in an adapter or propose an extension point to the maintainer. Consider maintaining a narrow fork only after reproducing a blocking invariant, discussing the upstream direction and estimating the cost of tracking TypeScript and native implementations. Replace the storage layer if it fundamentally cannot satisfy the threat model.

No test in this plan was executed. The reviewed repository tests establish intended behavior, not deployment readiness.
