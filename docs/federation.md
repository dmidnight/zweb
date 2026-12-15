# Federation, identity continuity and credential exchange

The [federation profile](profiles.md) uses HTTPS. Mailboxes and anchoring are optional. [D36](post-quantum.md) applies to every exchange. The [implemented wallet carrier](../apps/api/FEDERATION.md) covers enrollment claims. The broader exchange and institutional trust rules below define the conformance target.

## Trust boundary

A realm decides its own actions. Its Rust authority accepts an external claim as evidence only through a locally authorized action. A supplier may attest that a lot passed inspection. The purchaser independently decides whether that result satisfies a procurement milestone. No peer writes another realm's events, assigns its roles or gains access to its objects by presenting a credential.

Administrators publish signed, versioned trust bundles under dual control. Each entry pins a partner root key, approved endpoints, issuer and verifier identifiers, claim types, schema digests, verification suites, permitted purposes, maximum status age, assurance requirements and effective interval. Authenticate initial root fingerprints through an independent administrative channel. Discovery yields candidates only. Reject expired, conflicting or rolled-back bundles. Pin the evaluated bundle digest in the decision and apply current emergency suspensions at dispatch.

Keep three receipts distinct. The carrier acknowledges delivery, the peer signs its decision and the receiving realm seals its local acceptance event. Only the last can change local eligibility.

## Portable identity

Verify a [solo controller](wallet-identity.md) or [witnessed group](../crates/authority/operator.md) against an independent checkpoint. Federation transport and credential holder keys remain separate. The following relationship policy describes requirements for governed exchanges. Recovering a portable DID does not satisfy partner recovery policy or confer an organization role.

A person, agent or system retains an opaque local principal ID. The authority privately maps pairwise aliases to that ID. Each peer sees a distinct alias. Bind a transport DID, signing key and encryption key separately to each relationship. Discovery may use a DHT or a signed HTTPS directory. Verify the latest binding against the trusted root and last accepted sequence before sending. An empty or stale directory never authorizes a new key.

A binding includes both realm aliases, key purposes and fingerprints, endpoint, sequence, previous binding digest, effective time and expiry. Routine rotation requires the current controller signature and proof of possession of the replacement. Recovery requires two distinct pre-enrolled recovery custodians of three, a 24-hour notification window and independent partner acknowledgment before exchanges resume. Freeze suspect keys and active grants immediately. Quarantine competing successors pending a signed resolution by both realms. Retain historical public keys and compromise intervals to reassess affected evidence.

Changing a DID requires copying and re-encrypting records, checking a recovery read and replacing affected grants. Reissue credentials bound to lost holder keys. Recover encrypted content separately through the realm key custodian. Neither identity recovery nor transport migration implies access to prior ciphertext.

## Exchange profile

Use the [credential marketplace](marketplace.md) to locate issuers. The shared libp2p process uses separate namespaces for identity histories and signed offers. Verify issuer keys against independent trust anchors. Public search is outside the authenticated application. The experimental [private age profile](private-proofs.md) cannot meet D36. Decline unsupported proof requests without revealing the birth date.

Preserve the asynchronous applicant, issuer and provider roles from [DCX](https://github.com/TBD54566975/incubation-dcx). The following message contract is local to this project. Support [OpenID4VP](https://openid.net/specs/openid-4-verifiable-presentations-1_0-final.html) for presentation and [OpenID4VCI](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0-final.html) for issuance through adapters. Use [VC 2.0](https://www.w3.org/TR/vc-data-model-2.0/) with [JOSE proofs](https://www.w3.org/TR/vc-jose-cose/) for portable outputs. Preserve original signed bytes for verification. An external format cannot bypass the required verification suite. Reject an incompatible proof without converting it to a local assertion. Never treat a presentation as a local event.

1. **Offer.** Publish a signed manifest naming required predicates, accepted issuers, subject and holder relationships, freshness, price in minor units and currency, retention, output schema, validity semantics, reply deadline and policy version. An amendment gets a new digest.
2. **Challenge.** The issuer signs a single-use random 256-bit nonce bound to the exchange ID, offer digest, audience, authorized reply key and expiry. The wallet previews disclosed fields, recipient, purpose and cost. Record consent or the exact delegated grant. Prefer a narrower issuer assertion when selective disclosure is unavailable. Decline if that would still exceed policy.
3. **Application.** Bind the presentation and holder proof to the challenge. Authenticate the submitting principal and its right to represent the subject. After authenticating the envelope and challenge, atomically consume the nonce, persist the application digest and enqueue evaluation in PostgreSQL. The evaluator verifies signature, issuer authority, audience, time, schema, status and the full set of predicates after filtering. The generated policy evaluates normalized verified facts. Missing required status yields pending until deadline, then expiry. Failed predicates yield a signed decline.
4. **Fulfillment.** Perform fulfillment only after successful evaluation and renewed authorization. Reserve any approved spend before dispatch. Use a stable effect key per exchange and operation. Reconcile uncertain provider or payment results before retrying. Store one signed outcome in encrypted object storage and deliver through the outbox. The holder may be offline.
5. **Import.** Verify response binding, issuer authority and status independently. Record acceptance or refusal. A snapshot speaks as of its stated time. For a continuing claim require bounded refresh, suspend on stale status, invalidate dependent milestones on withdrawal and reevaluate affected work. Retain dependency edges privately with the issuer.

## Agent payments for credentials

An issuer may price fulfillment through [x402 v2](https://github.com/x402-foundation/x402/blob/main/specs/x402-specification-v2.md). A free offer bypasses payment. A paid offer binds its version, claim, recipient, network, native asset, exact atomic amount, expiry, refund terms and issuer origin to the exchange. First check the applicant’s presentation and obtain consent. The payer may differ from the applicant. Paying conveys no authority to change the claim, recipient or holder.

1. Persist the eligible order and a unique exchange identifier. Reply with HTTP 402 and the exact machine-readable requirements in `PAYMENT-REQUIRED`. Never send presentation data to the payment network.
2. Require a separate payment signer. A payment agent must enforce a short-lived single-order grant with a pinned network, recipient, asset, spend ceiling and expiry. Granting payment access alone must never authorize a debit. A payment-only agent receives a receipt and cannot collect the credential.
3. Require an order-specific shielded receiver. The payer signs and submits through their own wallet. Require the identical challenge terms and a transaction reference in `PAYMENT-SIGNATURE`. Verify canonical inclusion, confirmation depth, receiver and exact note value. Deduplicate receipts atomically. Return `PAYMENT-RESPONSE` on success and store one credential for the authorized holder. Retry delivery against the same receipt.
4. If settlement is ambiguous, freeze fulfillment and new charges. Preserve evidence and require reconciliation before resuming. Define an operator-controlled refund or remediation process for confirmed payment without delivery. Revocation must follow the credential policy independently of who paid.

The wallet’s [custom Ironwood ZEC profile](../apps/api/X402.md) and [one-order agent](../apps/api/PAY-AGENT.md) implement the restricted issuer-local path. Test authorization substitution, payment races, expired delegation, Zakura outage, repeated retrieval, revocation and issuer recovery. The issuer uses a dedicated incoming viewing key in a separate process. Clients must support the custom exact-zec scheme. Transparent transfers and custodial token settlement are excluded.

The NU7 profile requires the [Ironwood bundle](https://docs.rs/zcash_primitives/latest/zcash_primitives/transaction/struct.TransactionData.html#method.ironwood_bundle) for the payment output. Ironwood uses the Orchard protocol and receiver encoding. A valid address alone cannot establish which pool received a note. Verify the transaction ID, canonical block, required depth and one decrypted note for the order’s unique receiver and exact amount. Reject a matching output confined to the Orchard pool. Test both a displaced block and a wrong-pool payment. No personal data is required in a memo.

Reserve Tachyon for a future versioned payment profile. Require an activated network protocol, supported wallet and receiver implementations, independent test vectors and a governed migration before enabling it. Preserve the original verification rules for outstanding orders.

## Wire and privacy rules

The wallet carrier uses `zweb.federation/1`. Each pinned root certifies the transport signing key and recipient key at the active sequence. A compact ML-DSA-65 JWS binds the exact message type and key identifier. Require an `AKP` public signing key and separate ML-KEM-768 recipient key. Each encrypted direction uses fresh encapsulation, HKDF-SHA384 and AES-256-GCM. Bind the direction, recipient origin, root pin, alias, DID, sequence, key, encapsulation, nonce and envelope profile. Authenticate the signed body after opening and match the reply to the request digest. The service can read admitted claims. Its stable alias can link relationships.

The full exchange additionally requires profile, kind, random exchange and message IDs, sender and audience aliases, offer digest, issued and expiry times, preceding message digest and typed body. Use null for the opening predecessor. Use the domain-separated digest rules in the [protocol](protocol.md) for project messages. Preserve third-party formats unchanged. Reject peers that cannot satisfy the required profile.

Deliver over HTTPS or an optional [Enbox](https://github.com/enboxorg/enbox) encrypted mailbox. Use random record identifiers, generic paths and no business tags. Providers can still observe sizes, routing and timing. Restrict reply endpoints to enrolled destinations. Keep claims, challenge material and bearer tokens out of logs and indexes. Expire private payloads under retention policy, preserving allowed decision commitments and holds.

Deduplicate by partner, exchange and message ID. Return the stored receipt for identical retries, reject a changed digest, and park missing predecessors until expiry. A second application under a consumed challenge cannot authorize another effect. Processing deadlines apply to admission, with a separate signed delivery window for offline retrieval.

## Long-term verification

Pin suite policy by epoch. Reject incompatible peers and any attempt to replace required signatures or recipient keys. Require verified continuity and independently witnessed checkpoints before adopting a successor suite. Rewrap recoverable keys before retiring a suite. Prior ciphertext copies remain a residual risk.

Where permitted, submit only a randomized commitment to a signed checkpoint root through [OpenTimestamps](https://opentimestamps.org/). Retain the private salt, inclusion path, proof and Bitcoin block reference. Distinguish pending, confirmed under local depth policy and displaced after reorganization. A timestamp supports prior existence only. Keep independent witness receipts and block only actions explicitly requiring confirmed anchoring.

## Conformance

- Deliver an identical application twice over HTTPS and, when enabled, through both carriers while the holder sleeps. Observe one charge, one issuance and one accepted result.
- Reject substitution of audience, reply key or offer. Withhold one mandatory credential. Assert zero provider calls.
- Replace routing keys, replay a retired binding and present conflicting successors. Verify freeze, recovery and historical proof evaluation.
- Remove the mailbox and verify the exported credential independently. Report unknown status separately from valid signature.
- Withdraw a continuing input. Suspend dependent work while retaining the original snapshot and decision history.
- Strip a required proof, substitute a recipient key or simulate anchor displacement. Reject the downgraded proof and recompute only affected gates.
