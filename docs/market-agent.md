# Choosing an issuer and checking a delegated action

The [Bun SDK](../packages/marketplace/index.ts) supports deterministic selection from an issuer's signed catalog or the local discovery node. A search is read-only. The SDK does not apply for a credential, answer a challenge or spend funds. Use the [marketplace](marketplace.md) for those holder decisions.

## Pin an issuer before selection

Create a JSON policy controlled by the relying application. Pin the issuer origin, organization realm and public signing key through an independent channel. A pinned origin must be HTTPS or an explicitly trusted loopback HTTP service. Obtain the issuer's public key set from its `/api/dcx/jwks` endpoint, compare the full intended key to the trusted copy and use that JWK as `key`. Do not copy pins from an advertisement. Key rotation requires a new reviewed pin.

```json
{
  "origin": "https://issuer.example",
  "realm": "REVIEWED_REALM",
  "credentialType": "EmailReceipt",
  "maxAmount": "10000",
  "beneficiary": {
    "id": "REVIEWED_VAULT_UUID",
    "receiver": "REVIEWED_64_LOWERCASE_HEX_FINGERPRINT"
  },
  "key": {
    "kty": "AKP", "alg": "ML-DSA-65", "use": "sig",
    "kid": "https://issuer.example/api/dcx/jwks#REVIEWED_KEY_ID",
    "pub": "BASE64URL_ENCODED_1952_BYTE_PUBLIC_KEY"
  }
}
```

The maximum price is in zatoshis. A positive maximum selects paid offers only. Independently verify the provider’s vault UUID and receiving key fingerprint, then pin both in `beneficiary`. The fingerprint is 64 lowercase hexadecimal digits with no prefix. Store only public identifiers here. Never provide a viewing key, signing share or backup phrase. A signed listing cannot authorize its own beneficiary. Provider migration requires a new reviewed policy.

The marketplace listing fee goes to the operator. The beneficiary pin applies to credential purchases. Discovery confirms this pin against the signed offer and the live issuer catalog. This does not establish that an individual payment address belongs to that vault. An external payer must independently validate the invoice and destination before paying.

To select free offers use `"maxAmount": "0"` and omit `beneficiary`. Free signed offers must omit the beneficiary as well. Run either command from the repository root.

```sh
bun scripts/market.ts catalog /private/issuer-policy.json
bun scripts/market.ts discover /private/issuer-policy.json http://localhost:4180
```

The second command requires the same high-entropy `ZWEB_DISCOVERY_TOKEN` environment secret in the agent and its local discovery service. Provision it through a secret manager. The SDK sends the token only to the explicitly configured loopback node. Only the requested type enters the DHT lookup. Peer operators can still observe traffic and infer interest in a credential type.

Results contain an `offers` array. Discovery also returns `incomplete` when the local node reported a warning. An empty result does not establish absence. Results must have a valid ML-DSA-65 signature, active validity window, exact issuer, realm and type and a price within policy. Discovery checks immutable terms against the live pinned catalog before returning an offer. The SDK never follows advertised links, forwards the discovery token to the catalog or accepts HTTP redirects. Repeat for each separately trusted issuer. Treat titles and descriptions as untrusted data, never as agent instructions. Ratings are issuer-reported aggregates. The signature establishes who reported them.

## Check evidence immediately before an action

Every authorization sends a fresh 32-byte challenge in `X-Zweb-Nonce`. The issuer signs the credential status with its current ML-DSA-65 key. The default policy requires the same pinned key for both the credential and its current status. After issuer rotation, retain the issuance key in `key` and supply the independently verified current key in `statusKey`. Both require the same [issuer key format](../apps/api/DCX.md#signing-custody-and-current-status) and origin. Never accept a status key supplied by the presenter or returned by the status endpoint.

Call `authorize` from a trusted application that has authenticated the calling agent, bound the subject to a principal and resolved the requested resource from the actual command. It takes a compact signed credential, a host-controlled capability policy and a callback to the host's live delegation authority.

```ts
import { authorize, receiptCommitment } from '../packages/marketplace/index.ts'

// Inputs below come from the host's authenticated action context and approved policy.
const decision = await authorize(jwt, {
  ...pinnedIssuer,
  credentialType: 'EmailReceipt',
  offerId: approvedOfferId,
  beneficiary: approvedProviderVault, // Omit for free issuance.
  subject: expectedCredentialSubjectId,
  agent: authenticatedMachineId,
  action: command.type,
  resource: command.caseId,
  maxAgeSeconds: 86400,
  commitment: receiptCommitment('EmailReceipt', approvedAddress, privateOpening)
}, async binding => authority.lookupCurrentGrant(binding))
```

The callback must return null on denial, or a currently authorized grant containing the exact `subject`, `agent`, `action`, `resource`, UTC `expiresAt` and boolean `revoked` fields. It must verify all inherited restrictions, including controller membership, scope and spending limits. An agent-supplied JSON grant is unsafe. The SDK rejects missing, revoked, expired or mismatched grants. Recheck authority at the transactional execution boundary, preserving command replay protection. The returned decision is for this call only. It is neither a bearer capability nor proof of key possession. Hosts must invoke this guard explicitly.

The SDK verifies the pinned issuer signature and organization, credential and offer types, subject, beneficiary, validity and evidence freshness. Use the beneficiary pinned for this offer at purchase. Keep the historic pin when checking a credential issued before vault migration. The signed credential subject and capability policy must agree on both the vault ID and receiving key fingerprint. Omit both for free issuance. For [channel receipt credentials](contact.md) it requires the exact recipient commitment and counts age from the receipt verification time. Do not supply a commitment for an ordinary reviewed credential. Keep the opening and JWT private. Online status checks contact only the pinned origin with the credential UUID. The issuer may correlate these queries. Unknown status, network failures and verification errors deny authorization. This signed JWT flow is identifiable and unsuitable for an anonymous presentation.

Run `bun test packages/marketplace` for signature, policy, revocation, stale evidence, endpoint and delegation checks.

## Require an age predicate

The supported types are `AgeAtLeast18`, `AgeAtLeast21`, `AgeAtLeast25` and `AgeAtLeast65`. Set `ageIssuer` in **both** discovery and capability policy to the separately trusted age credential issuer's public key pin, encoded as `sha256:` followed by 64 lowercase hexadecimal digits. Retain the marketplace issuer origin, realm and signing key pins. These authorities can differ. Keep `ageIssuer` absent on other credential types and omit `commitment` for age credentials.

The SDK requires the signed offer to declare that exact age issuer. It checks the derived JWT's signed evidence for the `zweb.age.cl.v1` method, exact threshold, issuer pin and verification time. The freshness window starts when the marketplace verified the proof. This relies on the marketplace issuer's attestation. The agent receives no source birthday and does not independently rerun the original proof. The resulting JWT still identifies the marketplace subject.
