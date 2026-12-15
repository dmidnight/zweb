# Hosted identity and signing key rotation

A [DID wallet](did-wallet.md) owns its identity independently of any workspace. This page covers an optional hosted workspace alias. The workspace assigns its own private account ID. Signing in leaves it private. Neither the account ID nor the domain operator controls the personal DID. To publish a stable [did:web](https://w3c-ccg.github.io/did-method-web/) identifier, open **Hosted identity** (`/workspace/#/web-identity`) and select **Create DID**. Each account can publish one hosted DID. The domain operator hosts the document and controls the signing service. Choose the domain carefully. The service cannot delete or transfer this DID or recover a lost hosted signing key.

| Identifier | Who sees it | What changes when keys roll |
| --- | --- | --- |
| Workspace account ID | Workspace and participating organizations | Adding or removing passkeys leaves the account ID and membership intact. |
| Hosted DID | Anyone who knows the address and can reach the host | The document points to a new ML-DSA-65 public key under the same DID. |
| Exchange transport DID | Partners given a connection card | A new did:jwk embeds the replacement key. Partners check the signed succession chain against the pinned exchange root. |
| OpenID holder DID | Counterparties to the credential presentation | The did:jwk is bound to a holder key. Replacing that key requires new holder binding or reissuance. |

Publishing or rotating the hosted DID requires passkey verification and an ML-DSA-65 approval from the enrolled browser. A separate ML-DSA-65 key held by the host signs the DID history. Existing credentials, membership, evidence, login and exchange retain their own identifiers and verification rules. Sharing the same DID across contexts allows correlation.

## Check the document

The wallet derives the DID from the configured origin and a random 32-byte alias. For example, `did:web:wallet.example:identities:ALIAS` maps to `https://wallet.example/identities/ALIAS/did.json`. Nondefault ports encode the colon as `%3A`. HTTP localhost is a development exception. Another computer resolves localhost to itself.

**Check resolution** fetches the public URL without cookies, redirects or cached responses and compares the full document with the authenticated view. This tests reachability from the current browser. An independent verifier should fetch from its own network and compare the returned id and keys against its trust records. The document contains the current public verification method and references for authentication and assertions. The account name, passkeys, previous keys, credentials and recovery data stay out of the document.

The document's `publicKeyJwk` has exactly three members. The key type `kty` is `AKP`, `alg` is `ML-DSA-65`, and `pub` encodes the 1,952 public key bytes in unpadded base64url. A relying party must support [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html) to verify signatures. A successful HTTP lookup alone establishes neither key continuity nor support for this algorithm.

## Roll a signing key

1. Choose **Export history**, verify the file and save the trusted head separately. Use **Rotate key** and approve in the enrolled browser with your passkey.
2. Check resolution again. The identifier and URL remain stable. The verification method advances from `#key-N` to `#key-N+1`. Export the new history and have relying parties refresh their document.
3. Verify the downloaded files offline. Supply the previous trusted head as the second argument for the next export.

```sh
bun run verify:identity did-history-v1.json
bun run verify:identity did-history-v2.json "$TRUSTED_HEAD"
```

Each entry links to the digest of its predecessor. The new key signs a possession proof and the retiring key signs the same transition. The server verifies the chain and commits only against the approved version. The offline verifier checks these signatures and the current document independently. An unpinned export establishes internal consistency only. A matching prior head cannot exclude competing successors or prove that the host serves the latest version. The export omits wallet approval records.

[Link another workspace profile](wallet-recovery.md#link-hosted-workspace-profiles) while you still have access. A synced passkey alone cannot recreate the browser's signing key. The operator must independently preserve the hosted signer and wallet data. Rotation removes the old key from the current document without erasing historical keys, invalidating copied documents or repairing a compromised domain. The current limit is 128 versions including creation. The host can replace a document. Independent pinning and checking history help detect substitution.
