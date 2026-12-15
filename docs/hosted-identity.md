# Web compatibility and hosted key rotation

The wallet starts with a private account ID. Signing in with a passkey does not publish anything. An existing account can opt into a stable [did:web](https://w3c-ccg.github.io/did-method-web/) identifier through **My wallet → DID & keys → Legacy did:web → Create DID**. One account can publish one wallet DID. The domain operator hosts the document and controls the signing service. Choose the hosting domain before publication. No delete, domain transfer or emergency recovery flow is implemented.

| Identifier | Who sees it | What changes when keys roll |
| --- | --- | --- |
| Account ID | Wallet and participating organizations | Adding or removing passkeys leaves the account ID and membership intact. |
| Wallet DID | Anyone who knows the address and can reach the host | The document points to a new P-256 public key under the same DID. |
| Exchange transport DID | Partners given a connection card | A new did:jwk embeds the replacement key. Partners check the signed succession chain against the pinned exchange root. |
| OpenID holder DID | Counterparties to the credential presentation | The did:jwk is bound to a holder key. Replacing that key requires new holder binding or reissuance. |

The wallet DID key signs its own history. Existing credentials, membership, evidence, login and exchange retain their own identifiers and verification rules. No general-purpose signing endpoint is exposed. Sharing the same wallet DID across contexts allows correlation.

## Check the document

The wallet derives the DID from the configured origin and a random 32-byte alias. For example, `did:web:wallet.example:identities:ALIAS` maps to `https://wallet.example/identities/ALIAS/did.json`. Nondefault ports encode the colon as `%3A`. HTTP localhost is a development exception. Another computer resolves localhost to itself.

**Check resolution** fetches the public URL without cookies, redirects or cached responses and compares the full document with the authenticated view. This tests reachability from the current browser. An independent verifier should fetch from its own network and compare the returned id and keys against its trust records. The document contains the current public verification method and references for authentication and assertions. The account name, passkeys, previous keys, credentials and recovery data stay out of the document.

## Roll a signing key

1. Export history and save its verified head separately. Use **Rotate key** and approve with an enrolled passkey.
2. Check resolution again. The identifier and URL remain stable. The verification method advances from `#key-N` to `#key-N+1`. Export the new history and have relying parties refresh their document.
3. Verify the downloaded files offline. Supply the previous trusted head as the second argument for the next export.

```sh
bun run verify:identity did-history-v1.json
bun run verify:identity did-history-v2.json "$TRUSTED_HEAD"
```

Each entry links to the digest of its predecessor. The new key signs a possession proof and the retiring key signs the same transition. The server verifies the chain and commits only against the approved version. The offline verifier checks these signatures and the current document independently. An unpinned export establishes internal consistency only. A matching prior head cannot exclude competing successors or prove that the host serves the latest version. The export contains public history, not the passkey approval records.

Rotation requires the current signing key and an enrolled passkey. Keep a backup passkey and preserve custody storage. Rotation removes the old key from the current document without erasing historical keys, invalidating copied documents, or repairing a compromised domain. The current limit is 128 versions including creation. The host can replace a document. Independent pinning and checking history help detect substitution. Neither alone provides a censorship-resistant registry.
