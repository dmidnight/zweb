# Zweb encrypted records

A tenant is a signed-in wallet account on this node. Each wallet owns an independent record collection and a renewable capacity allowance. The storage node can also route discovery traffic. Discovering a node gives no authority to read or write its tenants. This service implements a Zweb storage profile. Interoperability with other DWN implementations has not been established.

## Local encryption and receipts

The [browser SDK](../packages/dwn/index.ts) encrypts the filename and contents on the client. The ZDW1 envelope carries a 16-byte random salt, 12-byte random IV and AES-256-GCM ciphertext with a 128-bit tag. The entire 32-byte header is authenticated. The SDK derives an encryption key directly from a user-supplied passphrase via PBKDF2-HMAC-SHA256 with 600,000 iterations. Use a unique high-entropy secret and retain it outside this service. A passkey authenticates changes to storage. It cannot decrypt a forgotten passphrase or recover its contents.

An honest client sends ciphertext only. The provider accepts opaque binary envelopes, so the server cannot determine whether a third-party client performed encryption correctly. The operator can observe the account, ciphertext size, record ID, changes, timing and access patterns. Identical ciphertext can be correlated across providers. A malicious host could modify the served JavaScript. Use a reviewed local client for sensitive custody.

A storage receipt attests to the provider's acceptance of a write or deletion. It contains a public P-256 JWK and a raw, unpadded base64url ES256 signature over canonical UTF-8 JSON of the body with keys in lexical order. The body binds `profile=zweb.storage/1`, provider origin, local account, record ID, sequence, decoded bytes, creation time, deletion flag and action time. The SDK checks the signature and all scope and item fields against the provider pin. The browser remembers the first observed key. Independently authenticate each provider's public key fingerprint before counting receipts. A valid receipt alone cannot prove continuing retention, successful decryption, or acceptance by a recipient.

## API

Use JSON POSTs. Session calls use the wallet cookie, same origin and optional X-Web5-User guard. Every command requires a fresh passkey approval over the precise action using the wallet command helper. The server consumes that approval in the same transaction as the change. For a lost response, repeat the same immutable object ID and ciphertext with a new approval. Do not re-encrypt on a retry.

| Path | Authorization | Input and response |
| --- | --- | --- |
| `/api/dwn/list` | Session | Optional integer `after` and `limit` from 1 through 100 for page size. Returns latest rows ordered by sequence, including deletion markers, plus `head`, `cursor`, `more`, `usedBytes`, `quotaBytes` and `publicKeyJwk`. |
| `/api/dwn/read` | Session | `id`. Returns one live item and the ciphertext after checking the digest. Missing and foreign records both return 404. |
| `/api/dwn/write` | Command | `ciphertext`, unpadded base64url of 48–524288 bytes. Returns the item and signed receipt. The ID is `sha256:` followed by the lowercase hex digest of the decoded bytes. |
| `/api/dwn/delete` | Command | `id`. Removes the local ciphertext and outstanding grants for that ID. Returns the signed deletion marker. Backups and replicas may retain copies. |
| `/api/dwn/grant` | Command | `id` and `bytes`. Returns a random bearer token scoped to this provider, owner, object and size, plus expiry and signing key. A fresh grant replaces any existing token for this ID. |
| `/api/dwn/deliver` | Bearer | `ciphertext`. Send `Authorization: Bearer <token>` without cookies or redirects to the authorized origin. Only a matching upload is accepted. It cannot read or delete data. |
| `/api/dwn/revoke` | Command | `id`. Revokes any remaining delivery token for this record. |

A grant lasts 15 minutes. Delivery rechecks the grant, current key and effective capacity at commit time. A grant does not reserve space. At most 64 simultaneous grants can exist per tenant. Use a trusted native client for cross-origin delivery. The node does not allow arbitrary browser origins.

For resumable synchronization, fetch from cursor zero, apply rows by ID and advance the local cursor only after committing each page. Drain `more`, then poll with the saved cursor. The wallet polls while the tab is visible. Refreshing from zero rebuilds a current projection. This is a pull subscription, not an event archive. Deletions supersede previous rows and move to a new sequence. An invalid future cursor returns 409. Replaying the same accepted write or delete returns its existing receipt without charging a second time. Deleted IDs cannot be resurrected. Encrypt a fresh record to write the same content again.

## Leases and replication

Quota is the total decoded size of live ciphertext. The active paid plan increases the effective ceiling. Paying again extends the lease. Expiry returns the ceiling to the free allowance. Existing data remains readable and deletable. New writes over the current ceiling return 413. Delete to reclaim capacity or renew the lease. Metadata and receipts do not count against byte capacity. The current profile limits each wallet to 16,384 distinct lifetime record IDs including tombstones. The encrypted snapshot store rewrites a snapshot on mutation. Benchmark realistic data sizes before advertising large plans. Automatic eviction, unbounded retention and large-object streaming are outside this implementation.

For fan-out, encrypt once and determine the exact ciphertext digest and length. Approve a grant at each independently chosen provider. Pass the SDK a provider adapter for each target that submits the same ciphertext through its own grant, with independently verified account, origin and key. Keep tokens private. The SDK verifies acknowledgments from distinct origins and keys, counts them against a caller-selected threshold and reports failures. A partial fan-out can be retried while its grants are live. A missed quorum does not undo successful writes elsewhere. Keep encrypted exports and keys safe before removing any copy.
