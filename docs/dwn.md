# Zweb encrypted records

A tenant is a signed-in wallet account on this node. Each wallet owns an independent record collection. [Self-hosted storage](resource-leases.md) has no lease or metered byte limit. Hosted tenants can renew capacity. The storage node can also route discovery traffic. Discovering a node gives no authority to read or write its tenants. This service implements a Zweb storage profile. Interoperability with other DWN implementations has not been established.

## Local encryption and receipts

The [wallet file codec](../packages/dwn/drive.ts) uses the unlocked wallet's non-extractable AES-256-GCM key. No per-file password is required. The wallet encrypts the file name, relative path, size, ordered chunk IDs and a random 32-byte file token in a manifest. The manifest also contains the content for files up to 4 KiB. Larger files use separately encrypted 500 KiB chunks. Each file can be up to 31 MiB. Keep an independent [wallet recovery kit](wallet-recovery.md) and backup copies of the encrypted records.

Each record starts with an eight-byte type marker (`ZWD1META` or `ZWD1PART`) and a fresh 12-byte random nonce, followed by the AES-GCM ciphertext with a 128-bit tag. Authenticated data binds the format version, wallet account ID and type marker. Chunks additionally bind the file token, total file size and zero-based chunk index. The wallet checks each ciphertext digest and authenticates the manifest and chunks before returning a file. An encrypted JSON export contains the manifest's `id` and `ciphertext` plus a `chunks` map from each chunk ID to its ciphertext. Restore using the original account ID and wallet key.

The provider accepts opaque binary envelopes, so the server cannot determine whether a third-party client performed encryption correctly. The operator can observe the account, type markers, ciphertext sizes, IDs, batch groupings, changes, timing and access patterns. Identical ciphertext can be correlated across providers. A malicious host could modify the served JavaScript. Use a reviewed local client for sensitive custody.

A storage receipt attests to the provider's acceptance of a write or deletion. It contains the provider's ML-DSA-65 public key (`kty=AKP`, `alg=ML-DSA-65`, `pub` encoded as unpadded base64url) and an unpadded base64url signature over canonical UTF-8 JSON of the body with keys in lexical order. The body binds `profile=zweb.storage/1`, provider origin, local account, record ID, sequence, decoded bytes, creation time, deletion flag and action time. The SDK checks the signature and all scope and item fields against the provider pin. The browser remembers the first observed key. Independently authenticate each provider's public key fingerprint before counting receipts. A valid receipt alone cannot prove continuing retention, successful decryption, or acceptance by a recipient.

## API

Use JSON POSTs. Session calls use the wallet cookie, same origin and optional X-Web5-User guard. Every command requires a fresh passkey approval over the precise action using the wallet command helper. The server consumes that approval in the same transaction as the change. For a lost response, repeat the same immutable object ID and ciphertext with a new approval. Do not re-encrypt on a retry.

| Path | Authorization | Input and response |
| --- | --- | --- |
| `/api/dwn/list` | Session | Optional integer `after` and `limit` from 1 through 100 for page size. Returns latest rows ordered by sequence, including deletion markers, plus `head`, `cursor`, `more`, `storageMode`, `usedBytes`, `quotaBytes` and `publicKeyJwk`. |
| `/api/dwn/read` | Session | Supply `id` for one item or `ids` for up to 256 distinct IDs totaling at most 32 MiB of ciphertext. A group returns `items` in request order from one snapshot. Each item includes its checked ciphertext and signed receipt. Missing, deleted or foreign records fail the entire request with 404. |
| `/api/dwn/write` | Command | `ciphertext`, unpadded base64url of 48–524288 bytes. Returns the item and signed receipt. The ID is `sha256:` followed by the lowercase hex digest of the decoded bytes. |
| `/api/dwn/batch` | Command | One ordered array, either `write` with ciphertext strings or `delete` with record IDs. Returns `items` in request order with individual signed receipts. |
| `/api/dwn/delete` | Command | `id`. Removes the local ciphertext and outstanding grants for that ID. Returns the signed deletion marker. Backups and replicas may retain copies. |
| `/api/dwn/grant` | Command | `id` and `bytes`. Returns a random bearer token scoped to this provider, owner, object and size, plus expiry and signing key. A fresh grant replaces any existing token for this ID. |
| `/api/dwn/deliver` | Bearer | `ciphertext`. Send `Authorization: Bearer <token>` without cookies or redirects to the authorized origin. Only a matching upload is accepted. It cannot read or delete data. |
| `/api/dwn/revoke` | Command | `id`. Revokes any remaining delivery token for this record. |

Each batch accepts 1–256 distinct records and at most 32 MiB of decoded ciphertext. One approval covers the entire ordered batch. All changes commit together or none do. Larger selections can span multiple batches. Keep each file's manifest and all its chunks together. A listed `prefix` is a hint for finding manifests. Verify the signed record ID, content digest and encrypted envelope before trusting its contents.

A grant lasts 15 minutes. Delivery rechecks the grant, current key and effective capacity at commit time. A grant does not reserve space. At most 64 simultaneous grants can exist per tenant. Use a trusted native client for cross-origin delivery. The node does not allow arbitrary browser origins.

For resumable synchronization, fetch from cursor zero, apply rows by ID and advance the local cursor only after committing each page. Drain `more`, then poll with the saved cursor. The wallet polls while the tab is visible. Refreshing from zero rebuilds a current projection. This is a pull subscription, not an event archive. Deletions supersede previous rows and move to a new sequence. An invalid future cursor returns 409. Replaying the same accepted write or delete returns its existing receipt without charging a second time. Deleted IDs cannot be resurrected. Encrypt a fresh record to write the same content again.

## Leases and replication

Usage is the total decoded size of live ciphertext. Metadata and receipts do not count against byte capacity. Self-hosted accounts return `quotaBytes: null`. Hosted accounts have a numeric quota. An active paid plan increases the ceiling. Paying again extends the lease. Expiry restores the free allowance. Existing data remains readable and deletable. New writes over the current ceiling return 413. Delete to reclaim capacity or renew the lease.

Both modes limit each wallet to 16,384 distinct lifetime record IDs including tombstones. The encrypted snapshot store rewrites a snapshot on mutation. Benchmark realistic data sizes before advertising large plans. Automatic eviction, unbounded retention and large-object streaming are outside this implementation.

For fan-out, encrypt once and determine the exact ciphertext digest and length. Approve a grant at each independently chosen provider. Pass the SDK a provider adapter for each target that submits the same ciphertext through its own grant, with independently verified account, origin and key. Keep tokens private. The SDK verifies acknowledgments from distinct origins and keys, counts them against a caller-selected threshold and reports failures. A partial fan-out can be retried while its grants are live. A missed quorum does not undo successful writes elsewhere. Keep encrypted exports and keys safe before removing any copy.
