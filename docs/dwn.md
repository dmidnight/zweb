# Zweb encrypted records

The [DID wallet protocol](did-wallet.md) defines the portable tenant, device authority and signed wire requests. The controller chooses zero or more storage providers. A node may keep a local index and enforce a lease for a DID, but access to its record collection must be verifiable without an account at a particular host, a wallet cookie or a call back to the wallet's distributor.

## Portable authorization

* Verify the controller-authorized [service descriptor](node.md#finding-storage-from-a-did) and pin the destination before sending tenant-specific requests. Verify the returned receipt against that pin. Never learn the expected key solely from the response being checked.
* A provider verifies the DID history, current device authority and proof of possession. Check the requested operation, resource scope, destination, request commitment and freshness. Reject replays, stale authority, a substituted audience and a device outside its grant. An agent needs an explicit delegation within its issuer's scope. An origin, a provider payment or a QR invitation alone grants no record rights.
* Verify authority for reads and writes. A single folder approval can cover many requests within the exact approved plan. Each part must match the plan and authorization. Check current authority when publishing. An expired or revoked grant cannot finish a pending write. Keep uncommitted records invisible.
* Store encrypted bytes and signed receipts independently of the device registry. A newly authorized device can use its own key and the portable proof at each authorized DWN even when the pairing device and relay are offline. Revocation blocks subsequent access after the node learns the revocation. It cannot retract keys or files already delivered.

[Self-hosted storage](resource-leases.md) has no lease or metered byte limit. Hosted tenants can renew capacity. The storage node can also route discovery traffic. Discovering a node gives no authority to read or write its tenants. This service implements a Zweb storage profile. Interoperability with other DWN implementations has not been established.

## Folder transfers

Open **Private storage** and drag in a folder, or use **Add folder**. Select multiple files with **Add files**. The wallet preserves the relative paths of regular files. An empty directory has no record of its own.

1. Keep the files in place while the wallet prepares them. It reads slices locally to compute the encrypted record IDs and sizes before asking for approval. No file password is needed.
2. Approve the selection once. A single approval covers all files, even if one file needs many requests. The wallet reads each slice again and checks that its contents still match before reproducing the approved ciphertext.
3. Leave the wallet open. The provider stages the parts privately for this tenant and publishes all records together on the last request. The wallet checks signed receipts. If a reply is lost, use **Retry upload** in the same tab. Re-selecting the folder prepares a new transfer with fresh IDs.

The 32 MiB limit applies to one request's decoded ciphertext. The wallet sends up to 8 MiB per upload part to keep retries small. For example, a 100 MiB file uses 205 data chunks, two encrypted index pages and one manifest. The wallet sends those records across many requests under the same approval.

Source files must remain readable, and the authorization must stay valid. A changed source, expired authorization or closed tab can require a new selection and approval. After an uncertain outcome, check the refreshed file list before starting over. Cancelling cannot undo a committed transfer. Hosted capacity, device resources and available storage still matter. See [leases and replication](#leases-and-replication).

Select several files to download them together as a ZIP archive. The wallet uses ZIP64 when needed. For large downloads, browsers that support a save picker can stream to disk. Other browsers may need space to assemble the entire download before saving. Select files and confirm deletion once to remove their manifests, index pages and chunks.

## Local encryption and receipts

The [wallet file codec](../packages/dwn/drive.ts) uses the unlocked wallet's non-extractable AES-256-GCM key. Each encrypted manifest contains the name, relative path, size, kind and a random 32-byte file token. A relative path may be up to 4,096 UTF-8 bytes. Use safe relative names without parent directory components.

| File contents | Encrypted records |
| --- | --- |
| Up to 4 KiB | One version 1 manifest with inline contents. |
| Over 4 KiB, up to 128 chunks | Data chunks of up to 500 KiB each and a version 1 manifest with ordered chunk IDs. |
| More than 128 chunks | Data chunks, index pages of up to 128 IDs each and a version 2 manifest that references the first page. Each page references the next by ID. The last page has `next: null`. |

Each record starts with an eight-byte type marker (`ZWD1META` for a manifest, `ZWD1PART` for a chunk or `ZWD2INDX` for a page) and a fresh 12-byte random nonce, followed by the AES-GCM ciphertext with a 128-bit tag. Authenticated data binds the format, original encryption context and marker. The context stays stable across providers. For records made through a hosted application it includes the original application account ID. Chunks also bind the token, file size and zero-based chunk index. Pages bind the token, file size and starting chunk index. The wallet authenticates each record and checks its digest, order and expected length. A final chunk shorter than 12 bytes is zero-padded before encryption.

An encrypted JSON export contains the manifest's `id` and `ciphertext` and a `chunks` map keyed by record ID. It includes the index pages in traversal order, then the data chunks in file order. Preserve the exact export bytes for streaming recovery. Restore with the original encryption context and wallet key. Keep a [second device enrolled](wallet-recovery.md#link-another-device) and back up the encrypted records separately. For hosted application exports the optional [wallet kit](wallet-recovery.md#prepare-a-kit) lets you decrypt an export offline. Ordinary file and ZIP downloads contain plaintext.

The provider accepts opaque binary envelopes, so the server cannot determine whether a third-party client performed encryption correctly. The operator can observe the tenant, type markers, ciphertext sizes, IDs, transfer groupings, changes, timing and access patterns. Identical ciphertext can be correlated across providers. A malicious host could modify the served JavaScript. Use a reviewed local client for sensitive custody.

A storage receipt attests to the provider's acceptance of a write or deletion. It contains the provider's ML-DSA-65 public key (`kty=AKP`, `alg=ML-DSA-65`, `pub` encoded as unpadded base64url) and an unpadded base64url signature over canonical UTF-8 JSON of the body with keys in lexical order. The body binds `profile=zweb.storage/1`, provider origin, tenant, record ID, sequence, decoded bytes, creation time, deletion flag and action time. The SDK checks the signature and all scope and item fields against the provider pin. In the hosted application the browser remembers the first observed key. Independently authenticate each provider's public key fingerprint before counting receipts. A valid receipt alone cannot prove continuing retention, successful decryption, or acceptance by a recipient.

## API

The following routes and session-bound transfer rules describe the **hosted application**. They apply only to storage within that application. The [portable protocol](did-wallet.md) authorizes DWN access directly. A failed portable proof must never fall back to a cookie or hosted login.

Use JSON POSTs. Session calls use the wallet cookie, same origin and optional `X-Web5-User` guard. Each command requires an approval over the exact action using the wallet's passkey, ML-DSA-65 key and any required co-approvals. The server consumes the approval in the transaction that executes the command. A transfer needs one command to start. Later parts must match its commitment.

| Path | Authorization | Input and response |
| --- | --- | --- |
| `/api/dwn/list` | Session | Optional integer `after` and `limit` from 1 through 100 for page size. Returns latest rows ordered by sequence, including deletion markers, plus `head`, `cursor`, `more`, `storageMode`, `usedBytes`, `quotaBytes` and `publicKeyJwk`. |
| `/api/dwn/read` | Session | Supply `id` for one item or `ids` for up to 256 distinct IDs totaling at most 32 MiB of ciphertext. A group returns `items` in request order from one snapshot. Each item includes its checked ciphertext and signed receipt. Missing, deleted or foreign records fail the entire request with 404. |
| `/api/dwn/transfer/start` | Command | `transfer`, `mode`, `root`, `count`, `bytes`, `provider` and the command's `approvalId`. Returns a transfer acknowledgment. |
| `/api/dwn/transfer/part` | Starting session | `transfer`, `cursor`, `next` and exactly one array, `write` or `delete`. Returns a transfer acknowledgment. |
| `/api/dwn/transfer/cancel` | Starting session | `transfer`. Discard the pending selection. |
| `/api/dwn/write` | Command | `ciphertext`, unpadded base64url of 48–524288 bytes. Returns the item and signed receipt. The ID is `sha256:` followed by the lowercase hex digest of the decoded bytes. |
| `/api/dwn/batch` | Command | One ordered array, either `write` with ciphertext strings or `delete` with record IDs. Returns `items` in request order with individual signed receipts. |
| `/api/dwn/delete` | Command | `id`. Removes the local ciphertext and outstanding grants for that ID. Returns the signed deletion marker. Backups and replicas may retain copies. |
| `/api/dwn/grant` | Command | `id` and `bytes`. Returns a random bearer token scoped to this provider, owner, object and size, plus expiry and signing key. A fresh grant replaces any existing token for this ID. |
| `/api/dwn/deliver` | Bearer | `ciphertext`. Send `Authorization: Bearer <token>` without cookies or redirects to the authorized origin. Only a matching upload is accepted. It cannot read or delete data. |
| `/api/dwn/revoke` | Command | `id`. Revokes any remaining delivery token for this record. |

### Transfer commitment

The [wallet client](../apps/console/src/drive-transfer.ts) plans each file in chunk, page and manifest order. Generate a fresh random 32-byte `transfer` ID encoded as unpadded base64url. Use one `mode` for the whole transfer. For `write`, send ciphertext strings and commit to pairs of record ID and decoded length. For `delete`, send record IDs and commit to pairs of ID and zero. IDs must be distinct across the selection. Uploads use fresh IDs and deletions require live IDs.

Split into parts of 1–256 records and at most 32 MiB of decoded ciphertext each. Each write uses the same unpadded base64url encoding and 48–524,288 byte record bounds as `/api/dwn/write`. The [HTTP service](../backend/src/http.rs) allows up to 45 MiB of JSON and 90 seconds for receiving an authenticated batch or part. Configure any proxy accordingly.

A part's `cursor` counts all records before it, starting at zero. Compute the commitments from last to first. Include `next` explicitly, using the following part's commitment or JSON `null` for the last part. Here `hash` is the [kernel hash](../packages/kernel/index.ts) over canonical UTF-8 JSON, encoded as `sha256:` and lowercase hex.

```ts
const commitment = hash(['zweb.drive.part/1', transfer, mode, cursor, pairs, next])
```

Set `root` to the first commitment, `count` to the number of records and `bytes` to the sum of the committed lengths. Use safe integers throughout. Bind the [provider fingerprint](../packages/dwn/index.ts) to the command. Sign the command digest before adding `approvalId` to the body.

```ts
const fields = {transfer, mode, root, count, bytes, provider: fingerprint(scope.publicKeyJwk)}
const digest = hash(['web5.command.v1', '/api/dwn/transfer/start', fields])
```

The [server](../backend/src/dwn/transfer.rs) binds the transfer to the account, session, origin, provider key, witnessed authority and initial storage head. Starting a new transfer supersedes pending work for that account. A conflicting record change invalidates the pending plan. The node checks the current commitment, ordering, counts, byte totals and capacity before publishing. While staged, the changes are invisible to list and read operations and do not change reported usage. Final publication advances the head by `count`. Verify each receipt through `/api/dwn/list`.

Start and part acknowledgments contain `{transfer, cursor, done, head}`. The cursor is the next record offset. After a lost reply, retry the identical start with the same approval ID or resend the most recent part unchanged, including the final part. Keep requests sequential. The node retains the latest acknowledgment until another transfer starts, the session ends, or an hour elapses without a newly accepted part. A new session must start a new transfer.

Cancel discards pending parts and returns `{"cancelled":true}` even if the last part already committed. Reconcile uncertain outcomes using signed records. The next committed write reclaims expired staging data. [Server backups](recovery.md) include only published records.

### Single requests and synchronization

Each standalone batch accepts 1–256 distinct records and at most 32 MiB of decoded ciphertext. One command commits the ordered batch atomically. For a lost standalone write or batch reply, reuse the original ciphertext and obtain a new command approval. A listed `prefix` is a hint for finding manifests. Verify the signed record ID, content digest and encrypted envelope before trusting its contents.

A grant lasts 15 minutes. Delivery rechecks the grant, current key and effective capacity at commit time. A grant does not reserve space. At most 64 simultaneous grants can exist per tenant. Use a trusted native client for cross-origin delivery. The node does not allow arbitrary browser origins.

For resumable synchronization, fetch from cursor zero, apply rows by ID and advance the local cursor only after committing each page. Drain `more`, then poll with the saved cursor. The wallet polls while the tab is visible. Refreshing from zero rebuilds the latest state for each ID. Deletions supersede previous rows and move to a new sequence. An invalid future cursor returns 409. Replaying the same standalone write or delete returns its existing receipt without charging a second time. Deleted IDs cannot be resurrected. Encrypt a fresh record to write the same content again.

## Leases and replication

Usage is the total decoded size of live ciphertext, including encrypted manifests and index pages. Server metadata and receipts do not count against byte capacity. Self-hosted tenants return `quotaBytes: null`. Hosted tenants have a numeric quota. An active paid plan increases the ceiling. Paying again extends the lease. Expiry restores the free allowance. Existing data remains readable and deletable. New writes over the current ceiling return 413. Delete to reclaim capacity or renew the lease.

The node stores transferred ciphertext and signed receipts in separate encrypted objects. The snapshot holds opaque references so listing receipts can skip the file contents. Standalone writes, batches and delivery can add new records while the wallet holds fewer than 16,384 inline IDs, including inline tombstones. Transfer uploads do not consume those slots. The wallet retains a plan proportional to record count, and the server still updates snapshot metadata on each part. Allow space for staged objects, receipts, database overhead and [backups](recovery.md). Benchmark realistic data sizes before advertising large plans.

For hosted application fan-out, encrypt once and determine the exact ciphertext digest and length. Approve a grant at each independently chosen provider. Pass the SDK a provider adapter for each target that submits the same ciphertext through its own grant, with independently verified account, origin and key. Keep tokens private. The SDK verifies acknowledgments from distinct origins and keys, counts them against a caller-selected threshold and reports failures. A partial fan-out can be retried while its grants are live. A missed quorum does not undo successful writes elsewhere. Keep encrypted exports and keys safe before removing any copy.
