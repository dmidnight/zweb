# Recovering and migrating encrypted records

## Provider replacement under the same DID

The [portable wallet](did-wallet.md) owns the storage configuration. Neither the original application host nor a departing DWN has to approve its replacement. Preserve a private inventory of expected record IDs, tombstones, original encryption context, provider pins and authenticated checkpoints independently of any one node.

1. Authenticate the replacement provider and approve its endpoint and key through the controller's [service descriptor](node.md#finding-storage-from-a-did). Include both existing and new providers during a planned move. Share private updates only with authorized devices. Preserve the DID and device keys.
2. Select the required number of independent read sources and acknowledgments before copying. Read from authenticated replicas or a verified local export. A new device presents its own signed proof to each node. Send no original provider cookies. Validate the record digest, receipt, provider pin, tenant and expected live version. Reject stale or conflicting state and disclose any missing objects.
3. Transfer the encrypted chunks, index pages and manifests unchanged under destination-specific authorization. Verify signed acceptance and read the destination copy back. Validate the restored files locally with the original encryption context and storage key. A missing quorum must never be reported as success or trigger automatic deletion.
4. After verifying the new placement, distribute the updated signed configuration, remove retired destinations and revoke obsolete grants. Deleting old copies requires separate authority and cannot erase independent backups. The DID remains usable even if all storage is lost. No discovery protocol can reconstruct bytes after every copy disappears.

**Acceptance.** With a fresh, independently installed client, disable the original application host, pairing relay and original storage provider. Resolve the authenticated replacement or use the private configuration from pairing. Verify a read, decryption and new authorized write without a shared login. Test a substituted key, a revoked device and replay of a descriptor from before the move.

## Hosted application replication

The separate hosted application drill exercises its session API. Use [the replication SDK](../packages/dwn/replication.ts) in a trusted client with separate authenticated sessions per [storage provider](dwn.md). Keep an independent, integrity-protected inventory of live record IDs, provider origins, owner account IDs and public key pins. Keep the decryption key separate. These hosted endpoints require an authenticated provider session for reads. The immutable object ID and upload grant alone cannot retrieve a record.

1. Obtain each provider's signing key from an independently authenticated channel. Match the fingerprint against the configured pin. Supply the matching public key, canonical HTTPS origin and local owner account in each `Reader`. Implement `read(id, signal)` with that provider's own session and the JSON response from `POST /api/dwn/read`. Disable redirects, bound response sizes, honor cancellation and never share cookies between providers. The drill uses isolated browser contexts for this reason.
2. Choose a read threshold before an outage. Call `recoverReplicas(id, readers, required)`. Each counted response must have a valid ML-DSA-65 signature from its own provider over the exact account, origin, byte count and immutable ID. The SDK recalculates the digest of the downloaded ciphertext and excludes unreadable, substituted and deleted objects.
3. For an intended copy, sign in to a new provider and approve `POST /api/dwn/grant` with the same immutable ID and ciphertext length. Give the resulting grant and the separately pinned target reader to `migrateReplicas`. Repeat for every encrypted chunk, index page and manifest. Grants are sensitive. Keep them in memory, outside logs and command arguments.
4. Inspect the returned `met`, `failed`, `unavailable` and `receipts`. A confirmed destination needs both an authenticated delivery acknowledgment and a session read returning the matching version and ciphertext. Reissue expired grants and retry the same object. A partial failure may have left valid copies on some nodes. No source is removed. Before retiring a provider, recheck the required count against your inventory, exercise independent restore and obtain a separate explicit deletion approval.

```ts
import {recoverReplicas, migrateReplicas} from '../packages/dwn/replication.ts'
import {openFile, openManifest} from '../packages/dwn/drive.ts'

for (const {id, approvedDestinations} of fileRecords) {
  const result = await migrateReplicas(id, originalReaders, approvedDestinations,
    {sources: 1, targets: 2, timeoutMs: 10000})
  if (!result.met) throw Error('Keep all existing replicas and review failures.')
}
const read = async (id: string) => (await recoverReplicas(id, newReaders, 2)).ciphertext
const manifest = await openManifest(walletKey, originalAccountId, manifestId, await read(manifestId), read)
const file = await openFile(walletKey, originalAccountId, manifest, read)
```

The unlocked wallet supplies the non-extractable AES-256-GCM key. Keep the original wallet account ID with the recovery inventory. A destination provider may use a different account ID for its own receipts. The encrypted file remains bound to the original ID.

Each delivery grant applies to one explicitly selected live object. A [folder approval](dwn.md#folder-transfers) at your own node gives other providers no authority. Do not use this as an automatic mirroring loop. A local tombstone does not propagate across providers. Immutable signed receipts do not prove freshness against a malicious operator replaying old state. Exclude retired IDs from the owner inventory before initiating deletion. Replicas of identical ciphertext are correlatable.

## Local acceptance

With Bun, Rust 1.96 and Playwright Chromium installed, run from the checkout root.

```sh
bun install --frozen-lockfile
bun run build
bun run build:backend
bun test packages/dwn
bun scripts/dwn-replication.ts
```

The drill creates three independent loopback Rust service stacks with distinct databases, custody processes, witnesses, provider keys, wallet accounts and virtual passkeys. It encrypts random bytes once, uploads to two providers, stops the primary and verifies a strict two-source migration fails without writing. It then explicitly selects a one-source policy, migrates the verified mirror to a third provider, retries with a new grant and checks that storage usage and the record sequence have not increased. Both remaining stacks stop before the replacement restarts from its own disk. The client retrieves the ciphertext from the replacement and verifies that decryption requires the original account ID. The test then deletes that copy and checks it no longer reads.

This demonstrates process isolation and loss of local providers under one operator. Geographic independence, off-host backups, durable external pins, physical passkeys and third-party implementations still require separate deployment evidence.
