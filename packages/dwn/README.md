# Private storage client

The [wallet file codec](drive.ts) runs in Bun and secure browser contexts. It needs an unlocked, non-extractable AES-256-GCM wallet key and the original wallet account ID. A file produces ordered records for the data chunks, any index pages and the encrypted manifest. Files up to 4 KiB fit inside the manifest.

## Planning an upload

Call `prepareFile` once per file with its relative path. The plan holds the encrypted record IDs, decoded byte counts and methods for reading the exact approved ciphertext. Keep the source available until the transfer finishes. A changed slice fails verification before the wallet can reuse its nonce.

```ts
import {openFileChunks, openManifest, prepareFile} from './drive.ts'
import {deliveryProvider, fanout} from './index.ts'

const records = await prepareFile(walletKey, accountId, file, relativePath)
const manifestId = records[records.length - 1].id
const pairs = records.map(({id, bytes}) => [id, bytes])
```

For a folder, concatenate the plans in selection order. Split the pairs into bounded parts, compute the [transfer commitment](../../docs/dwn.md#transfer-commitment) and approve the entire selection once. Only then call `record.read()` for the current part. The [wallet implementation](../../apps/console/src/drive-transfer.ts) retries an interrupted transfer with the same plan. The convenience helper `sealFile` materializes all ciphertexts in memory, so reserve it for small inputs.

## Replicating individual records

Cross-provider delivery needs separate permission at each destination. Ask each destination wallet for an authorized upload grant for each object's exact `{id, bytes}` at `/api/dwn/grant`. A grant authorizes one immutable object until expiry or revocation. Obtain grants as needed since each tenant can have only 64 live grants. Pin each destination's origin, account and ML-DSA-65 public key independently. Do not derive these from an unsolicited grant, a DHT announcement or a user-supplied URL. Keep bearer grants out of logs and public metadata.

```ts
for (const {id, bytes, read} of records) {
  const grants = await requestDestinationGrants(targets, {id, bytes})
  const providers = targets.map((target, i) => deliveryProvider(target, grants[i]))
  const ciphertext = await read()
  const result = await fanout(ciphertext, providers, 2)
  if (!result.met) throw Error('Insufficient signed acknowledgments for ' + id)
}
```

Implement `requestDestinationGrants` with the authenticated session for each destination. Run multi-origin delivery from a trusted client with network access to those nodes. Browser origin and content policies can prevent direct delivery. The wallet UI uses its own node. The SDK rejects duplicate origins or keys and counts only acknowledgments signed by the expected key and bound to the destination account and record digest. Preserve the ciphertext when retrying. A timeout leaves delivery uncertain. Retrying an identical ciphertext keeps the same ID. A signed write receipt does not prove ongoing retention or provider independence.

The threshold above applies per record. For complete copies on specific providers, verify that those providers signed receipts for every object.

## Reading a file

Check the manifest ID against an independently retained receipt. Use the original encryption account ID even if the ciphertext came from another provider. Supply the same reader to `openManifest` and `openFileChunks`. The reader fetches index pages before the first data chunk. The example assumes a parsed small export and an output stream that publishes only on close.

```ts
try {
  if (backup.id !== expectedManifestId) throw Error('Unexpected file')
  const read = async (id: string) => backup.chunks[id]
  const manifest = await openManifest(walletKey, accountId, backup.id, backup.ciphertext, read)
  for await (const bytes of openFileChunks(walletKey, accountId, manifest, read)) {
    try { await output.write(bytes) } finally { bytes.fill(0) }
  }
  await output.close()
} catch (error) {
  await output.abort()
  throw error
}
```

For a large file, fetch records on demand with [authenticated reads](../../docs/dwn-replication.md) or use the [streaming offline recovery tool](../../scripts/recovery-wallet-offline.ts). Keep the compact JSON export byte-for-byte intact so the tool can consume the records in order.

Keep a [second device enrolled](../../docs/wallet-recovery.md#link-another-device) and back up ciphertext independently. For offline decryption, prepare the optional [wallet kit](../../docs/wallet-recovery.md#prepare-a-kit). The provider can observe the account, record types, ciphertext sizes and upload timing. Reusing identical ciphertext across providers links the copies. Use a reviewed client build since a compromised host could change the code that handles plaintext.
