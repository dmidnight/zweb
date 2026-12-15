# Private storage client

The [wallet file codec](drive.ts) runs in Bun and secure browser contexts. It needs an unlocked, non-extractable AES-256-GCM wallet key and the original wallet account ID. A file produces one encrypted manifest plus encrypted chunks for content over 4 KiB. Keep these records together when sending a [batch](../../docs/dwn.md#api) or exporting a file.

```ts
import {openFile, openManifest, sealFile, storedBytes} from './drive.ts'
import {recordID, deliveryProvider, fanout} from './index.ts'

const records = await sealFile(walletKey, accountId, file)
const batch = {write: records}
const objects = records.map(ciphertext => ({
  ciphertext,
  id: recordID(ciphertext),
  bytes: storedBytes(ciphertext),
}))
```

To replicate a file, ask each destination wallet for an authorized upload grant for each object's exact `{id, bytes}` at `/api/dwn/grant`. A grant authorizes one immutable object until expiry or revocation. Pin each destination's origin, account and ML-DSA-65 public key independently. Do not derive these from an unsolicited grant, a DHT announcement or a user-supplied URL. Keep bearer grants out of logs and public metadata.

```ts
for (const {ciphertext, id} of objects) {
  const providers = targets.map((target, i) => deliveryProvider(target, grants[id][i]))
  const result = await fanout(ciphertext, providers, 2)
  if (!result.met) throw Error('Insufficient signed acknowledgments for ' + id)
}
```

Run multi-origin delivery from a trusted client with network access to those nodes. Browser origin and content policies can prevent direct delivery. The wallet UI uses its own node. The SDK rejects duplicate origins or keys and counts only acknowledgments signed by the expected key and bound to the destination account and record digest. Preserve the ciphertext when retrying. A timeout leaves delivery uncertain. Retrying an identical ciphertext keeps the same ID. A signed write receipt does not prove ongoing retention or provider independence.

The threshold above applies per record. For complete copies on specific providers, verify that those providers signed receipts for every object. To open an export, check its manifest ID against an independently retained receipt. Use the original encryption account ID even if the ciphertext came from another provider.

```ts
if (backup.id !== expectedManifestId) throw Error('Unexpected file')
const manifest = await openManifest(walletKey, accountId, backup.id, backup.ciphertext)
const contents = await openFile(walletKey, accountId, manifest, async id => backup.chunks[id])
```

Keep a [wallet recovery kit](../../docs/wallet-recovery.md) and independent backups. The provider can observe the account, record types, ciphertext sizes and upload timing. Reusing identical ciphertext across providers links the copies. Use a reviewed client build since a compromised host could change the code that handles plaintext.
