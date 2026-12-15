# Private storage client

This TypeScript module runs in Bun and secure browser contexts. The storage wire profile is specific to this project. It makes no claim of compatibility with other DWN servers.

```ts
import {encryptFile, recordID, decryptFile, deliveryProvider, fanout} from './index.ts'

const ciphertext = await encryptFile(file.name, new Uint8Array(await file.arrayBuffer()), phrase)
const id = recordID(ciphertext)
const bytes = Math.floor(ciphertext.length * 3 / 4)
```

Ask each destination wallet for a passkey-authorized upload grant using the exact `{id, bytes}` and `/api/dwn/grant`. A grant authorizes one immutable object until expiry or revocation. Choose each destination and pin its origin, account and P-256 public key independently. Do not derive these from an unsolicited grant, a DHT announcement or a user-supplied URL. Keep bearer grants out of logs and public metadata.

```ts
const providers = targets.map((target, i) => deliveryProvider(target, grants[i]))
const result = await fanout(ciphertext, providers, 2)
```

Run multi-origin delivery from a trusted client with network access to those nodes. Browser origin and content policies can prevent direct delivery. The wallet UI uses its own node. The SDK rejects duplicate origins or keys and counts only acknowledgments signed by the expected key and bound to the destination account and record digest. Preserve the ciphertext when retrying. A timeout leaves delivery uncertain. Retrying an identical ciphertext keeps the same ID. A signed write receipt does not prove ongoing retention or provider independence.

Decrypt an exported ciphertext locally with `await decryptFile(id, ciphertext, phrase)`. Supply a previously authenticated ID if you need to detect substitution of an entire export. The result contains `name` and `bytes`. Each file requires a strong unique passphrase kept separately from the record. Neither a wallet recovery kit nor a passkey recovers a lost file passphrase. Use a trusted client build since code delivered by a compromised host can observe decryption.

The envelope starts with ASCII ZDW1, a fresh 16-byte salt and a 12-byte nonce. PBKDF2-HMAC-SHA256 uses 600,000 iterations on the exact UTF-8 passphrase. AES-256-GCM authenticates the complete 32-byte header as associated data. Plaintext contains the big-endian two-byte UTF-8 filename length, filename and file bytes. Transmission uses unpadded base64url. The record ID is SHA-256 of the decoded envelope. Storage operators observe the encrypted size, upload time and account. Replicating identical ciphertext links the copies. Expired storage capacity can block new uploads. Keep independent backups.
