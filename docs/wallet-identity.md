# Portable identity and control

Choose **DID & keys → Create portable DID** for a single controller. A `did:zweb:solo:I…` identifier is the digest of the first signed history event with the method prefix. Anyone with the public history can derive its DID document immediately, without a wallet service or blockchain. A bare DID also resolves through [discovery](node.md) when a reachable peer serves the history.

A [witnessed group](../crates/authority/operator.md) uses a separate `did:zwebpq:…` identity with controller, recovery and witness quorums. Connect it through **Passkeys → Offline co-approval**. An optional [hosted identifier](hosted-identity.md) depends on its domain and host. These identity types cannot substitute for one another.

## Create and protect a solo DID

1. Set up [wallet recovery](wallet-recovery.md) before moving browsers. The browser generates two independent ML-DSA-65 seeds for this DID. Your wallet storage key encrypts the active seed. A commitment to the next public key fixes the authorized successor.
2. Save the **DID backup** privately. It contains the signed public history and the encrypted active key. Store all **three unencrypted DID shares** separately and remove copies from shared or synchronized download folders. Anyone with two shares and the public history can take over the DID. The wallet kit and the DID shares have separate purposes.
3. Approve the wallet save. The service receives the public history, a controller signature and the wallet approval. Signing seeds and successor shares stay on your device. The service can see the association with your wallet even if you never publish.
4. Keep a separate record of your latest verified event digest, called the **head**. A verifier can use **Export history** with **Verify someone’s public history** or the [offline CLI](identity-cli.md). Share only the public history. Independently compare the DID and head. To prove possession of the active key, use a fresh challenge bound to the intended verifier.

## Rotate, recover or publish

| Goal | What you need | Result |
| --- | --- | --- |
| Import identity | Current DID backup and the original wallet storage key | Restores the active key without changing history. A synced passkey alone is insufficient. |
| Rotate key | Current history and two distinct DID shares from the latest kit | Activates the precommitted key, commits to a fresh successor and creates a new backup and shares. The DID stays the same. |
| Recover identity | Latest public history or DID backup and two latest DID shares | Rotates the signing key even in another wallet. This cannot restore a wallet account, files, credential bindings or offices. |
| Publish mirror | Encrypted key cached by this browser or current DID backup, plus the wallet storage key | Makes the history readable at `/kel/<inception digest>.json`. Use **Announce to network** separately to advertise it. |

Never sign competing successors from one kit. If saving fails, retain the newly signed history and kit. Check the last confirmed head before retrying. After rotation, verify the new backup and store the shares separately. Two shares from the previous version can still reconstruct the now-active signing key. Securely retire those copies and refresh the mirrors and relying parties. Withdrawing a mirror cannot recall copies.

## Signed history

The [Rust core](../crates/identity/src/lib.rs) and [TypeScript SDK](../packages/identity/index.ts) verify the native `zweb.solo/1` format.

- A bundle has exactly `profile`, `did` and ordered `events`. Each entry contains the exact signed JSON text in `raw` and an unpadded base64url ML-DSA-65 signature in `sig`. The first event is inception at sequence zero. Subsequent rotations name the preceding head, open its successor commitment and sign with that successor. Reused signing keys, inconsistent encodings and missing pinned ancestors fail verification. Histories have at most 128 events. Browser history files are limited to 1 MiB.
- Compute a digest by prepending a zero byte to the SHA-256 result, encoding as unpadded base64url and replacing the first character with `I`. For each event hash the exact prescribed field order with the digest field replaced by 44 `#` characters. At inception replace the identifier field with the same placeholder, then set both fields to the resulting digest. A key commitment hashes the UTF-8 text `zweb.solo.key/1:` followed by the unpadded base64url public key.
- Resolution projects the latest public key into the DID document as `{"kty":"AKP","alg":"ML-DSA-65","pub":"…"}` for authentication and assertions. A document alone omits the signatures and continuity evidence.
- The [key file](../packages/identity/kit.ts) uses AES-256-GCM with a random 96-bit IV. Associated data binds `zweb.solo.keyfile/1`, DID and head. The private `zweb.solo.backup/1` wraps the bundle and key file. [Successor shares](../packages/identity/recovery.ts) reconstruct the seed on a single device. They provide no distributed signing or independently enforced guardian approvals.

The [resolver](../packages/identity/resolver.ts) checks saved heads and rejects observed forks. An independent [three-of-four checkpoint](identity-witness.md) adds fresh evidence. A signed history cannot establish global freshness. Clearing browser storage removes local pins and keys. A compromised wallet origin can access unlocked secrets. Keep independent checkpoints and use reviewed software.
