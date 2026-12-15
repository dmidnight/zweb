# Portable identity and control

The [DID wallet specification](did-wallet.md) defines the target behavior. Creating a personal wallet creates a self-certifying DID locally. An application may associate its own account with the DID, but that account has no authority to issue, rotate or recover the identifier. Closing an account or replacing a storage provider must leave the DID usable.

A `did:zweb:solo:I…` identifier commits to the first signed event. A verifier with the public history can derive the verification methods immediately, including offline. Resolving a bare DID on another device depends on a reachable copy of that history. [Network discovery](node.md) must distinguish a peer supplying a history from a storage node authorized by the controller.

A [witnessed group](../crates/authority/operator.md) uses a separate `did:zwebpq:…` identity with controller, recovery and witness quorums. An optional [hosted identifier](hosted-identity.md) depends on its domain and host. Neither of these replaces the personal wallet DID.

## Create and protect a solo DID

1. Generate independent current and successor ML-DSA-65 keys locally. Sign the inception event with a commitment to the successor and verify the resulting DID, signed history and current event digest, called the **head**. The wallet must be usable before publication, node selection or payment.
2. Give the first device its own signing key and key establishment material. A controller authorizes device rights. Protect the controller independently of the storage key shared for reading records. No device enrollment may copy the controller seed, successor material, other devices’ signing keys or an equivalent means of unlocking them.
3. Preserve independent control recovery material and an authenticated record of the latest head. A verifier can use the [offline CLI](identity-cli.md). A fresh challenge bound to the verifier distinguishes current key possession from merely presenting public history.
4. [Link a second device](wallet-recovery.md#link-another-device) and verify its access. Device delegation, controller recovery and backup of encrypted files are separate decisions.
5. Keep private routes confidential. Publish only the history and service information intended for public resolution. Accept a storage destination only after checking the controller’s signed authorization, provider identity and freshness under the wallet policy. Replacing a provider must not require a new DID.

## Rotate, recover or publish

| Goal | Required authority | Result |
| --- | --- | --- |
| Replace a phone | Surviving device with enrollment rights or the controller | A new device receives its own delegation. Revoke the missing device separately. |
| Rotate the controller | Current history, the precommitted successor and a fresh successor commitment | A signed rotation preserves the DID. Recheck device authority and service descriptors against the new head. |
| Recover the controller | Verified history and independent successor recovery material | A new controller can reestablish device authority. File decryption, credential bindings and organizational offices still require their own evidence. |
| Publish a public mirror | Explicit controller authorization to publish | Peers can verify public history. Serving a copy grants no authority over data. |

Never authorize competing successors. Retain a newly signed event across interruptions and retry the exact update after checking the last confirmed head. Keep recovery material for the new commitment independent of operational keys. Withdrawn publications may survive on third-party mirrors.

## Signed history

The [Rust core](../crates/identity/src/lib.rs) and [TypeScript SDK](../packages/identity/index.ts) verify the native `zweb.solo/1` format.

- A bundle has exactly `profile`, `did` and ordered `events`. Each entry contains the exact signed JSON text in `raw` and an unpadded base64url ML-DSA-65 signature in `sig`. The first event is inception at sequence zero. Subsequent rotations name the preceding head, open its successor commitment and sign with that successor. Reused signing keys, inconsistent encodings and missing pinned ancestors fail verification. Histories have at most 128 events. Browser history files are limited to 1 MiB.
- Compute a digest by prepending a zero byte to the SHA-256 result, encoding as unpadded base64url and replacing the first character with `I`. For each event hash the exact prescribed field order with the digest field replaced by 44 `#` characters. At inception replace the identifier field with the same placeholder, then set both fields to the resulting digest. A key commitment hashes the UTF-8 text `zweb.solo.key/1:` followed by the unpadded base64url public key.
- Resolution projects the latest public key into the DID document as `{"kty":"AKP","alg":"ML-DSA-65","pub":"…"}` for authentication and assertions. This base projection covers key history. Verify service information under the [wallet discovery rules](did-wallet.md) before using it. A document alone omits the signatures and continuity evidence.
- The [key file](../packages/identity/kit.ts) uses AES-256-GCM with a random 96-bit IV. Associated data binds `zweb.solo.keyfile/1`, DID and head. The private `zweb.solo.backup/1` wraps the bundle and key file. [Successor shares](../packages/identity/recovery.ts) reconstruct the seed on a single device. They provide no distributed signing or independently enforced guardian approvals.

The [resolver](../packages/identity/resolver.ts) checks saved heads and rejects observed forks. An independent [three-of-four checkpoint](identity-witness.md) adds fresh evidence. A signed history cannot establish global freshness. Clearing browser storage removes local pins and keys. A compromised wallet origin can access unlocked secrets. Keep independent checkpoints and use reviewed software.

## Hosted workspace imports

The hosted workspace’s **DID & keys → Create portable DID** command saves a separate controller association with that workspace. This is an optional import and publication path. Its **DID backup** contains public history and an active key encrypted with the workspace storage key. Anyone with both that file and the workspace storage key can sign as that controller. Keep those backups out of shared drive contents. Never use a workspace storage key as the controller wrapping key for a new DID wallet.

The workspace **DID shares** protect a precommitted successor. Two matching shares and the current history suffice to take over that identity. Keep all three shares separately. After rotation, two previous shares can still reconstruct the now-active signing key. Protect or securely retire them. Hosted account recovery kits serve a different purpose.

**Publish mirror** makes public history readable at `/kel/<inception digest>.json`. **Announce to network** separately advertises it. The workspace learns the association even if the mirror stays private.
