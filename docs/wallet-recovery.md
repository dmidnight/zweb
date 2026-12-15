# Wallet recovery and encrypted files

Create a recovery kit before you lose your browser profile. The wallet creates a random encryption key for your files when you register. The same wallet key protects your files and notes across uploads. A replacement kit keeps this key, including access to files saved before you made your first kit.

Your browser stores encrypted key material and non-exportable wrapping keys in IndexedDB. A synced passkey alone cannot replace that local state. Clearing site data, using a private window or losing the device can cost you access. Use a trusted browser with persistent storage. Code delivered by a compromised service could capture secrets even from a valid session. This client needs independent security review and physical-device exercises before consequential use.

## Prepare a kit

1. Open **Passkeys → Wallet recovery → Set up wallet recovery**. For an existing kit, select **Replace recovery kit**.
2. Select **Prepare wallet kit** and confirm with your passkey. Download the encrypted archive and three wallet shares. Each share is sensitive. Keep the three shares in separate secure places and back up the archive independently. Avoid synced folders and remove redundant copies from Downloads and trash.
3. Reopen the archive and any two distinct shares in the verification form. The browser compares the restored payload to the kit it just generated. Select **Verify and activate with passkey**. Check that the wallet reports recovery enabled. If activation was interrupted, retain the kit and check the status before trying again.
4. Keep independent backups of [encrypted drive exports](dwn.md) and receipt fingerprints. A recovery kit contains key material only. It cannot recreate deleted files or prove which copy is current. Back up independent signing authorities and organization keys separately.

Anyone holding the archive and two shares can read exported files protected by that wallet key. The active kit can also replace all passkeys, subject to any witnessed approval requirements. Disabling or replacing a kit blocks further use of that authority to sign in. It cannot recall offline copies or revoke the ability to read exported ciphertext. If a quorum is compromised, protect any affected data under new keys and retire old copies where possible.

## Replace lost passkeys

While signed out on the original service, select **Recover with wallet kit**. Choose your archive and any two matching shares, then **Open wallet archive**. Check the account ID and service. Select **Replace all passkeys**, create a new passkey and confirm possession. Keep your separate signing device available if you enabled witnessed approvals.

A successful replacement consumes the account recovery authority and revokes the previous passkeys and sessions. The wallet restores the file key locally. Set up a new kit right away. Review external grants, agent access and affected organizational roles separately. See the [account protocol](account-recovery.md) for replay rules and authority boundaries.

If the connection drops after replacement, try signing in with the new passkey in that same browser. If file access is missing, open **Passkeys → Restore files from wallet kit**. Use the active kit or the kit that most recently replaced the passkeys. The wallet checks the recovered public key against an authenticated service fingerprint before saving a missing file key. This cannot activate a spent recovery authority or overwrite a different local file key.

## Decrypt an export without the service

Use a trusted checkout with dependencies installed, disconnect from the network and work on a private encrypted volume. The following command reads an exported manifest and its encrypted chunks. It writes the plaintext to a new path with restrictive Unix permissions and refuses to overwrite an existing file.

```sh
bun --no-env-file scripts/recovery-wallet-offline.ts archive.json part-a.json part-b.json record.encrypted.json restored.bin
```

The tool authenticates the exported bytes under the archived wallet key. It cannot sign in, check an export's freshness, verify current credential status or restore a deleted account.

## Implementation and tests

The [archive codec](../packages/identity/wallet-archive.ts) generates a fresh random AES-256-GCM key and an archive ID. Every share contains two of three XOR pads. Two distinct shares together reconstruct the archive key in the browser. The shares do not sign anything individually. The archived [wallet payload](../apps/console/src/wallet-backup.ts) contains the original origin and account ID, the 32-byte storage secret and fresh 32-byte recovery salt. See the [account protocol](account-recovery.md) for key derivation. Temporary byte arrays are cleared where feasible. JavaScript cannot guarantee erasure of strings.

Run `bun test packages/identity/wallet-archive.test.ts scripts/recovery-wallet-offline.test.ts`. After building the console and debug backend, run `bun run test:recovery`. The browser exercise uses isolated virtual authenticators and checks that selected secrets do not appear in requests. It cannot establish independent custody of the shares, physical authenticator behavior or integrity of the client code supplied by an operator.
