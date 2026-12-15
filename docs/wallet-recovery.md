# Wallet access, recovery and encrypted files

**Pair a second trusted device before you lose the first one.** In the [DID wallet design](did-wallet.md), a phone and a Mac can run independently distributed clients. Each controls its own signing and key establishment material. A passkey or biometric check authorizes local use. A passkey synchronized to another computer alone cannot reconstruct the wallet.

The following requirements describe DID wallet behavior. [Hosted workspace procedures](#hosted-workspace-access) apply only to applications using a local account registry.

## Link another device

1. On a device allowed to enroll another, open **Devices** (`/#/security`), choose a relay both devices can reach and select **Show pairing QR**. In the new wallet, choose **Link this device** and scan the short-lived QR code directly. Treat the invitation as private. It must never expose signing seeds, raw file keys, recovery shares or an enduring access grant.
2. The new wallet verifies the DID and history against the invitation and independent checkpoints where available. It checks signed service information. A relay, history peer or QR reader has no power to choose a trusted DWN. The clients may use different origins and different local unlock methods.
3. The new device generates its own ML-DSA-65 signer and ML-KEM-768 key material and proves possession. Both devices authenticate the pairing exchange. Compare the confirmation information on the two devices you control. Cancel on mismatch.
4. On the enrolled device, review exactly which data and actions the new device can access, including whether it may enroll a replacement. Approve the signed delegation. Transfer only the necessary keys, provider pins and private discovery material encrypted for that recipient. No controller or successor key leaves its custody through pairing.
5. Verify the same DID on both devices. Turn off the first device. On the second, independently discover an authorized storage provider, prove access and open an existing encrypted record. Check that operations outside the granted rights fail. A lost reply must never issue broader rights or a second grant.

Both clients need a path to exchange pairing messages. A replaceable relay may carry ciphertext. The clients do not have to share a web host, login service or session. A phone cannot reach a Mac by connecting to its own `localhost`. A second browser profile on one machine provides no protection against losing that machine.

## If a device is lost

Use a surviving device with revocation authority or the controller to identify and revoke the missing device’s grant. Propagate the signed change to the affected providers and verify rejection of the old authority, including any grants that depend on it. Review pending transfers and replace affected data keys for future records. A disconnected provider can only enforce changes it has learned. Follow the freshness limits in the [wallet specification](did-wallet.md).

Enroll a replacement from a surviving device with sufficient authority. If every authorized device is gone, use independent [controller recovery](wallet-identity.md#rotate-recover-or-publish). DID recovery cannot recreate lost decryption keys. Keep an independent path to recover file keys and encrypted records if required. Revocation cannot erase previously delivered keys, cached plaintext or historical copies.

## Hosted workspace access

The instructions below cover an application’s hosted account, passkeys and account-bound exports. These procedures cannot enroll a device into the DID wallet or rotate its controller. A hosted workspace’s recovery kit remains optional.

Your browser stores encrypted key material and non-exportable wrapping keys in IndexedDB. A synced passkey alone cannot replace that local state. Clearing site data, using a private window or losing the device can cost you access. Use a trusted browser with persistent storage. Code delivered by a compromised service could capture secrets even from a valid session. This client needs independent security review and physical-device exercises before consequential use.

### Link hosted workspace profiles

Open `/workspace/` on the same application origin in both profiles, including scheme, hostname and port. For a local test on one Mac, open <http://localhost:4180/workspace/> in the browser and launch the [Mac app](../apps/desktop/README.md#first-use) in workspace mode (`--workspace`). On a different computer, `localhost` points to that computer. For separate physical devices, use one [trusted HTTPS deployment](../apps/desktop/README.md#connect-to-an-https-workspace) reachable by both from the start. Two profiles on the same machine cannot protect against losing the machine.

1. On your signed-in device, open **Passkeys** (`/workspace/#/security`), select **Set up another device** and choose **Copy code**. Keep both windows open. The link lasts five minutes.
2. On the new device, choose **Link this device**, enter the 43-character **Link code** and choose **Continue**. Check that the displayed workspace account ID matches the original screen. Select **Create passkey**. Follow the prompts to create the passkey and confirm you control it.
3. Read the eight-digit **Comparison number** directly from your new device. Type it on your signed-in device and choose **Approve device**. Confirm with your existing passkey and any required independent approvals. Only approve a device you control. Never send either code to someone else or use a comparison number someone sends you.
4. Wait for the new device to save its keys, then choose **Sign in with passkey** there. Confirm the **Workspace account ID** under **Passkeys** matches and open a previously saved file. Record each [enrollment fingerprint](../apps/verifier/PASSKEY.md) separately if you verify journal exports.

Cancel on both devices if either screen looks wrong. If the link expires before approval, start again. After approval, closing the window cannot revoke an enrollment. If sign-in was interrupted, try signing in on the new device once its keys are saved. If the new device never saved its keys, remove the unused enrollment on the original device before trying again.

**Add passkey** enrolls an additional credential in the current profile. It cannot provision a different browser or app. Linking keeps your existing sessions and gives the new device access to the same account and files. A linked device with a copy of your [portable DID backup](wallet-identity.md) can use the shared storage key to unlock its active key. Keep the backup, successor shares and independent signing authorities private.

### Remove a hosted workspace passkey

On another enrolled workspace profile, open **Passkeys**. Check the enrollment fingerprints and select **Remove passkey** for a credential on the lost device. Approve with a different enrolled passkey. Removal signs you out everywhere. Sign back in and repeat for any additional credentials on the lost device. The last passkey cannot be removed. Link a replacement device while you still have access.

Revocation blocks future wallet access with that credential. It cannot erase a passkey from its provider, wipe a lost device or withdraw copies of the storage key and decrypted files. Treat those copies as exposed if the device is compromised. Review delegated permissions and protect sensitive data under new keys where appropriate.

## Prepare a kit

This kit protects the hosted workspace account and its file key. Activate one if you need a fallback after losing every device or want to [decrypt exported files offline](#decrypt-an-export-without-the-service). It protects the same storage key, including access to files saved before you created the kit.

1. Open **Passkeys → Set up account recovery**. For an existing kit, select **Replace recovery kit**.
2. Select **Prepare recovery kit** and confirm with your passkey. Download the encrypted archive and three wallet shares. Each share is sensitive. Keep the three shares in separate secure places and back up the archive independently. Avoid synced folders and remove redundant copies from Downloads and trash.
3. Reopen the archive and any two distinct shares in the verification form. The browser compares the restored payload to the kit it just generated. Select **Verify and activate with passkey**. Check that the wallet reports recovery enabled. If activation was interrupted, retain the kit and check the status before trying again.
4. Keep independent backups of [encrypted drive exports](dwn.md) and receipt fingerprints. A recovery kit contains key material only. It cannot recreate deleted files or prove which copy is current. Back up independent signing authorities and organization keys separately.

Anyone holding the archive and two shares can read exported files protected by that wallet key. The active kit can also replace all passkeys, subject to any witnessed approval requirements. Disabling or replacing a kit blocks further use of that authority to sign in. It cannot recall offline copies or revoke the ability to read exported ciphertext. If a quorum is compromised, protect any affected data under new keys and retire old copies where possible.

## Replace lost passkeys

While signed out on the original workspace, select **Recover with account kit**. Choose your archive and any two matching shares, then **Open recovery archive**. Check the account ID and service. Select **Replace all passkeys**, create a new passkey and confirm possession. Keep your separate signing device available if you enabled witnessed approvals.

A successful replacement consumes the account recovery authority and revokes the previous passkeys and sessions. The wallet restores the file key locally. Link a second device again and activate a fresh kit if you still want the fallback. Review external grants, agent access and affected organizational roles separately. See the [account protocol](account-recovery.md) for replay rules and authority boundaries.

If the connection drops after replacement, try signing in with the new passkey in that same browser. If file access is missing, open **Passkeys → Restore files from recovery kit**. Use the active kit or the kit that most recently replaced the passkeys. The wallet checks the recovered public key against an authenticated service fingerprint before saving a missing file key. This cannot activate a spent recovery authority or overwrite a different local file key.

## Decrypt an export without the service

For a hosted workspace export, open the details for a file or note and select **Export ciphertext**. Keep the downloaded JSON unchanged. Reformatting the JSON or sorting its keys breaks the streaming format.

To recover, use a trusted checkout with dependencies installed, disconnect from the network and work on a private encrypted volume. Specify a new output path on a filesystem that supports hard links and has room for the decrypted file.

```sh
bun --no-env-file scripts/recovery-wallet-offline.ts archive.json part-a.json part-b.json record.encrypted.json restored.bin
```

The tool authenticates the manifest, any index pages and each chunk under the archived wallet key. It reads one encrypted record at a time and retains the list of chunk IDs in memory. The output becomes visible at the requested path only after the complete export passes authentication. An existing file is never overwritten. The tool cannot sign in, check an export's freshness, verify current credential status or restore a deleted account.

Plaintext is staged with restrictive Unix permissions in a private `.zweb-recovery-*` directory beside the requested output. The tool cleans up on success or error. After a crash or power loss, check for an interrupted recovery in that directory and protect or remove any remaining plaintext.

## Implementation and tests

The hosted [archive codec](../packages/identity/wallet-archive.ts) generates a fresh random AES-256-GCM key and an archive ID. Every share contains two of three XOR pads. Two distinct shares together reconstruct the archive key in the browser. The shares do not sign anything individually. The archived [wallet payload](../apps/console/src/wallet-backup.ts) contains the original origin and account ID, the 32-byte storage secret and fresh 32-byte recovery salt. See the [account protocol](account-recovery.md) for key derivation. Temporary byte arrays are cleared where feasible. JavaScript cannot guarantee erasure of strings.

Run `bun test apps/console/src/link-crypto.test.ts packages/identity/wallet-archive.test.ts scripts/recovery-wallet-offline.test.ts`. After building the console and debug backend, run `bun --no-env-file scripts/link-e2e.ts` for separate profiles and `bun run test:recovery` for kit replacement. The browser exercises use isolated virtual authenticators and check that selected secrets do not appear in requests. They cannot establish independent custody of the shares, physical authenticator behavior or integrity of the client code supplied by an operator.
