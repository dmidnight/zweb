# Wallet recovery and private records

A lost device should not force someone to abandon a portable DID or the files held at an encrypted provider. The wallet combines independently generated keys in one offline backup. It deliberately separates everyday file access from emergency sign-in authority. An administrator who can replace the web application can also change what it does with secrets. Use a reviewed client and an isolated, trusted browser before assembling a quorum. This implementation needs independent security review and physical-device exercises before consequential use.

## Set up before losing a device

1. Register a second passkey on an independent device. If you use a portable DID, finish its initial setup and check its latest public head.
2. Open **Passkeys → Wallet recovery → Set up wallet recovery**. Use a unique, high-entropy passphrase of at least 14 characters for the daily storage key. To preserve an existing storage key while replacing a kit, select **Keep my current daily key** and unlock the current file.
3. Optionally select one existing portable identity and its two current successor shares. This gives anyone holding a wallet recovery quorum the power to rotate that DID. Leave this option off to keep those authorities independent. Maintain separate kits for other identities.
4. Download the encrypted daily key, encrypted wallet archive and three wallet shares. Each wallet share is sensitive and unencrypted. Store the archive separately and distribute shares to independent locations. Do not leave a quorum in Downloads, synced folders, backups or trash. A browser download cannot guarantee independent custody.
5. Reopen the downloaded archive and two distinct wallet shares in the verification form. The wallet checks the reconstructed payload against the new kit before requesting a passkey approval. Check the enabled status. Secure the files even if the network response was lost.
6. In **Encrypted storage** unlock the **Private vault** with your daily key and passphrase. Notes, titles and credential copies are encrypted client-side. These copies are opaque files and do not automatically become presentable credentials. Ordinary uploads can use the same key by selecting the optional daily key file. Files with independent passwords still require those passwords.
7. Use **Export ciphertext** for each important record. Keep copies off-host with independently retained receipt fingerprints and IDs. Recovery keys cannot recreate deleted files. The provider can observe metadata. The organization vault and its operational history remain separate and service-readable.

## Replace a lost passkey

While signed out on the original service, select **Recover with wallet kit**. Provide the archive, any two matching wallet shares and a new daily passphrase. Save the new daily key. If a portable DID was included, recover its public history and successor shares to separate secure locations. Compare them against independently retained heads before using **Recover identity**. The browser rejects a known conflicting or stale DID history. It cannot detect an unobserved newer head.

Select **Replace all passkeys**, create the replacement and confirm possession. This consumes the prior recovery authority. Enroll a fresh kit immediately using the restored daily key. Review and revoke any compromised agents, office permissions or external grants separately. Existing membership remains attached to the same account. See the [account protocol](account-recovery.md) for session invalidation and replay rules.

Changing a daily passphrase rewraps the existing storage secret. A leaked archive and quorum can still decrypt old ciphertexts after account recovery is disabled. After exposure, generate a new daily secret, re-encrypt affected records, rotate the DID under its own rules and retire old replicas where possible. Refresh any archive carrying successor shares after every DID rotation. Old DID shares may still control a past branch.

## Without the original service

Use a trusted, offline checkout with dependencies already installed. Work on a private encrypted volume. This command reads one exported record and writes the recovered plaintext to a new path using restrictive Unix permissions. It never uses the server, accepts passwords on the command line or overwrites an output file.

```sh
bun scripts/recovery-wallet-offline.ts archive.json part-a.json part-b.json record.encrypted.json restored.bin
```

For an included DID use `--history`, `--did-share-1` or `--did-share-2` in place of the record filename. Write each share directly to a separate secure location. Verify history freshness before using the files with another wallet. Local decryption alone does not prove that an export is current, that a credential is valid or that a different service owes anyone access. Lost server accounts cannot be reconstructed by this command.

## Implementation and evidence

The [archive codec](../packages/identity/wallet-archive.ts) generates a random AES-256-GCM key. Two out of three replicated XOR parts reconstruct it. A random kit ID binds the envelope and its parts. This is backup sharing, not threshold signing. The daily file wraps only a separate random storage secret using AES-256-GCM, wallet-bound additional authenticated data and PBKDF2-HMAC-SHA256 with a random salt and 600,000 iterations. The [existing storage envelope](dwn.md) encrypts each record independently. The archive is limited to 2 MiB of serialized payload. The browser clears temporary byte arrays where feasible but cannot guarantee erasure of JavaScript strings.

Run `bun test packages/identity/wallet-archive.test.ts packages/dwn/client-vault.test.ts scripts/recovery-wallet-offline.test.ts`. With the console and debug backend built, run `bun scripts/recovery-wallet.ts`. Two isolated virtual authenticators exercise backup verification, duplicate-share refusal, private record storage, passkey loss, session invalidation, DID export, recovery consumption and note recovery on the second device. The test checks request bodies for selected secrets. It cannot establish independence of actual custodians or the integrity of remotely delivered code.
