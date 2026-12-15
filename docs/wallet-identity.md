# Portable identity and control

A wallet can hold multiple independent identifiers. Each begins with an Ed25519 key and a commitment to a separate successor. The digest of the inception event determines the identifier. The controller can take the signed history and key material to another wallet without the original account, domain, database or operator.

## Choosing a method

| Approach | Decision |
| --- | --- |
| [KERI](https://trustoverip.github.io/kswg-keri-specification/index.html) and the [did:keri draft](https://weboftrust.github.io/keridoc/docs/resources/mdfiles/draft-pfeairheller-did-keri/) | Use a restricted inception and rotation profile. Verify succession against an earlier commitment. Test exact event bytes against an independent implementation. |
| [did:cel](https://w3c-ccg.github.io/did-cel-spec/) | Its cryptographic event logs and replaceable witnesses fit the goals. This implementation uses KERI pre-rotation and a separately pinned witness policy. |
| [did:scid](https://lf-toip.atlassian.net/wiki/spaces/HOME/pages/88572360) | Adopt its separation between identifier and metadata location. No second identifier namespace or discovery convention is needed for direct exchange. |
| [did:web](hosted-identity.md) | Retain explicit hosted compatibility. A separate web identity can never silently become the same portable identifier. |

## Operating the wallet

1. Open **DID & keys → Create portable DID**. The browser creates two independent random seeds. Choose a strong, unique passphrase for the active key. Keep a backup of the public history and the encrypted key. Record the latest event digest separately.
2. Store each of the three unencrypted successor shares in a different secure place. Avoid synchronized Downloads folders. The browser initially places the files together. Anyone obtaining two shares has succession authority. The confirmation records your acknowledgment, and cannot verify that you moved the files.
3. Approve saving to this account with your passkey. Sharing a DID across relationships makes those relationships linkable. Leave publication off for private use. A private history is still visible to this account's service operator.
4. Give a verifier the **Export history** file. They can use **Verify someone’s public history** or the [offline CLI](identity-cli.md). Compare the DID and latest digest through a trusted channel. A JSON DID document alone omits the proofs. Challenge the holder with a fresh, audience-bound nonce for proof of current key possession.
5. **Import identity** with the latest history, encrypted signing key and passphrase to keep the same signing key. **Recover identity** with the latest history and two matching successor shares to replace a lost key, even from a different account. **Rotate key** uses the same successor mechanism from an existing wallet. Never sign two different successors from the same kit. If saving fails, retain the new kit and retry the same signed history.
6. After rotation, secure and verify the new kit. Retire prior shares securely. Two previous shares still reconstruct the now-active key and could also sign a competing branch from the earlier state. Refresh relying parties and every mirror you control. Withdrawing a mirror cannot recall distributed copies.

A malicious or compromised website could change the JavaScript that handles keys. Use a reviewed local build or the offline CLI for sensitive custody. A two-of-three file backup reconstructs a seed on one device. It does not implement distributed threshold signing or independently enforced guardian approval. Losing two shares prevents further rotation unless another copy exists. The passkey alone cannot repair this.

## Protocol boundary

- The [Rust core](../crates/identity/src/lib.rs) and [TypeScript SDK](../packages/identity/index.ts) accept KERI 1.0 JSON inception and rotation with one transferable Ed25519 key, one committed successor, SHA2-256 self-addressing digests and no native witness list. The method-specific identifier is the inception prefix. Version 1 is sequence 0. The profile accepts at most 1,024 events.
- The Web5 envelope contains exactly `profile` equal to `web5.kel/1`, `did`, and ordered `events`. Each entry carries the exact signed JSON string in `raw` and a detached unpadded base64url signature in `sig`. Each new key opens the preceding commitment and signs its rotation. A resolver replays all events, verifies the pinned head if provided, then derives a DID document with the active public key. [KERIpy interoperability evidence](../crates/identity/fixtures/README.md) covers the signed events. The envelope, projected document and key files are application conventions. Full CESR transport, delegation and multisignature KERI processing are outside this profile.
- The encrypted operational key uses AES-256-GCM with a random IV and salted PBKDF2-HMAC-SHA256 at 600,000 iterations. Associated data binds the format, DID and event digest. For successor backup, random masks A and B and C = seed XOR A XOR B yield three separate pairs AB, BC and CA. Reconstruction checks matching metadata, overlapping pieces and the public commitment.
- The authenticated service accepts the public bundle only with a passkey-approved command and a controller signature over the origin, account, DID, new head, prior account head and publication choice. It requires continuity with every stored copy on this host. The browser remembers previously seen heads in local storage. Clearing storage loses this additional check. Exporting history remains essential.
- Public mirrors expose only the bundle at `/kel/<identifier-prefix>.json`. Copies may live at arbitrary URLs. The [resolver](../packages/identity/resolver.ts) accepts compatible extensions, rejects observed forks and checks saved heads. On a connected [Zweb node](node.md), choose **Publish mirror** and then **Announce to network** under **DID & keys**. Each step requires approval. Existing mirrors stay unannounced until approved. Peers on the same network can then resolve the bare DID in **Network**. Stopping announcements cannot erase copies held elsewhere. A carried bundle resolves immediately. Mirror lookup discloses interest to the selected operators.
- Self-certification proves lineage. A fresh [three-of-four checkpoint](identity-witness.md) provides additional evidence under an externally configured trust policy. Neither proves the absence of unknown later events. Stop on observed conflicts. There is no automatic fork arbitration, public registry, blockchain anchor or post-quantum migration in this profile.

## Authority and privacy

A portable identity does not replace the local account, authorize an existing office, move vault contents, or rebind past credentials. Login, OpenID holder keys, federation transport, and organization authority keep their own policies. The operator of a lost account can still have access to its records. Recovery restores control over the DID only. An organization accepting a new controller must separately evaluate its own governed reassignment and recovery rules.
