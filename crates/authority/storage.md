# Hybrid record transfer

`zweb-seal` works offline on macOS and Linux. It encrypts each record separately for each authorized recipient and can re-encrypt an existing encrypted record for a new device or provider. The candidate CLI does not alter existing DWN records or grant a server access to the plaintext. Its cryptographic composition and custody model still require independent review.

## Local exercise

Run from the repository root with Rust 1.96. The example creates an isolated directory containing **disposable test keys** and a small sample record. Keep it outside any repository or synchronized directory. Each command takes file paths. The private keys, message and decrypted output stay out of stdout. The authority key generator writes only the public key to stdout.

```sh
set -eu
umask 077
cargo +1.96.0 build --locked --manifest-path crates/authority/Cargo.toml --bin zweb-authority --bin zweb-seal
bin="$PWD/crates/authority/target/debug"
work="$(mktemp -d)"
cd "$work"
mkdir provider-a provider-b pins
"$bin/zweb-authority" keygen author.key >author.pub
"$bin/zweb-authority" keygen owner.key >owner.pub
"$bin/zweb-seal" keygen device.seed
"$bin/zweb-seal" keygen recovery.seed

printf '%s' '{"epoch":1,"network":"test","object":"r1","policy":"local-1","purpose":"storage.record","version":1}' >first.json
printf '%s' '{"epoch":2,"network":"test","object":"r1","policy":"local-2","purpose":"storage.backup","version":2}' >backup.json
printf '%s' 'example file' >input
"$bin/zweb-seal" certify owner.key device.seed first.json device.cert
"$bin/zweb-seal" certify owner.key recovery.seed backup.json recovery.cert

"$bin/zweb-seal" seal author.key owner.pub device.cert first.json input provider-a/record pins/first
"$bin/zweb-seal" reencrypt device.seed author.pub owner.pub first.json provider-a/record pins/first author.key owner.pub recovery.cert backup.json provider-b/record pins/backup
"$bin/zweb-seal" restore recovery.seed author.pub owner.pub backup.json provider-b/record pins/backup recovered
cmp input recovered
printf 'Disposable exercise directory %s\n' "$work"
```

Delete the disposable directory when finished. Tests also exercise a restore after removing the old provider file, device seed, certification files and signing keys.

## Trust and custody

- Only the envelope goes to a provider. Keep pinned signing keys, current key epochs, policy, object context and SHA-384 envelope checkpoints in separately authenticated custody. Check the owner and sender against verified authority history. Never derive a trusted checkpoint from a provider response. A rollback of all local trust records defeats rollback detection.
- The owner certifies one X-Wing public key per epoch and network. The sender verifies the certificate under the independently pinned owner before sealing. Generate distinct seeds for every device and recovery recipient. For a replacement within the same authority, advance the epoch. A provider-only move can retain the same recipient. Every re-encryption advances the content version by exactly one. Use a distinct device authority for parallel independent recipients.
- The sample co-locates keys for convenience. A real handoff separates certification, authoring and decryption. The sender needs the signed certificate and the trusted owner public key. Restore uses the recipient seed and trusted public metadata, without signing keys. Re-encryption also needs the old recipient secret and an authorized new sender. The caller enforces the policy represented by the policy identifier and keeps a single authoritative checkpoint.
- Key files are **unencrypted**. Use an isolated host and protected, owner-controlled paths. The CLI requires single-link mode 0600 secret files and rejects final-component symlinks. Its output files use atomic no-overwrite installation. Envelope and checkpoint writes are separate. If a command fails, discard any uncommitted result and retry with fresh paths. Never import a partial transfer.
- The CLI accepts storage.record, storage.backup and storage.replica purposes. Agent handoffs use the grant-aware library path. This profile accepts up to 8 MiB of binary plaintext. Use canonical JSON with sorted keys, no trailing newline, safe positive integer counters and printable ASCII identifiers up to 256 bytes without spaces.

## Candidate wire profile

The profile is `zweb.candidate.xwing06.hkdf-sha384.aes256gcm/1`. Binary fields are lowercase hex. The [X-Wing draft 06](https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-06.html) implementation combines ML-KEM-768 and X25519. We additionally reject noncanonical and noncontributory X25519 inputs. All signatures use the [hybrid signature transcript](../hybrid-signature/README.md). A binding below means SHA-384 of the canonical JSON array.

1. The certificate signs the raw X-Wing public key under purpose `storage.recipient` with binding `[profile,network,epoch]` as context.
2. Fresh encapsulation and a fresh 96-bit nonce produce a binding `[profile,sender,owner,kem,network,epoch,object,version,policy,purpose,encapsulation,nonce]`. The sender and owner are the full hex hybrid public keys. The KEM key is the full hex recipient key. The binding supplies the associated data.
3. [HKDF](https://www.rfc-editor.org/rfc/rfc5869.html) with SHA-384 takes the X-Wing shared secret, the ASCII profile as salt, and ASCII `zweb.storage.content-key`, one zero byte and the binding as info. It produces a fresh 32-byte AES-256-GCM key. Ciphertext includes the trailing 16-byte authentication tag.
4. The sender signs SHA-384 of the ciphertext and tag under purpose `storage.envelope` and the associated data as context. The receiver checks this signature before decapsulation and requires the GCM tag before releasing bytes. A trusted checkpoint is the lowercase hex SHA-384 digest of the complete canonical envelope, stored as a canonical JSON string.

Neither re-encryption nor retirement can recall previous copies. The envelope leaks length and traffic metadata. Static recipient seed compromise allows historical decryption. There is no transport security, hardware isolation, authenticated global checkpoint service or independent authorization policy evaluator in this file utility.
