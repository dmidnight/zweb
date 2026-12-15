# Organization checkpoint witness

The witness runs in a separate process with an ML-DSA-65 key, SQLite journal and authenticated Unix socket. The Compose web service mounts only the IPC volume, read-only. The witness has no public HTTP port. The process reads full organization journals while checking signatures and ancestry, so run it within the same authorized data boundary. It retains countersigned checkpoints and fork incidents. Event payloads stay in memory during verification.

Set `WEB5_WITNESS_DIR` on the witness, and `WEB5_WITNESS_SOCKET` on both services. Use separate private directories with mode 0700 for the database and socket. The shared client file contains a random authentication token and the initially trusted witness fingerprint. Do not log or publish that file. In a managed deployment, set `WEB5_WITNESS_PIN` separately on the client from an independently checked fingerprint. The web service must not have permission to modify the client file. The Compose topology separates processes on one host. A shared host administrator still controls both volumes.

```sh
docker compose exec witness zweb-node witness check
docker compose exec witness zweb-node witness pin
bun apps/verifier/witness.ts export.json "$WITNESS_PIN" "$EXPECTED_HEAD"
bun run verify:passkeys export.json http://localhost:4180 pins.json
```

The witness fingerprint is the SHA-256 digest of its canonical public key object, `{"kty":"AKP","alg":"ML-DSA-65","pub":"…"}`, prefixed by `sha256:`. The public key and signatures use unpadded base64url. Startup verifies the stored seed against the public key before creating a missing IPC client file. Preserve the original fingerprint independently.

The witness CLI checks the countersignature and reconstructs a cumulative root from the event digests. The passkey verifier also checks event bodies, authority signatures and supported actor approvals. Add the witness fingerprint as `witness` alongside the independent actor, journal and head pins. Without a trusted current head, a valid old prefix can still pass an offline check. The live witness comparison checks the current size and root.

## Persistence and recovery

Each organization journal entry is one commit in this profile. The witness builds a binary SHA-256 tree using the RFC 9162 leaf and internal-node domain separators and split rule. Each leaf covers the canonical realm ID, zero-based index and event digest. Each checkpoint signs the realm, count, tree root, service genesis fingerprint, last signer, head, observation time and preceding receipt digest. It verifies the service’s full signed chain at append and compares the prefix with the previously retained root. HTTP responses also sign the caller’s random challenge. Receipts survive restart and exact retries.

An unavailable configured witness blocks journal progress. A restored old prefix is rejected. Restore the current service history or recover the exact staged signed proposal through the journal service. A second valid service-signed history at an already witnessed position triggers a persistent per-realm freeze on the writer path. A read-only recovery inspection reports the conflict without recording an incident. Preserve the database, both signed histories and the independent pins for investigation. There is no web API to reset the witness, bypass a freeze or replace a conflicting head. Do not erase witness records to restore writes.

For a previously unwitnessed realm only, stop writers, verify the complete prior journal and independently confirm the authority fingerprint and head. Run this command in the witness data environment against a private, operator-provided file.

```sh
zweb-node witness bootstrap export.json "$AUTHORITY_PIN" "$EXPECTED_HEAD"
```

This explicit local import can initialize a missing realm. It marks reconstructed prefixes as imported at migration time. It cannot rewrite an existing witness, prove earlier observation or recover missing events. Back up the witness database consistently and retain off-site checkpoints. If the witness database is lost while the client pin remains, startup refuses to generate a fresh identity.

## Limits

The service verifies full journals and bounds a request at 64 MiB. This profile has no remote witness quorum, independent off-site event recorder, automated fork adjudication, witness key rollover or protection against simultaneous rollback of every trusted copy. It covers organization journals only. Separate wallet, payment and provider records require their own recovery controls.
