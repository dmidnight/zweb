# Independent signing service

The [signer](../../backend/src/custody.rs) exposes one authenticated HTTP endpoint over a private Unix socket. The deployed wallet sends bytes for a specified purpose and receives the corresponding public JWK, key identifier and a compact low-S ES256 signature. The signer has no private key export or network rotation endpoint. Its service identity uses an independent Ed25519 key to sign each response, including the exact request digest. The client verifies that identity against its provisioned pin and verifies the returned signing key and signature. Requests have a random nonce, a 30-second clock window and an HMAC. The duplicate nonce cache is memory-only and resets on restart. Journal sequencing and payment idempotency remain application responsibilities.

## Running and protecting the service

- Compose runs the signer without networking and mounts only its own encrypted SQLite directory and its IPC volume. Only the signer needs write access to those volumes. Back up the signer database, storage master key, client pin file and independent witness storage. Preserve the original pin separately. Protect the storage key separately from the encrypted database. Never publish client.json, which includes the client authentication secret.
- The Bun launcher starts two supervised local processes in [scripts/local.ts](../../scripts/local.ts). The default directories are `.local/wallet-signer`, `.local/wallet-signer-ipc`, `.local/wallet-witness` and `.local/wallet-witness-ipc`. Keep the paths short enough for Unix sockets. Processes under the same UID provide developer isolation only. Production hosts should enforce separate security principals and restrict access to each volume.
- For a separately deployed server, set `WEB5_CUSTODY_DIR` and `WEB5_CUSTODY_SOCKET` to paths under distinct private directories with mode 0700 and run `web5 custody`. A separate 32-byte hexadecimal `WEB5_CUSTODY_STORE_KEY` may be supplied from a secret manager. Otherwise the signer generates a private master.key. Use an isolated environment without the wallet's WEB5_STORE_KEY.
- Provision clients out of band with the original `client.json` at mode 0600. The default path is the socket directory. For a remote KMS host, terminate TLS at a trusted reverse proxy forwarding only `POST /v1/custody` to this private socket. Set `WEB5_CUSTODY_URL` to the exact HTTPS origin and `WEB5_CUSTODY_PIN_FILE` to the protected file on the client, without setting a client socket. Do not log request bodies or headers. A configured transport, wrong pin, stale key, malformed signature or unavailable signer must never trigger fallback to a local signing key. Set `WEB5_REQUIRE_CUSTODY=1` in the API environment to require external custody even if the transport variables are accidentally omitted.

## Rotation

Read the current identifier and review history before rotating. Substitute the actual observed identifier for the shell argument. The command rejects a stale expected identifier. Use the same procedure with `dcx` for the credential issuer.

```sh
docker compose exec custody web5 custody check
docker compose exec custody web5 custody history journal
docker compose exec custody web5 custody rotate journal "$CURRENT_KID"
docker compose exec custody web5 custody history journal
```

The old key signs the exact successor key and purpose before atomic replacement. The active record only retains the new signing secret and the public history with transition proofs. Retired secrets may persist in older backups or disk remnants. Refresh independent checkpoints after verifying the next accepted event. Historical verification still requires the original independently trusted public key. Key rollover does not repair a compromised trust root. Federation transport replacements use the federation successor process and separate slots.

Legacy application-held keys require deliberate migration. Back up the service, verify existing pins, set `WEB5_MIGRATE_JOURNAL=1` only for the approved migration and exercise every legacy realm and issuer. Verify the first externally signed event, issuer public history and previous credentials before removing the flag. Bridge signatures cannot retroactively establish historical key isolation. Legacy private material in old snapshots remains sensitive. Do not drop databases, reinitialize pins or delete the original legacy key as a shortcut.

## Trust boundary

The service separates signing key custody from application database access. It enforces separate journal, credential, federation root and federation transport signing formats. The wallet remains responsible for authenticating humans, evaluating policy and securing the caller token. A compromised authorized client can request signatures within its permitted formats. Host administrators can access software keys. This implementation does not claim HSM non-extractability, threshold custody or protection against host compromise.
