# Independent signing service

The [signer](../../backend/src/custody.rs) exposes a single authenticated HTTP endpoint over a private Unix socket. It signs with a distinct ML-DSA-65 key for each purpose. Requests name an expected key identifier. Responses contain the exact public AKP JWK, the key identifier and the signature. The signer exposes no private key export or network rotation endpoint.

The `zweb.custody/1` client pin contains the profile, an independent service identity (`kty` = `AKP`, `alg` = `ML-DSA-65`, `pub` = the unpadded base64url-encoded public key) and a random 32-byte client token. Each request includes the profile, operation, purpose, nonce and timestamp. The client authenticates the whole canonical request with HMAC-SHA-256. The signer enforces a 30-second clock window. Its duplicate nonce cache is memory-only and resets on restart. Journal sequencing and payment idempotency remain application responsibilities.

The service signs a canonical response body containing the profile, exact request digest and result with its service identity. The response carries this proof in the JSON envelope. Requests and responses each have a 2 MiB limit including encoding. The client verifies the response against the provisioned pin, then verifies the requested signature and key identifier. It rejects key histories with invalid successor proofs.

## Running and protecting the service

- Compose runs the signer without networking and mounts only its own encrypted SQLite directory and its IPC volume. Only the signer needs write access to those volumes. Back up the signer database, storage master key, client pin file and independent witness storage. Preserve the original pin separately. Protect the storage key separately from the encrypted database. Never publish client.json, which includes the client authentication secret.
- The Bun launcher starts two supervised local processes in [scripts/local.ts](../../scripts/local.ts). The directories use the wallet data path with the suffixes `-signer`, `-signer-ipc`, `-witness` and `-witness-ipc`. Keep the paths short enough for Unix sockets. Processes under the same UID provide developer isolation only. Production hosts should enforce separate security principals and restrict access to each volume.
- For a separately deployed server, set `WEB5_CUSTODY_DIR` and `WEB5_CUSTODY_SOCKET` to paths under distinct private directories with mode 0700 and run `zweb-node custody`. A separate 32-byte hexadecimal `WEB5_CUSTODY_STORE_KEY` may be supplied from a secret manager. Otherwise the signer generates a private master.key. Use an isolated environment without the wallet's WEB5_STORE_KEY.
- Provision clients out of band with the original `client.json` at mode 0600. The default path is the socket directory. For a remote KMS host, terminate TLS at a trusted reverse proxy forwarding only `POST /v1/custody` to this private socket. Set `WEB5_CUSTODY_URL` to the exact HTTPS origin and `WEB5_CUSTODY_PIN_FILE` to the protected file on the client, without setting a client socket. Do not log request bodies or headers. A configured transport, wrong pin, stale key, malformed signature or unavailable signer must never trigger fallback to a local signing key. Set `WEB5_REQUIRE_CUSTODY=1` in the API environment to require external custody even if the transport variables are accidentally omitted.

## Rotation

Read the current identifier and review history before rotating. Substitute the actual observed identifier for the shell argument. The command rejects a stale expected identifier. Use the same procedure with `dcx` for the credential issuer.

```sh
docker compose exec custody zweb-node custody check
docker compose exec custody zweb-node custody history journal
docker compose exec custody zweb-node custody rotate journal "$CURRENT_KID"
docker compose exec custody zweb-node custody history journal
```

The old key signs the exact successor key and purpose before atomic replacement. The active record only retains the new signing secret and the public history with transition proofs. Retired secrets may persist in older backups or disk remnants. Refresh independent checkpoints after verifying the next accepted event. Historical verification still requires the original independently trusted public key. Key rollover does not repair a compromised trust root. Federation transport replacements use the federation successor process and separate slots.

Start this profile with fresh, separately named data, signing and IPC volumes. Preserve any prior test volumes and pins offline. Pins and databases from other profiles are rejected. Once provisioned, use the same private volume and matching client pin through restarts. Recover a lost deployment from its own [consistent backups](../../docs/independent-custody.md).

## Trust boundary

The service separates signing key custody from application database access. It enforces separate journal, DWN receipt, identity, credential, OpenID, federation root and federation transport signing formats. The wallet remains responsible for authenticating humans, evaluating policy and securing the caller token. A compromised authorized client can request signatures within its permitted formats. Host administrators can access software keys. This implementation does not claim HSM non-extractability, threshold custody or protection against host compromise.
