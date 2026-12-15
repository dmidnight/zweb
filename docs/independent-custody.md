# Independent signer and checkpoint hosts

Use three separately administered machines. The API host holds delegated service access, the signing host holds the journal signing keys, and the witness host retains the last independently checked prefix of each organization. The [relay](../scripts/custody-relay.ts) forwards the existing authenticated Unix socket protocols over mutually authenticated TLS 1.3. Each direction checks the other side’s certificate chain and exact SHA-256 leaf fingerprint. The API side also checks the named DNS SAN. Vary the client identity and certificate for each role.

The witness reads the entire signed journal during verification. Include the witness administrator in your data processing boundary. The signer can read material it signs. An authorized API can still request allowed signatures. Software keys remain accessible to their respective host administrators. No remote quorum or hardware protection is implied.

## Deployment

Use Bun 1.4.5 and the same reviewed Rust release on each host. Restrict both TLS ports to the private wallet network and allow only its API machines. Do not expose the Rust services themselves. Disable content logging. Time synchronization is required. Create service-owned socket and storage directories separately with mode 0700. Use a different OS account for each service. Keep relay files and certificates outside the checkout. Protect private keys and IPC client files with mode 0600.

On the signing host, supply an independent `WEB5_CUSTODY_STORE_KEY` from the signer’s secret manager. Use [deliberate migration](../packages/storage/CUSTODY.md) for a pre-existing signer. Run the following under a process supervisor in separate environments.

```sh
# Signing host
WEB5_CUSTODY_DIR=/var/lib/zweb/signer WEB5_CUSTODY_SOCKET=/run/zweb/signer/s web5 custody

# Witness host
WEB5_WITNESS_DIR=/var/lib/zweb/witness WEB5_WITNESS_SOCKET=/run/zweb/witness/s web5 witness
```

Use your private CA to issue role-specific server and client certificates. Verify each fingerprint through an independent channel with `openssl x509 -in leaf.pem -noout -fingerprint -sha256`. Use only the uppercase, colon-separated hexadecimal fingerprint in `peer`. Here is the signer listener configuration. Replace the placeholder and paths with actual provisioned values.

```json
{
  "mode": "listen",
  "host": "10.10.0.8",
  "port": 7443,
  "name": "signer.internal",
  "socket": "/run/zweb/signer/s",
  "ca": "/etc/zweb/client-ca.pem",
  "cert": "/etc/zweb/signer.pem",
  "key": "/etc/zweb/signer.key",
  "peer": "<wallet signer-client leaf fingerprint>"
}
```

For its counterpart on the API host set `mode` to `connect`, keep the same host, port and server DNS name, and supply the API host's signer-client certificate, private key, server CA, and pinned signer server fingerprint. Use `/run/zweb/signer/s` for its local socket. Repeat with a distinct witness host, DNS name, certificates and `/run/zweb/witness/s`. Run one relay per role at each end.

```sh
bun --no-env-file scripts/custody-relay.ts /etc/zweb/signer-relay.json
bun --no-env-file scripts/custody-relay.ts /etc/zweb/witness-relay.json
```

Provide the API service with independently authenticated, read-only copies of the signer's `/run/zweb/signer/client.json` and witness's `/run/zweb/witness/s.client` at the corresponding paths. Both contain secrets. Provision the witness fingerprint independently from the witness operator using `web5 witness pin`. Do not mount either host's database, backup credentials, TLS server key or master key on the API host. Manage client files persistently outside ephemeral socket directories and mount them back before service startup. Leave the optional HTTPS custody URL unset when using these relays.

```sh
export WEB5_REQUIRE_CUSTODY=1 WEB5_PRODUCTION=1
export WEB5_CUSTODY_SOCKET=/run/zweb/signer/s
export WEB5_WITNESS_SOCKET=/run/zweb/witness/s
export WEB5_WITNESS_PIN="sha256:${TRUSTED_WITNESS_HEX}"
web5 custody check && web5 witness check && web5 serve
```

Set the normal wallet deployment parameters separately. Configure the API supervisor to retain the required-mode flags. The managed Bun launcher refuses missing transports and reuse of an unverified local server. Launching with no flags is a developer configuration. The Rust check commands verify service responses without writing a new organization. Keep production traffic fenced until both pass.

## Outage exercises

Build the debug wallet with `cargo +1.96.0 build --locked --manifest-path backend/Cargo.toml --bin web5` and run `bun scripts/custody-drill.ts`. Add `--optimized` after a release build. This uses OpenSSL, temporary private directories, synthetic passkeys and loopback TLS on random ports. It rejects wrong leaf pins in both directions, tests missing configuration and stops each Rust custodian in turn. An approved draft command must fail with HTTP 503, the other service must stay available, the old journal head must survive restart, and a fresh approval must succeed. No production paths or credentials are used.

For an actual off-host rehearsal, configure two **disposable staging** services and their relays as above. On the API host with the socket paths and independent witness pin exported run `bun --no-env-file scripts/custody-drill.ts --optimized --staging` in a terminal. This creates two permanent synthetic checkpoint histories on the staging witness. It starts an isolated local wallet and prompts each custodian to stop and restart their own service. If interrupted, restore the stopped staging service manually. Preserve separate operator logs, release digests, downtime and independently authenticated fingerprints. The test cannot establish who controls those machines.

## Recovery

Quiesce writers. Preserve each service's exact database and authentication files using [consistent backups](recovery.md). Protect the signer storage key separately. The witness database contains its signing secret. Keep independently retained checkpoint heads. Restore each host separately under its original identity. Recreate private IPC directories and provision original client files before startup. Never accept a replacement identity simply because an old one is unavailable. Rotate a transport certificate by fencing both ends, verifying and updating its peer pin out of band, restarting the relays and repeating both checks.

Compare the restored current head, key history and witness receipt against retained records before reopening writes. Resolve missing or stale prefixes using [witness recovery](../apps/api/WITNESS.md). A previously staged, already signed proposal can still be promoted after recovery. Reconcile it before issuing a new command. The outage drill exercises interruptions before a proposal is staged. Simultaneous rollback of every independent copy is outside this guarantee.
