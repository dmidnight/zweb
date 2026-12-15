# Encrypted snapshot recovery

Use [the offline recovery command](../backend/src/storage.rs) from a Rust 1.96 build of the service. A backup is one transactionally consistent ciphertext from the single PostgreSQL or SQLite snapshot row. It includes every wallet in that installation and the encrypted internal keyring. Restrict the operator and the media accordingly. The command never creates an absent source, replaces an existing table or overwrites an existing SQLite directory.

## Capture

1. Record the deployment origin, image digest, schema version, independently obtained witness pin and current organization inventory outside the storage failure domain. For a cutover, stop accepting writes, stop every worker, drain active requests and reconcile external operations while the original authority is available. Disable outbound network access on the recovery host.
2. Set DATA_DIR to the original private key directory. SQLite uses its realm.sqlite file there. PostgreSQL uses DATABASE_URL or the Compose WEB5_DB_PASSWORD_FILE mounted on the private network. Keep WEB5_STORE_KEY available through secret injection if it originally replaced master.key. Set WEB5_WITNESS_SOCKET and WEB5_WITNESS_PIN from the independent witness operator.
3. Run `web5 recovery backup /private-backup/unique-name.enc`. A new file is required. Record the reported SHA-256 digest in an authenticated external inventory with source generation, last acknowledged operation and time. Keep at least two independent copies. A captured file may still require reconciliation. The command deliberately allows preservation of damaged or incomplete history for investigation.
4. Back up master.key separately with restricted access. The witness operator must independently protect its transaction-consistent ledger, identity and client pin. The signer operator must separately protect the signer identity, keys and historical public registry. Preserve vault key availability subject to retention rules. Never roll back an erasure ledger to bring back destroyed keys. The application snapshot does not contain these independent services.

## Inspect and restore

Select WEB5_CURRENT_SNAPSHOT using the latest externally retained digest including its sha256 prefix. Never derive this trust input from a file under examination. The digest also protects non-journal data such as passkey removals and the complete organization inventory. A stale external inventory is insufficient. Stop if freshness cannot be established.

Run `web5 recovery inspect /private-backup/unique-name.enc` against the independent witness with the original key configuration. Check the reported state for quarantine and stop on any command error. No API is started. Witness inspection issues a fresh challenge without publishing new receipts or freezing the production ledger. Invalid or stale journals, pending journal commits, uncertain payments, outstanding provider deliveries, running worker leases and sent treasury orders block installation. Restore the authoritative missing prefix and reconcile receipts at the original writer or its fenced successor before recapturing. Do not hand-edit or redrive quarantined rows.

After fencing the original writer and independently reconciling provider, payment, custody and workload histories, set WEB5_WRITER_FENCED=yes. This is an operator attestation. The command cannot fence another machine. Configure **one** new destination with WEB5_RESTORE_DIR for a nonexistent private SQLite directory or WEB5_RESTORE_DATABASE_URL for a dedicated empty PostgreSQL database with the public schema. Run `web5 recovery restore /private-backup/unique-name.enc`. An installed copy has newly encrypted bytes, invalidated login sessions and no outstanding browser approvals or login challenges. The original storage key is required to open it. Provision it securely before first launch. Keep old and restored targets isolated.

Before enabling traffic compare organizational heads, enrollment revocations, obligations, vault holds and erasures, signed route configuration and current signer fingerprints against external operator records. Launch one writer with outbound dispatch disabled by network policy. Confirm a fresh passkey login and checks against the existing witness. Re-enable workers and routes only after independent review. Record the new generation and capture its digest. A matching witness alone cannot prove that recently changed wallet or provider records survived an outage.

## High availability drill

Use a managed single-writer PostgreSQL cluster with synchronous replicas across failure domains. Route writes only to the fenced primary. The service also requires reachability to the same independent signer and witness identities. A shared host, volume or single database is not an independent failure domain.

- Isolate a staging primary, stop its API and provider traffic, verify the old database denies writes, compare the standby replay position against the acknowledged WAL position, then promote. Missing WAL means quarantine until the recorder restores the gap.
- Disconnect the witness and confirm organization writes fail closed. Restore the same witness, then test the prior head against a fresh challenge. Never initialize a replacement witness to make a stale restore pass.
- Kill a staging worker between provider acceptance and receipt recording. Attempt inspection and confirm quarantine. Reconcile by stable order ID against the external provider without issuing another charge. Capture again only after settlement is known.
- Run `cargo +1.96.0 test --locked --manifest-path backend/Cargo.toml storage::` for snapshot and keyring checks. Run `bun scripts/recovery-pg-test.ts` for a temporary loopback PostgreSQL drill. It starts and stops only its own Docker container.

These probes establish local behavior. They do not measure regional failover, independent administration, continuous off-site durability or availability targets.

## Database access in Compose

The dedicated Compose database retains its original admin login and bootstrap volume on upgrades. The one-shot provision service creates the snapshot table if missing and configures a separate web5_app login. It removes public schema creation and temporary-table privileges in this database. Use this topology only for the dedicated wallet database. The wallet and its recovery command receive only the appauth volume containing the application password. Preserve both secret volumes with restricted access. The application can read the snapshot, seed its slot and update its ciphertext. It cannot create tables or delete rows. Restoring into a new empty PostgreSQL database still requires a separately provisioned owner connection.

Run `bun scripts/db-role-test.ts` to exercise the effective privileges, independent credentials and repeated provisioning against a disposable Compose project. The test checks that the encrypted backup digest survives provisioning unchanged. For production, provision and verify WEB5_WITNESS_PIN independently before accepting traffic.
