# Encrypted realm storage

The Rust [storage module](../backend/src/storage.rs) opens the encrypted realm snapshot in PostgreSQL or in SQLite under the private data directory. [DWN objects](../backend/src/storage/blobs.rs) live alongside that snapshot in a dedicated table. The migration is idempotent and preserves existing v1 ciphertext.

Use one dedicated database per service. Before startup or upgrade, run the Compose provisioning service or apply [001_realm.sql](migrations/001_realm.sql) as the provisioning role in the trusted public schema. PostgreSQL application permissions are schema usage and the following grants for the Compose role.

```sql
GRANT SELECT, INSERT (slot), UPDATE (snapshot) ON public.web5_realm TO web5_app;
GRANT SELECT, INSERT, DELETE ON public.web5_dwn_object TO web5_app;
```

A PostgreSQL connection uses a private network without driver TLS. Use an authenticated encrypted tunnel or private sidecar if the connection crosses a trust boundary. Explicitly required TLS fails closed with this driver configuration.

For local SQLite use a child directory with mode 0700. First startup generates a 32-byte master.key with mode 0600 unless WEB5_STORE_KEY supplies a 64-character hex key. Keep the same original key for all restarts and rollback-protected restores, separate from database backups. Never place it under source control.

Each envelope uses a fresh 12-byte nonce, 16-byte authentication tag and AES-256-GCM ciphertext over JSON. The snapshot contains the state, keyring and DWN index under authenticated context `web5:local-realm:1`. A snapshot authentication failure blocks startup. Each DWN object uses a fresh random 32-byte reference encoded as unpadded base64url. Its authenticated context is `zweb:dwn-object:1:<reference>`. HKDF-SHA256 derives its 32-byte key from the realm master with no salt and that same context as the info field. The table exposes opaque references, row sizes and access patterns. Wallet and file identifiers remain inside encrypted data. Object authentication runs on retrieval and during [backup and recovery](../docs/recovery.md).

The object and its index change in one transaction. SQLite uses BEGIN IMMEDIATE and full synchronous commits. PostgreSQL locks the snapshot row for writes and takes a repeatable read snapshot for readers. One cloned process handle serializes operations through a mutex. Expensive work outside a transaction must revalidate its preconditions at commit.

Writers still re-encrypt the metadata snapshot on change. Object lookups use the reference primary key, so other stored chunks stay on disk. A complete backup requires both the snapshot and all committed objects it references. Keep independent witness checkpoints and control host access. The database itself does not enforce organization isolation or protect against rollback or host compromise.

Run `cargo test --manifest-path backend/Cargo.toml storage::` for compatibility, concurrency, tamper and recovery tests. Run `bun scripts/db-role-test.ts --provision-only` to exercise PostgreSQL grants in a disposable Compose project.
