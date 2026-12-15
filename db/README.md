# Encrypted realm storage

The Rust [storage module](../backend/src/storage.rs) opens the existing v1 encrypted snapshot in a PostgreSQL database or in SQLite under the private data directory. The first SQL migration is idempotent. Existing ciphertext needs no database conversion.

Use one dedicated database per service. Apply [001_realm.sql](migrations/001_realm.sql) as the provisioning role in the trusted public schema. The application role needs schema usage, SELECT, INSERT on slot, and UPDATE on snapshot only. A new standalone database requires provisioning before startup if the service lacks schema creation privileges. A PostgreSQL connection uses a private network without driver TLS. Use an authenticated encrypted tunnel or private sidecar if the connection crosses a trust boundary. Explicitly required TLS fails closed with this driver configuration.

For local SQLite use a child directory with mode 0700. First startup generates a 32-byte master.key with mode 0600 unless WEB5_STORE_KEY supplies a 64-character hex key. Keep the same original key for all restarts and rollback-protected restores, separate from database backups. Never place it under source control.

The envelope uses a fresh 12-byte nonce, 16-byte authentication tag and AES-256-GCM ciphertext over the JSON record containing state and keyring. The authenticated context is web5:local-realm:1. An authentication failure blocks startup. The record is updated with BEGIN IMMEDIATE and full synchronous commits in SQLite or a row lock in PostgreSQL. One cloned process handle serializes operations through a mutex. Expensive work outside a transaction must revalidate its preconditions at commit.

This preserves wallet and journal compatibility. It serializes writers and re-encrypts the entire snapshot on change. It does not provide independent row-level quotas, access isolation between organizations, host compromise protection or rollback detection by itself. Keep independent witness checkpoints, control host access and monitor growth before expanding usage.

To run the compatibility, concurrency, tamper and recovery tests execute `cargo test --manifest-path backend/Cargo.toml storage::tests`.
