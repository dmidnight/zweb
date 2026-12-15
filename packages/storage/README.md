# Local encrypted persistence

The Rust API owns one realm snapshot per dedicated database. The browser simulator does not require this module. Local SQLite uses rusqlite with the bundled SQLite library.

| Environment | Use |
| --- | --- |
| DATA_DIR | The Bun launcher defaults to .local/wallet-pq under the checkout. Creates a private directory with mode 0700. For a mounted volume use a child path such as /data/realm. |
| DATABASE_URL | When set, use a dedicated PostgreSQL database via the Rust postgres driver. Otherwise store realm.sqlite under DATA_DIR. Provision the table with [the versioned migration](../../db/migrations/001_realm.sql) before connecting with the restricted application login. The driver currently uses NoTls. Use an isolated local connection or an independently authenticated encrypted tunnel for a remote database. |
| WEB5_STORE_KEY | Optional 32-byte key, encoded as 64 hexadecimal characters. Without it the first launch writes a private master.key under DATA_DIR, including in PostgreSQL mode. Retain that directory across container replacement. |

Call [Store::open](../../backend/src/storage.rs) with the data directory, database URL and key configuration. Use `read()` for a detached JSON snapshot, initially null. Use `update` with a synchronous closure that returns a Result. Errors roll back writes. Avoid network calls and recursive store access inside the closure. Restrict `read_key` to trusted server code and invoke it outside transactions. Drain requests before dropping the final store handle.

SQLite uses BEGIN IMMEDIATE and FULL synchronous commits. PostgreSQL serializes writes through a transaction and SELECT FOR UPDATE on the single snapshot row. Use one API process for local development. Writes encrypt the entire state and signing keyring together using AES-256-GCM with a fresh random nonce. This favors compact local simulations over production-scale histories.

Keep encrypted database backups and the original master key in separate protected locations. Losing the key prevents recovery. Changing the environment key cannot rotate an existing database. Avoid key material in version control and logs. Local key generation protects the database in isolation. Someone with access to the application host and keys can read the state. This adapter alone cannot detect rollback of an entire store or deletion of the database. Check independent trusted heads and reconcile outstanding commitments before relying on a restored snapshot.

Run `cargo +1.96.0 test --locked --manifest-path backend/Cargo.toml storage::` from the repository root for isolated SQLite checks.
