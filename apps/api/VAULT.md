# Evidence retention

The workspace service exposes a private evidence vault under `/api/vault/`. A current member must present an authenticated session. When the witness is configured the service checks the current organization receipt before resolving roles. It checks the same head and current session again under the application database write lock. Each mutation requires a passkey approval bound to the request body. Roles are evaluated at request time. No owner or steward gains an implicit read bypass.

| POST operation | Request body and behavior |
| --- | --- |
| put | `{realm,title,purpose,roles,expiresAt,content}`. A steward or owner is the admission custodian. The future expiry must parse as a date. The role list must include a current role of the custodian. Body text is limited to 100,000 UTF-8 bytes. The console also encodes small file attachments as JSON text. |
| search | `{realm,query}`. The service applies row permissions before searching title, purpose and contents. Only a permitted custodian can see an unavailable placeholder, and only in an unfiltered list. No external index, embedding or model is used. |
| read | `{realm,id,purpose}`. The declared purpose must match exactly. Recompute the salted commitment with `hash([salt,content])` from the kernel and compare it with a previously recorded commitment. |
| hold, release, rotate, erase | `{realm,id,version}`. A permitted steward or owner can change retention or rotate the artifact’s wrapping key. Out-of-date versions are rejected. A held item cannot be erased. Releasing a hold after expiry suppresses the item immediately. |

The service encrypts each artifact, including its title, purpose, salt, input approval and evidence, using AES-256-GCM under a random data key. The wrapping key is split between the encrypted database and a separate private directory. Its independent share and the authenticated wrapped data key live in the retention ledger. Rotation replaces the wrapping key and rewraps the data key without changing the original bytes or commitment. Classification, purpose and content are never indexed publicly. Access and changes are recorded in a hash-linked log within the encrypted database.

## Recovery and operating constraints

Use a persistent `WEB5_VAULT_DIR` with permissions 0700, separate from the database backup. Compose supplies the named volume `vaultkeys`. The single-host fallback uses `vaultkeys` under the service data directory. Never restore an older key directory alongside a database backup. The live directory controls expiry, suppression and holds. Ordinary backups must exclude key shares and disk snapshots of that directory. Losing the directory makes private content unrecoverable. Both shares are accessible to the live server, so a compromised server can read authorized ciphertext.

Before an erasure completes, the service durably replaces the independent key entry with a tombstone. Reads and sweeps apply tombstones to restored rows before returning any plaintext. After a crash during a key operation, the independent key version takes precedence. A key operation and its application audit update are not a distributed transaction. An interrupted write may require audit reconciliation. Missing keys and altered ciphertext must be investigated as separate unavailable states. A deployment that rolls back both the retention ledger and the application database, or preserves snapshots of deleted shares, loses this protection. Do not use uncoordinated directories across application replicas.

The vault is a separate protected data source. Put only opaque references and non-sensitive commitments in work cases. Text copied into a case, journal export, download or another system has its own retention lifetime. The service does not delete independently retained user copies, certify physical media erasure or establish a legal hold’s external authority.

Run `cargo +1.96.0 test --locked --manifest-path backend/Cargo.toml vault::` for native vault checks. Verify role filtering, search, encryption, rotation, expiry, holds and missing material against the intended deployment.
