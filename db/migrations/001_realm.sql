-- Shared SQLite / PostgreSQL bootstrap. Preserve the v1 ciphertext envelope
-- and all existing journal commitments across the runtime transition.
CREATE TABLE IF NOT EXISTS web5_realm (
    slot INTEGER PRIMARY KEY CHECK (slot = 1),
    snapshot BYTEA
);
