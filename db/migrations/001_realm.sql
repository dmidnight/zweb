-- Shared SQLite / PostgreSQL bootstrap. Preserve the v1 ciphertext envelope
-- and all existing journal commitments across the runtime transition.
CREATE TABLE IF NOT EXISTS web5_realm (
    slot INTEGER PRIMARY KEY CHECK (slot = 1),
    snapshot BYTEA
);

-- The authenticated realm contains all lookups. Only random references and
-- independently sealed payloads are visible here.
CREATE TABLE IF NOT EXISTS web5_dwn_object (
    ref TEXT PRIMARY KEY NOT NULL CHECK (length(ref) = 43),
    payload BYTEA NOT NULL
);
