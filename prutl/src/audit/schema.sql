-- PRUTL audit log — append-only with hash-chaining + Ed25519 signature.
--
-- v2 (current):
--   log_id, timestamp, agent_id, resource, action, decision, policy_id  — bare capture
--   seq        — monotonic BIGINT identity; writes serialized by an advisory lock,
--                so seq order == append order == chain order (wall-clock timestamps
--                can otherwise disagree with lock order and fork the chain)
--   prev_hash  — this_hash of the preceding row ("0"*64 for the genesis row)
--   this_hash  — SHA-256(prev_hash + canonical JSON of row fields, see log.py)
--   signature  — Ed25519 signature over this_hash bytes (PRUTL_AUDIT_SIGNING_KEY_HEX)
--
-- Idempotent: safe to re-run at every startup against both fresh and v1 databases.
-- v1 rows (if any) receive empty-string defaults for the hash columns; the verify
-- chain script treats them as pre-chain and skips them.

CREATE TABLE IF NOT EXISTS audit_logs (
    seq BIGINT GENERATED ALWAYS AS IDENTITY,
    log_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    timestamp TIMESTAMPTZ NOT NULL DEFAULT now(),
    agent_id UUID NOT NULL,
    resource TEXT NOT NULL,
    action TEXT NOT NULL,
    decision TEXT NOT NULL,
    policy_id TEXT,
    prev_hash TEXT NOT NULL DEFAULT '',
    this_hash TEXT NOT NULL DEFAULT '',
    signature TEXT NOT NULL DEFAULT ''
);

-- Migration for v1 tables (no-ops on v2 tables)
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS seq BIGINT GENERATED ALWAYS AS IDENTITY;
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS prev_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS this_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS signature TEXT NOT NULL DEFAULT '';

-- Append-only trigger: rejects UPDATE/DELETE regardless of role (defense in depth).
-- The prutl_app role is GRANTed only INSERT+SELECT; this trigger catches any
-- accidental or adversarial UPDATE/DELETE that bypasses the GRANT (e.g. superuser
-- or future role changes).  To deliberately tamper for testing, set
-- session_replication_role = 'replica' first.

CREATE OR REPLACE FUNCTION prutl_audit_append_only_guard()
RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION
        'audit_logs is append-only; UPDATE/DELETE are not permitted (log_id %)',
        NEW.log_id;
END;
$$ LANGUAGE plpgsql;

-- Recreate the trigger idempotently (Postgres has no CREATE TRIGGER IF NOT EXISTS).
DROP TRIGGER IF EXISTS audit_logs_append_only ON audit_logs;

CREATE TRIGGER audit_logs_append_only
    BEFORE UPDATE OR DELETE ON audit_logs
    FOR EACH ROW
    EXECUTE FUNCTION prutl_audit_append_only_guard();
