-- Milestone 5: the append-only, hash-chained audit log.
--
-- Append-only is enforced three ways, because each covers a different
-- attacker and only one of them covers the one that matters:
--
--   1. REVOKE UPDATE, DELETE, TRUNCATE. Stops an application bug and a
--      careless operator. Does NOT stop the table's owner - Postgres does not
--      apply grants to the owner - and this schema's tables are owned by the
--      same role the app connects as, so on its own this is a speed bump.
--   2. A BEFORE UPDATE OR DELETE trigger that raises. This DOES bind the
--      owner, and it is the real control. A superuser can still disable the
--      trigger, which is why (3) exists.
--   3. The chain itself, plus an exported checkpoint. Anyone who gets past
--      the first two still has to produce a valid chain, and still cannot
--      hide a truncated tail from a checkpoint held elsewhere.
--
-- Shapes to note:
--   * UNIQUE (prev_hash) makes a fork structurally impossible: two entries
--     cannot both claim the same parent. Combined with UNIQUE (seq) and a
--     transaction-level advisory lock around the read-head-then-append, the
--     chain stays single under concurrent writers.
--   * payload is JSONB but payload_hash is covered by the entry hash, so the
--     payload cannot be edited undetected even though it is a separate column.
--   * No foreign key to incidents. An audit entry must outlive the thing it
--     describes; ON DELETE CASCADE on an audit log would be a deletion
--     primitive with extra steps.

CREATE TABLE IF NOT EXISTS audit_log (
    seq          BIGINT      PRIMARY KEY,
    ts           TIMESTAMPTZ NOT NULL,
    kind         TEXT        NOT NULL,
    actor        TEXT        NOT NULL,
    incident_id  TEXT,
    plan_hash    TEXT,
    payload      JSONB       NOT NULL DEFAULT '{}'::jsonb,
    payload_hash CHAR(64)    NOT NULL,
    prev_hash    CHAR(64)    NOT NULL,
    hash         CHAR(64)    NOT NULL,

    -- One entry per parent. A second entry claiming the same predecessor is a
    -- fork, and a forked audit log is two stories with equal standing.
    CONSTRAINT audit_log_no_fork UNIQUE (prev_hash),
    CONSTRAINT audit_log_hash_unique UNIQUE (hash),

    CONSTRAINT audit_log_hash_is_hex CHECK (hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT audit_log_prev_is_hex CHECK (prev_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT audit_log_payload_hash_is_hex CHECK (payload_hash ~ '^[0-9a-f]{64}$'),

    -- Exactly one genesis entry, and it is seq 0. Without this a second
    -- chain could be started alongside the first.
    CONSTRAINT audit_log_genesis_is_first
        CHECK ((seq = 0) = (prev_hash = repeat('0', 64)))
);

CREATE INDEX IF NOT EXISTS audit_log_incident_idx ON audit_log (incident_id, seq);
CREATE INDEX IF NOT EXISTS audit_log_plan_idx     ON audit_log (plan_hash, seq);
CREATE INDEX IF NOT EXISTS audit_log_kind_idx     ON audit_log (kind, seq DESC);
CREATE INDEX IF NOT EXISTS audit_log_ts_idx       ON audit_log (ts DESC);

-- (2) The control that binds the owner.
CREATE OR REPLACE FUNCTION audit_log_is_append_only() RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION
        'audit_log is append-only: % on seq % is not permitted',
        TG_OP, COALESCE(OLD.seq, NEW.seq)
        USING ERRCODE = 'integrity_constraint_violation',
              HINT = 'Corrections are appended as new entries, never applied in place.';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS audit_log_no_update ON audit_log;
CREATE TRIGGER audit_log_no_update
    BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_log_is_append_only();

-- TRUNCATE does not fire a row-level trigger, so it needs its own.
DROP TRIGGER IF EXISTS audit_log_no_truncate ON audit_log;
CREATE TRIGGER audit_log_no_truncate
    BEFORE TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION audit_log_is_append_only();

-- (1) The speed bump. Harmless to keep, and it does stop a non-owner role.
REVOKE UPDATE, DELETE, TRUNCATE ON audit_log FROM PUBLIC;

-- Checkpoints: the external witness against a truncated tail.
--
-- This table IS mutable - a checkpoint is a cache of a fact the chain already
-- holds, and the authoritative copies are the ones exported off this database
-- by `python -m triage.audit checkpoint`. A checkpoint that lives only in the
-- same database it attests to is a control against accident, not against an
-- attacker who already has write access.
CREATE TABLE IF NOT EXISTS audit_checkpoints (
    id           BIGSERIAL   PRIMARY KEY,
    seq          BIGINT      NOT NULL,
    head_hash    CHAR(64)    NOT NULL,
    entry_count  BIGINT      NOT NULL,
    exported_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    note         TEXT        NOT NULL DEFAULT '',
    CONSTRAINT audit_checkpoints_head_is_hex CHECK (head_hash ~ '^[0-9a-f]{64}$')
);

CREATE INDEX IF NOT EXISTS audit_checkpoints_seq_idx
    ON audit_checkpoints (seq DESC, id DESC);
