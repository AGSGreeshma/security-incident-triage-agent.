-- Milestone 5: containment plans, approvals and executions.
--
-- The invariants worth stating, because they are the gate itself and not
-- merely bookkeeping:
--
--   * plans.plan_hash is the canonical SHA-256 of (incident, ordered actions).
--     Everything downstream binds to the hash, never the plan id: a plan whose
--     actions were edited keeps its id and changes its hash, which is exactly
--     the case the approval gate exists to refuse.
--   * approvals reference the hash as a plain column, NOT as a foreign key to
--     plans.id. The question the executor asks is "is there an approval for
--     THIS hash", and a foreign key to the id would answer a different one.
--   * Single-use is a partial UNIQUE index, not application logic:
--     at most one unconsumed approval per plan hash. The executor's
--     read-check-consume runs in one transaction, so two concurrent
--     executions of the same plan cannot both spend the same approval.
--   * executions record what the sandbox did. There is no column for a real
--     target because there is no real target; see src/triage/respond/sandbox.py.
--
-- Nothing here is append-only at the database level. The audit log in 0003 is
-- the record of what happened; these tables are working state, and a plan that
-- moves from proposed to executed is a row that legitimately changes. The
-- audit log is what makes that change inspectable.

CREATE TABLE IF NOT EXISTS plans (
    id               TEXT        PRIMARY KEY,
    incident_id      TEXT        NOT NULL,
    plan_hash        CHAR(64)    NOT NULL,
    status           TEXT        NOT NULL,
    rationale        TEXT        NOT NULL DEFAULT '',
    invalid_reason   TEXT        NOT NULL DEFAULT '',

    -- Provenance, mirroring triage_results.
    model_requested  TEXT        NOT NULL DEFAULT '',
    model_used       TEXT        NOT NULL DEFAULT '',
    used_fallback    BOOLEAN     NOT NULL DEFAULT FALSE,
    attempts         INTEGER     NOT NULL DEFAULT 0,
    prompt_tokens    INTEGER     NOT NULL DEFAULT 0,
    completion_tokens INTEGER    NOT NULL DEFAULT 0,
    cost_usd         NUMERIC(12, 6) NOT NULL DEFAULT 0,
    latency_ms       NUMERIC(12, 1) NOT NULL DEFAULT 0,
    trace_id         TEXT,

    -- The triage verdict this plan answers. A plan is only meaningful against
    -- the incident as triage saw it; if the incident grew, the digest moves
    -- and the plan is stale.
    triage_digest    TEXT        NOT NULL DEFAULT '',

    dry_run          JSONB       NOT NULL DEFAULT '[]'::jsonb,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT plans_hash_is_hex CHECK (plan_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT plans_status_known CHECK (
        status IN ('proposed', 'invalid', 'awaiting_approval', 'approved', 'rejected',
                   'expired', 'executed', 'failed')
    ),
    -- An invalid plan must say why, and a valid one must not pretend to.
    CONSTRAINT plans_invalid_has_reason CHECK (
        status <> 'invalid' OR length(invalid_reason) > 0
    )
);

-- One plan per (incident, hash): re-proposing the same containment for the
-- same incident is the same plan, not a second one. This is what makes
-- proposing idempotent.
CREATE UNIQUE INDEX IF NOT EXISTS plans_incident_hash_key
    ON plans (incident_id, plan_hash);

CREATE INDEX IF NOT EXISTS plans_incident_idx ON plans (incident_id, created_at DESC);
CREATE INDEX IF NOT EXISTS plans_status_idx ON plans (status) WHERE status = 'proposed';


CREATE TABLE IF NOT EXISTS plan_actions (
    plan_id          TEXT        NOT NULL REFERENCES plans (id) ON DELETE CASCADE,
    idx              INTEGER     NOT NULL,
    tool             TEXT        NOT NULL,
    arguments        JSONB       NOT NULL DEFAULT '{}'::jsonb,
    target           TEXT        NOT NULL,
    target_kind      TEXT        NOT NULL,
    rationale        TEXT        NOT NULL DEFAULT '',
    reversibility    TEXT        NOT NULL,
    needs_senior_approval BOOLEAN NOT NULL DEFAULT FALSE,
    protection       JSONB       NOT NULL DEFAULT '{}'::jsonb,
    entity_key       TEXT        NOT NULL DEFAULT '',

    PRIMARY KEY (plan_id, idx),
    CONSTRAINT plan_actions_tool_known CHECK (
        tool IN ('block_ip', 'isolate_host', 'disable_user', 'revoke_sessions')
    ),
    CONSTRAINT plan_actions_kind_known CHECK (target_kind IN ('ip', 'host', 'user')),
    CONSTRAINT plan_actions_reversibility_known CHECK (
        reversibility IN ('reversible', 'reversible_with_disruption', 'irreversible')
    ),
    -- A senior-approval flag without a recorded reason is an assertion with no
    -- evidence; the planner sets both together or neither.
    CONSTRAINT plan_actions_senior_has_protection CHECK (
        NOT needs_senior_approval OR protection <> '{}'::jsonb
    )
);


CREATE TABLE IF NOT EXISTS approvals (
    id           TEXT        PRIMARY KEY,
    plan_hash    CHAR(64)    NOT NULL,
    plan_id      TEXT        NOT NULL,
    incident_id  TEXT        NOT NULL,
    decision     TEXT        NOT NULL,
    approver     TEXT        NOT NULL,
    senior       BOOLEAN     NOT NULL DEFAULT FALSE,
    note         TEXT        NOT NULL DEFAULT '',
    granted_at   TIMESTAMPTZ NOT NULL,
    expires_at   TIMESTAMPTZ NOT NULL,
    consumed_at  TIMESTAMPTZ,
    consumed_by  TEXT,

    CONSTRAINT approvals_hash_is_hex CHECK (plan_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT approvals_decision_known CHECK (decision IN ('approve', 'reject')),
    CONSTRAINT approvals_expire_after_grant CHECK (expires_at > granted_at),
    -- The gate, in the schema. An agent or service identity can never appear
    -- in this column, whatever the application layer does or fails to do.
    CONSTRAINT approvals_approver_is_an_analyst CHECK (
        lower(approver) LIKE 'analyst:%'
    ),
    -- Consumption is recorded with who consumed it or not at all.
    CONSTRAINT approvals_consumed_together CHECK (
        (consumed_at IS NULL) = (consumed_by IS NULL)
    ),
    -- A rejection authorises nothing, so it is never spent.
    CONSTRAINT approvals_rejection_is_not_consumable CHECK (
        decision <> 'reject' OR consumed_at IS NULL
    )
);

-- Single-use, enforced here rather than in the executor: at most one live
-- approval per plan hash. The executor consumes inside the same transaction
-- it checks in, so two concurrent executions cannot both spend one approval.
CREATE UNIQUE INDEX IF NOT EXISTS approvals_one_live_per_plan
    ON approvals (plan_hash)
    WHERE decision = 'approve' AND consumed_at IS NULL;

CREATE INDEX IF NOT EXISTS approvals_plan_idx ON approvals (plan_id, granted_at DESC);
CREATE INDEX IF NOT EXISTS approvals_incident_idx ON approvals (incident_id, granted_at DESC);


CREATE TABLE IF NOT EXISTS executions (
    id            TEXT        PRIMARY KEY,
    plan_id       TEXT        NOT NULL,
    plan_hash     CHAR(64)    NOT NULL,
    incident_id   TEXT        NOT NULL,
    approval_id   TEXT        REFERENCES approvals (id),
    outcome       TEXT        NOT NULL,
    executed_by   TEXT        NOT NULL,
    refusal_reason TEXT       NOT NULL DEFAULT '',
    results       JSONB       NOT NULL DEFAULT '[]'::jsonb,
    started_at    TIMESTAMPTZ NOT NULL,
    finished_at   TIMESTAMPTZ,

    CONSTRAINT executions_hash_is_hex CHECK (plan_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT executions_outcome_known CHECK (
        outcome IN ('refused', 'completed', 'partial', 'failed')
    ),
    -- A refusal must say what it refused, and must not claim an approval it
    -- did not have. The commonest refusal is "there was no approval at all",
    -- so approval_id is nullable and this is the constraint that keeps the
    -- two consistent.
    CONSTRAINT executions_refusal_has_reason CHECK (
        outcome <> 'refused' OR length(refusal_reason) > 0
    ),
    CONSTRAINT executions_success_has_approval CHECK (
        outcome = 'refused' OR approval_id IS NOT NULL
    )
);

CREATE INDEX IF NOT EXISTS executions_plan_idx ON executions (plan_id, started_at DESC);
CREATE INDEX IF NOT EXISTS executions_incident_idx ON executions (incident_id, started_at DESC);
