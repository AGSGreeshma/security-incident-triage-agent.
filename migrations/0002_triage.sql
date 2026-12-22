-- Milestone 4: triage verdicts.
--
-- Shapes to note:
--   * UNIQUE (incident_id, input_digest) is what makes re-triage idempotent.
--     The digest covers the incident id, its alert ids and the enrichment
--     refs that came back. Re-triaging an unchanged incident collides with
--     the row that is already there and updates it in place; an incident that
--     gained an alert hashes differently and gets a new row, so the old
--     verdict stays readable next to the new one.
--   * triage_evidence is a table, not a JSON column. Every citation was
--     checked against what existed in that run, and an analyst asking "what
--     backed this?" should get rows, not a blob to parse.
--   * confidence and model_confidence are both stored. The gap between them
--     is the cost of degraded enrichment, and hiding it would make a
--     penalised verdict indistinguishable from a hesitant one.
--   * No free text from alerts or intel is stored here. `rationale` and
--     `note` are written by the model about the incident; `reason` is written
--     by this repo's routing table.

CREATE TABLE IF NOT EXISTS triage_results (
    id                  BIGSERIAL PRIMARY KEY,
    incident_id         TEXT        NOT NULL REFERENCES incidents (id) ON DELETE CASCADE,
    input_digest        TEXT        NOT NULL,
    decision            TEXT        NOT NULL,
    severity            TEXT        NOT NULL,
    confidence          REAL        NOT NULL,
    model_confidence    REAL        NOT NULL DEFAULT 0,
    confidence_penalty  REAL        NOT NULL DEFAULT 0,
    rationale           TEXT        NOT NULL DEFAULT '',
    reason              TEXT        NOT NULL DEFAULT '',
    failure             TEXT,
    enrichment_complete BOOLEAN     NOT NULL DEFAULT TRUE,
    failed_sources      TEXT[]      NOT NULL DEFAULT '{}',
    indicators_enriched INTEGER     NOT NULL DEFAULT 0,
    model_requested     TEXT        NOT NULL DEFAULT '',
    model_used          TEXT        NOT NULL DEFAULT '',
    used_fallback       BOOLEAN     NOT NULL DEFAULT FALSE,
    attempts            INTEGER     NOT NULL DEFAULT 0,
    prompt_tokens       INTEGER     NOT NULL DEFAULT 0,
    completion_tokens   INTEGER     NOT NULL DEFAULT 0,
    cost_usd            NUMERIC(12, 6) NOT NULL DEFAULT 0,
    latency_ms          REAL        NOT NULL DEFAULT 0,
    trace_id            TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),

    -- One verdict per (incident, input). This is the idempotence guarantee.
    CONSTRAINT triage_results_input_unique UNIQUE (incident_id, input_digest),

    CONSTRAINT triage_results_decision_known
        CHECK (decision IN ('auto_close', 'needs_action', 'needs_human')),
    CONSTRAINT triage_results_severity_known
        CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    CONSTRAINT triage_results_confidence_range
        CHECK (confidence >= 0 AND confidence <= 1),
    CONSTRAINT triage_results_model_confidence_range
        CHECK (model_confidence >= 0 AND model_confidence <= 1),

    -- The approval gate in code is matched by a gate in the schema. A row
    -- claiming a high or critical incident was auto-closed cannot be written,
    -- whatever the application layer believes.
    CONSTRAINT triage_results_no_auto_close_above_low
        CHECK (decision <> 'auto_close' OR severity = 'low'),

    -- An auto-close with no written reason is not an auto-close, it is an
    -- unexplained deletion from the queue.
    CONSTRAINT triage_results_auto_close_has_reason
        CHECK (decision <> 'auto_close' OR length(reason) > 0)
);

CREATE INDEX IF NOT EXISTS triage_results_incident_idx
    ON triage_results (incident_id, created_at DESC);
CREATE INDEX IF NOT EXISTS triage_results_decision_idx
    ON triage_results (decision);
CREATE INDEX IF NOT EXISTS triage_results_trace_idx
    ON triage_results (trace_id);

CREATE TABLE IF NOT EXISTS triage_evidence (
    result_id   BIGINT  NOT NULL REFERENCES triage_results (id) ON DELETE CASCADE,
    ordinal     INTEGER NOT NULL,
    kind        TEXT    NOT NULL,
    ref         TEXT    NOT NULL,
    note        TEXT    NOT NULL DEFAULT '',
    PRIMARY KEY (result_id, ordinal),
    CONSTRAINT triage_evidence_kind_known CHECK (kind IN ('alert', 'enrichment'))
);

CREATE INDEX IF NOT EXISTS triage_evidence_ref_idx ON triage_evidence (ref);

CREATE TABLE IF NOT EXISTS triage_validation_errors (
    result_id BIGINT  NOT NULL REFERENCES triage_results (id) ON DELETE CASCADE,
    ordinal   INTEGER NOT NULL,
    detail    TEXT    NOT NULL,
    PRIMARY KEY (result_id, ordinal)
);
