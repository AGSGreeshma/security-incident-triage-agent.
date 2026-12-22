-- Milestone 3: incidents and timelines.
--
-- Shapes to note:
--   * incident_alerts carries a UNIQUE on alert_id, not just a composite PK.
--     An alert belongs to exactly one incident; the database enforces that
--     rather than trusting the correlator to.
--   * incident_merges keeps absorbed ids resolvable. Anything that cited an
--     incident before a merge - an audit entry, an analyst note - still has to
--     land somewhere, so a merged id is a permanent redirect, not a deletion.
--   * No free text from alerts is stored here beyond allow-listed structured
--     fields. See src/triage/correlate/timeline.py.

CREATE TABLE IF NOT EXISTS incidents (
    id              TEXT PRIMARY KEY,
    seed_alert_id   TEXT        NOT NULL,
    status          TEXT        NOT NULL DEFAULT 'open',
    first_seen      TIMESTAMPTZ,
    last_seen       TIMESTAMPTZ,
    max_severity    TEXT        NOT NULL DEFAULT 'low',
    alert_count     INTEGER     NOT NULL DEFAULT 0,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT incidents_status_known
        CHECK (status IN ('open', 'triaged', 'contained', 'closed')),
    CONSTRAINT incidents_severity_known
        CHECK (max_severity IN ('low', 'medium', 'high', 'critical'))
);

CREATE INDEX IF NOT EXISTS incidents_last_seen_idx ON incidents (last_seen DESC);
CREATE INDEX IF NOT EXISTS incidents_status_idx    ON incidents (status);

CREATE TABLE IF NOT EXISTS incident_alerts (
    incident_id TEXT NOT NULL REFERENCES incidents (id) ON DELETE CASCADE,
    alert_id    TEXT NOT NULL,
    PRIMARY KEY (incident_id, alert_id),
    -- One alert, one incident. The correlator must move an alert explicitly.
    UNIQUE (alert_id)
);

CREATE INDEX IF NOT EXISTS incident_alerts_incident_idx ON incident_alerts (incident_id);

CREATE TABLE IF NOT EXISTS incident_merges (
    merged_id   TEXT PRIMARY KEY,
    incident_id TEXT        NOT NULL REFERENCES incidents (id) ON DELETE CASCADE,
    merged_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS incident_merges_incident_idx ON incident_merges (incident_id);

CREATE TABLE IF NOT EXISTS incident_entities (
    incident_id TEXT    NOT NULL REFERENCES incidents (id) ON DELETE CASCADE,
    entity_key  TEXT    NOT NULL,
    used        BOOLEAN NOT NULL,
    reason      TEXT,
    degree      INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (incident_id, entity_key),
    -- An entity is either used for linking, or ignored with a reason given.
    CONSTRAINT incident_entities_reason_required
        CHECK ((used AND reason IS NULL) OR (NOT used AND reason IS NOT NULL))
);

CREATE INDEX IF NOT EXISTS incident_entities_key_idx ON incident_entities (entity_key);

CREATE TABLE IF NOT EXISTS incident_techniques (
    incident_id  TEXT NOT NULL REFERENCES incidents (id) ON DELETE CASCADE,
    technique_id TEXT NOT NULL,
    name         TEXT,
    tactics      TEXT[] NOT NULL DEFAULT '{}',
    PRIMARY KEY (incident_id, technique_id)
);

CREATE TABLE IF NOT EXISTS incident_timeline (
    incident_id     TEXT        NOT NULL REFERENCES incidents (id) ON DELETE CASCADE,
    ordinal         INTEGER     NOT NULL,
    alert_id        TEXT        NOT NULL,
    ts              TIMESTAMPTZ NOT NULL,
    source          TEXT        NOT NULL,
    rule            TEXT        NOT NULL,
    severity        TEXT        NOT NULL,
    host            TEXT,
    user_name       TEXT,
    src_ip          TEXT,
    dst_ip          TEXT,
    domain          TEXT,
    techniques      TEXT[]      NOT NULL DEFAULT '{}',
    order_ambiguous BOOLEAN     NOT NULL DEFAULT FALSE,
    summary         TEXT        NOT NULL DEFAULT '',
    PRIMARY KEY (incident_id, ordinal),
    CONSTRAINT incident_timeline_severity_known
        CHECK (severity IN ('low', 'medium', 'high', 'critical'))
);

CREATE INDEX IF NOT EXISTS incident_timeline_alert_idx ON incident_timeline (alert_id);
CREATE INDEX IF NOT EXISTS incident_timeline_ts_idx    ON incident_timeline (ts);
