# Decisions

Choices made where `docs/plan.md` or the brief left room, with the reasoning.
Per the brief: pick the safest reasonable default, write it down, keep going.

---

## Milestone 1

### D1 — Synthetic dataset instead of downloading Mordor or BOTS

**Chose:** a deterministic generator (`tools/generate_dataset.py`) that emits
faithful Sysmon / Zeek / Okta / firewall / EDR event shapes.

**Why:** the plan names Mordor or BOTS, but both are multi-GB downloads with
licence and registration friction, neither ships incident groupings or analyst
severity, and the evals need exactly those labels. A generated dataset is
reproducible from a seed, needs no network on demo day (a named risk in
plan.md §11), and lets us plant a deliberate false-positive cluster — which a
raw capture would not reliably contain.

**Cost:** the event shapes are our own reading of those products, not captured
traffic. The normalizer is the part that would need revisiting against real
telemetry; it is isolated behind `normalize()` for that reason, and new sources
are one handler each.

### D2 — Alert ids come from the source-native id, not a content hash

**Chose:** `alert_id_for()` prefers the product's own unique id
(`RecordNumber`, `uid`, `uuid`, `seqno`, `detection_id`) and falls back to a
SHA-256 of the canonicalized event.

**Why:** idempotency needs a stable id, and a pure content hash would make the
id change whenever any field changes — including the timestamp, which
`--rebase` rewrites to make a historical dataset look live. With native ids,
rebasing leaves ids untouched and the ground-truth labels still match.
A native id is also readable in the console and traceable back to the SIEM.

**Guard:** a native id is only trusted if it matches `[A-Za-z0-9._:-]{1,96}`;
anything else (path traversal, injection) falls back to the digest. Tested.

### D3 — Create-only writes, so ingest is idempotent

**Chose:** OpenSearch bulk `create` (not `index`), keyed by alert id. A repeat
returns HTTP 409 and is counted as a duplicate.

**Why:** Redpanda is at-least-once and the demo replays the same file more than
once. With `index`, a re-send would silently overwrite a document that may have
already been enriched and triaged — and a tampered re-send could rewrite
evidence. Create-only makes the first write authoritative.

**Note:** this means a genuinely corrected alert cannot be updated in place.
That is the right default for an evidence store; corrections should arrive as
new alerts.

### D4 — Malformed events are quarantined, never coerced

**Chose:** an event that fails normalization is recorded with its error and
skipped. One bad message never stops the batch and never produces a
half-populated alert. A non-UTF-8 payload is quarantined too, not raised.

**Why:** a partial alert is worse than no alert — it would carry an authoritative
alert id into triage with fields silently missing. Alert input is untrusted, so
"reject loudly" is the only safe default.

**Open:** quarantined events are currently logged only. The
`alerts.quarantine` topic is created by compose for milestone 2 to route them
to a dead-letter queue.

### D5 — `.env` defaults are host-side; compose overrides per service

**Chose:** `.env.example` points at `localhost`, and each compose service
injects its own in-network hostnames (`redpanda:9092`, `opensearch:9200`, ...).

**Why:** the same `.env` has to serve two callers — containers, which need
service names, and `replay.py`/`pytest` run from your shell, which need
`localhost`. Defaulting to host-side means the developer path works with no
edits, and containers are explicit about their endpoints. The reverse would
leave `replay.py` unable to resolve `redpanda`.

### D6 — Private addresses are not indicators and not correlation keys

**Chose:** `Alert.indicators()` and `Alert.entity_keys()` both drop RFC1918,
loopback and link-local addresses.

**Why:** two reasons. Sending internal addresses to VirusTotal or AbuseIPDB
leaks internal topology to a third party and wastes rate limit on an answer
that is never useful. And correlating on `10.x` would merge unrelated
incidents, because half the estate shares those ranges — it would quietly
destroy the grouping accuracy milestone 3 is graded on.

### D7 — Prompt safety is an allow-list, not an escape routine

**Chose:** `render_alert_for_prompt()` projects an alert down to a fixed set of
scalar fields and never emits `raw`. Untrusted text is then wrapped by
`fence()` in delimiters carrying a per-call random nonce.

**Why:** sanitizing hostile text is a losing game. Removing `raw` means the
majority of attacker-controlled fields never reach the model at all. For the
fields that must be shown — `message` carries the command line, which is the
evidence — the defence is role separation plus a fence the content cannot close,
because it cannot know the nonce. Tested against a payload that tries.

**Note:** this module is built in milestone 1 but first used in milestone 4.
Building it now means the triage node has no excuse to interpolate raw fields.

### D8 — Rebasing enforces monotonic timestamps

**Chose:** when `--rebase` compresses the window, each rendered timestamp is
nudged forward a tick at a time until it is not behind its predecessor.

**Why:** the firewall and EDR formats carry whole seconds. At 60× compression a
5-second gap becomes 83 ms, which truncates into the same second as — or an
earlier second than — the sub-second alert before it. Without the nudge the
queue can show the C2 callback before the payload drop, which is both wrong and
the first thing an analyst would notice in the demo.

**Cost:** a few alerts can shift up to a second later than strict scaling.
Ordering matters more than sub-second fidelity in a compressed replay.

### D9 — Langfuse v2, not v3

**Chose:** the `langfuse/langfuse:2` image.

**Why:** v3 additionally requires ClickHouse plus a worker container, which is
a meaningful slice of the RAM budget and of the "one command brings it up"
promise. v2 needs only Postgres and covers traces, spans, cost and latency —
everything plan.md §7 asks for.

### D10 — Optional UIs behind a compose profile

**Chose:** OpenSearch Dashboards sits behind `--profile ui`; Redpanda Console
stays in the default set.

**Why:** Dashboards is the heaviest container in the stack and nothing in the
demo path needs it — the analyst console is our own UI. Redpanda Console is
light and genuinely useful for showing alerts on the topic during the demo.

### D11 — `aiokafka` over `confluent-kafka`

**Chose:** `aiokafka`.

**Why:** pure Python, so there is no librdkafka wheel to fail on a teammate's
machine, and it pairs with the async OpenSearch client. Redpanda speaks the
Kafka protocol either way. `confluent-kafka` would be the choice at production
throughput; at 53 alerts it buys nothing.

### D12 — MinIO moved behind a compose profile

**Chose:** `minio` and `minio-init` carry `profiles: ["audit-mirror"]`, so they
are excluded from the default `docker compose up`.

**Why:** MinIO's images cannot be pulled anonymously any more. Docker Hub has
no `latest` for `minio/minio`, pinned `RELEASE.*` tags on quay.io return
`401 Unauthorized`, and even quay's public tag-listing API now demands
authentication; `bitnami/minio` is gone too. Left in the default set, one
unpullable image aborted the entire `docker compose up` and took the other
eight services down with it — which breaks the "one command brings up the
stack" deliverable for everyone on the team.

**Why not substitute:** `adobe/s3mock` and `seaweedfs` both pull fine, but the
point of this service is S3 **object lock** — write-once storage that an
attacker with database access cannot rewrite. A mock without real WORM
semantics would look like the control is there when it is not, which is worse
than not having it. Picking a real replacement is a milestone 5 decision.

**Impact:** none on milestones 1–4; nothing before the audit log touches object
storage. The mirror is the second item in the cut order agreed in the brief,
after extra intel sources.

---

## Deferred, with a deadline

| Thing | Where it lands |
|---|---|
| Quarantined events routed to `alerts.quarantine` | m2 |
| ATT&CK STIX bundle vendored for offline lookup | m2 |
| Audit tables, hash chain, `/audit/verify` | m5 |
| MinIO object-lock mirror actually written to | m5 — needs a registry login or another WORM store, see D12 |
| Langfuse keys seeded automatically rather than by hand | m7 |
