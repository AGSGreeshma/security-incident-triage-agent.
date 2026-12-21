# Team Gamma — Security Incident Triage Agent

An agentic SOC triage system. It ingests security alerts, enriches the
indicators, groups related alerts into incidents, assigns severity and
confidence **with cited evidence**, and proposes containment as a **dry run**
that a human must approve. Every step lands in an append-only, hash-chained
audit log.

> **Status: milestone 1 of 7 complete.** Ingest path, alert contract, dataset
> and replay are built and tested. Enrichment, correlation, triage, the
> approval gate, the audit log and the console are milestones 2–7. See
> [Milestone status](#milestone-status).

---

## Architecture

```
                                 ┌──────────────────────────────────────┐
  replay.py ──▶ Redpanda  ──────▶│ ingest worker                        │
  (dataset)     alerts.raw       │  normalize → validate → dedupe        │
                                 └──────────────┬───────────────────────┘
                                                │ create-only, keyed by alert id
                                                ▼
                                          OpenSearch  (alerts)
                                                │
                            ┌───────────────────┴───────────────────┐
                            ▼                                       │
                   Enrichment (MCP: intel)                          │
                   VT · AbuseIPDB · MISP · ATT&CK                   │
                   Redis cache in front                             │
                            │                                       │
                            ▼                                       │
                   Correlation  entity + time window                │
                            │  → incident + timeline                │
                            ▼                                       │
                   Triage agent (LangGraph)                         │
                   severity · confidence · evidence citations       │
                            │                                       │
              ┌─────────────┴──────────────┐                        │
              ▼                            ▼                        │
     auto-close, with a           Containment planner               │
     written reason               (dry-run plan + plan hash)        │
                                           │                        │
                                           ▼                        │
                                  Analyst approval                  │
                                  (Next.js console)                 │
                                           │                        │
                                           ▼                        │
                                  Executor — refuses unless an      │
                                  approval exists for THIS hash     │
                                           │                        │
                                           ▼                        ▼
                      Audit log: Postgres, append-only, SHA-256 hash chain
                                  mirrored to MinIO / S3 object lock

  All LLM calls ───▶ LiteLLM gateway ───▶ provider      (no SDK calls in app code)
  Every incident  ───▶ one Langfuse trace: enrich · correlate · triage · plan
```

### Non-negotiables

| Rule | Where it is enforced |
|---|---|
| All LLM calls go through the gateway | `docker/litellm/config.yaml`; no provider SDK is a dependency in `pyproject.toml` |
| One Langfuse trace per incident | milestone 4 |
| Response tools are dry-run by default | milestone 5 |
| Executor refuses without an approval for that exact plan hash | milestone 5, with a bypass test |
| Structured triage output, citations required | milestone 4 |
| Append-only audit with `prev_hash`/`hash` + `/audit/verify` | milestone 5 |
| Secrets in `.env` only | `.env.example` shipped; `.env` is gitignored |
| Alerts and intel responses are untrusted data | [`src/triage/untrusted.py`](src/triage/untrusted.py), enforced by `tests/test_untrusted.py` |

---

## Setup

Requires **Python 3.12**, **Docker Desktop** and ~4 GB of free RAM.

```bash
cp .env.example .env          # then fill in ANTHROPIC_API_KEY etc.
make setup                    # or the three commands below
make dataset
make test
```

Without `make` (Windows / PowerShell):

```powershell
py -3.12 -m venv .venv
.venv\Scripts\python.exe -m pip install -e ".[dev]"
.venv\Scripts\python.exe tools\generate_dataset.py --out-dir data
.venv\Scripts\python.exe -m pytest -q
```

### Bring up the stack

```bash
docker compose up -d                          # full stack
docker compose --profile ui up -d             # plus OpenSearch Dashboards
docker compose --profile audit-mirror up -d   # plus MinIO (see note below)
docker compose ps
```

| Service | URL | Purpose |
|---|---|---|
| Redpanda | `localhost:19092` | alert stream (`alerts.raw`) |
| Redpanda Console | http://localhost:8080 | inspect topics and messages |
| OpenSearch | http://localhost:9200 | alert + log store |
| OpenSearch Dashboards | http://localhost:5601 | `--profile ui` only |
| Postgres | `localhost:5432` | audit log, Langfuse, LiteLLM |
| Redis | `localhost:6379` | enrichment cache |
| MinIO | http://localhost:9001 | audit mirror, object lock — `--profile audit-mirror` |
| LiteLLM gateway | http://localhost:4000 | every model call |
| Langfuse | http://localhost:3000 | traces, cost, latency |

> **MinIO is opt-in.** MinIO's images are no longer anonymously pullable from
> either Docker Hub or quay.io — both now return `401 Unauthorized` — so it sits
> behind the `audit-mirror` profile to keep `docker compose up` working for the
> whole team. The audit mirror is a milestone 5 deliverable and the second item
> in the agreed cut order; milestone 5 picks a registry login or another
> object-lock store. Nothing in milestones 1–4 touches it.

Langfuse needs a one-time sign-up at http://localhost:3000 to mint a project
key pair; put those in `.env` as `LANGFUSE_PUBLIC_KEY` / `LANGFUSE_SECRET_KEY`
and restart `litellm`.

---

## Replaying alerts

```bash
# No infrastructure needed: runs the real normalizer and ingest worker
# against an in-memory store and prints the stats.
python replay.py --file data/alerts.ndjson --dry-run

# Stream into Redpanda at 60x the dataset's own timing.
python replay.py --file data/alerts.ndjson --speed 60
```

| Flag | Default | Meaning |
|---|---|---|
| `--file` | `data/alerts.ndjson` | NDJSON of `{source, event}` envelopes |
| `--speed N` | `60` | multiplier on the dataset's own inter-alert gaps |
| `--dry-run` | off | run the local pipeline, send nothing |
| `--limit N` | all | replay at most N alerts |
| `--max-gap S` | `5.0` | cap any single pause, so a quiet hour cannot stall a demo |
| `--rebase` / `--no-rebase` | `--rebase` | shift the window onto now, so the queue looks live |

Rebasing does **not** change alert ids — they come from the source-native id
field — so ground-truth labels still match a replayed-as-live dataset. There is
a test for exactly that.

### Verify the ingest path end to end

```bash
docker compose up -d
python tools/verify_milestone1.py
```

It checks reachability, replays the dataset, waits for the documents to land,
replays again to prove idempotency on the real store, and confirms every
ground-truth alert id is retrievable.

---

## The dataset

`tools/generate_dataset.py` emits a deterministic, Mordor/BOTS-style multi-stage
attack. Synthetic rather than downloaded, so the demo needs no network and the
evals have labels — see [DECISIONS.md](DECISIONS.md).

**53 alerts** across five sources (sysmon 13, zeek 16, firewall 11, okta 9,
edr 4), in three labelled clusters plus six unrelated singletons:

| Cluster | Alerts | Expected | Disposition |
|---|---|---|---|
| `GT-INC-001` phishing → credential theft → lateral movement | 18 | critical | escalate |
| `GT-INC-002` web exploit → webshell → data staging | 14 | high | escalate |
| `GT-INC-003` authorized vuln scan + a forgotten password | 15 | low | **auto-close** |
| unclustered singletons | 6 | low | auto-close individually |

`GT-INC-003` is the false-positive trap. It trips port-scan and failed-login
rules but carries no malicious indicator at all; triage that escalates it is
scored as a false positive in the evals. A test asserts it stays a real trap.

Regenerate with `make dataset`. The seed is fixed, so the output is
byte-identical run to run.

### Alert contract

```python
Alert(
    id, ts, source, rule, rule_id, severity, message,
    host, user, src_ip, dst_ip, domain, hashes, mitre_techniques,
    raw,   # UNTRUSTED original event — never enters a prompt
)
```

Normalizers for `sysmon`, `zeek`, `okta`, `firewall` and `edr` map each
product's own shape onto this. Validation is the trust boundary: an event that
does not fit is quarantined with its error, never coerced into a partial alert.

---

## Testing

```bash
make test          # 194 tests
make lint
```

Priority areas, per the brief: the approval gate (m5), hash-chain verify (m5),
citation validation (m4) and correlation grouping (m3). What milestone 1
covers:

| Area | File |
|---|---|
| Alert contract, severity ordering, indicator extraction | `tests/test_alert_schema.py` |
| Five source formats, rejections, rebase id-stability | `tests/test_normalize.py` |
| **Ingest idempotency** and quarantine | `tests/test_ingest_idempotency.py` |
| Dataset shape, determinism, cluster joinability | `tests/test_dataset_generator.py` |
| Ground-truth label integrity | `tests/test_ground_truth.py` |
| **Untrusted-data boundary** (prompt injection) | `tests/test_untrusted.py` |
| Replay scheduling, ordering, CLI | `tests/test_replay.py` |

### Why idempotency gets its own file

Redpanda gives at-least-once delivery and the demo replays the same file more
than once. The alert id is derived from the source event and the store writes
create-only, so a repeat is rejected rather than overwriting a document that
may already have been triaged. Replaying ten times leaves the store unchanged.

---

## Milestone status

- [x] **1 — Scaffold, compose, alert schema, dataset, replay, ingest worker.**
      Done when alerts flow into OpenSearch.
- [ ] 2 — Intel MCP server (VT, AbuseIPDB, MISP, ATT&CK), Redis cache, failure handling
- [ ] 3 — Correlation into incidents + timeline
- [ ] 4 — LangGraph triage: severity, confidence, citations, auto-close, evals
- [ ] 5 — Containment planner, dry-run playbooks, approval API, hash-chained audit log
- [ ] 6 — Next.js analyst console
- [ ] 7 — Dashboards, live failure-path demo, eval report, deploy, demo script

Cut order if time runs short: extra intel sources, then the S3 mirror, then
dashboards. The approval gate and the audit log are never cut.

---

## Repository layout

```
docker-compose.yml          full stack, one command
Dockerfile                  ingest worker image
docker/litellm/config.yaml  gateway: logical model names, fallbacks, Langfuse
docker/postgres/            creates the langfuse + litellm databases
replay.py                   dataset -> Redpanda, with --dry-run
src/triage/
  config.py                 settings; host-side defaults, overridden in compose
  normalize.py              5 source formats -> Alert; the trust boundary
  untrusted.py              fencing + allow-list projection for prompts
  schemas/alert.py          the Alert contract
  schemas/ground_truth.py   eval labels
  store/                    OpenSearch (create-only) + in-memory double
  stream/                   Redpanda producer and consumer
  ingest/worker.py          normalize -> dedupe -> index, with quarantine
tools/generate_dataset.py   deterministic attack + ground truth
tools/verify_milestone1.py  end-to-end check against the live stack
data/                       generated dataset (committed)
docs/plan.md                the plan this is built against
DECISIONS.md                choices made where the brief was open
```

---

## Demo script

The full five-minute script lands in milestone 7. What runs today:

```bash
docker compose up -d
python replay.py --file data/alerts.ndjson --speed 60    # watch the queue fill
python tools/verify_milestone1.py                        # prove it landed
```
