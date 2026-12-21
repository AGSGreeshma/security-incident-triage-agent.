# Team Gamma: Security Incident Triage Agent: plan.md

## 1. Goal
Build a production-grade agentic system that ingests security alerts, enriches them with threat intel, groups them into incidents, assigns severity and confidence with cited evidence, and proposes containment as a **dry run** that an analyst must approve. Every step is written to an append-only, hash-chained audit log.

**Demo target:** replay an attack of 50 or more alerts, collapse them into incidents, and approve one containment action live. The demo must also show one failure path.

**Hard constraints (from the showcase rubric)**
- Every model call goes through an AI gateway (LiteLLM, Portkey or similar).
- Every step is traced in Langfuse, with one trace per incident.
- Nothing executes without analyst approval. Response tools are dry-run by default.
- Shared 100-point rubric: reliability, architecture, observability and gateway use, UI, presentation, impact.

## 2. Architecture
```
Replay/SIEM -> Redpanda (alerts.raw) -> Ingest worker (normalize, dedupe)
   -> OpenSearch (alerts, logs)
   -> Enrichment (VT, AbuseIPDB, MISP, ATT&CK; Redis cache)
   -> Correlation (group by entity + time window -> incident + timeline)
   -> Triage agent (LangGraph): severity, confidence, evidence citations
        |- no action needed -> close with written reason
        |- action needed -> Containment planner (dry-run plan)
              -> Analyst approval (Next.js console)
              -> Executor (typed playbook tool, gated)
   -> Audit log (Postgres append-only, hash chain; mirrored to S3 object lock)
All LLM calls -> AI gateway -> Langfuse traces
```

## 3. Stack
| Layer | Choice |
|---|---|
| Orchestration | LangGraph (Python); tools exposed via MCP servers |
| Stream | Redpanda (Kafka API), simpler to run locally |
| Alert/log store | OpenSearch |
| Threat intel | VirusTotal, AbuseIPDB, MISP, MITRE ATT&CK (STIX), Redis cache |
| Response | SOAR-style typed playbooks (block IP, isolate host, disable user), `dry_run=True` default |
| Audit | Postgres append-only table + SHA-256 hash chain; S3 object lock mirror (MinIO locally) |
| Backend | FastAPI, Celery workers, Postgres |
| Frontend | Next.js analyst console |
| LLM gateway | LiteLLM proxy |
| Observability | Langfuse |
| Infra | docker compose; deploy console to Vercel, backend to a VM or Railway |

## 4. Data and agent contracts
- **Alert** (normalized): id, ts, source, rule, host, user, src_ip, dst_ip, hashes, raw.
- **Enrichment**: indicator, type, verdict, score, source, fetched_at, cached.
- **Incident**: id, alert_ids, entities, timeline[], mitre_techniques[], severity (low/med/high/critical), confidence (0-1), evidence[] (each cites an alert id or an enrichment record), status (open, auto_closed, awaiting_approval, approved, rejected, executed), close_reason.
- **ContainmentPlan**: incident_id, actions[{tool, args, dry_run_result, blast_radius}], rationale.
- **AuditEntry**: seq, ts, actor (agent/analyst/system), event, payload, prev_hash, hash.
- Triage output uses structured output (Pydantic). A response with no valid evidence citation is rejected and retried, then escalated to a human.

## 5. Dataset
Use Mordor or BOTS (Splunk Boss of the SOC) for a multi-stage attack with 50 or more alerts. Write a `replay.py` that streams the alerts into Redpanda at an adjustable speed. Prepare a labelled ground-truth file (incident groupings and analyst severity) for evals.

## 6. Failure paths (pick at least two; demo one)
1. Threat-intel API timeout or rate limit: degrade to the cache, lower the confidence, flag "enrichment incomplete".
2. LLM returns malformed or uncited output: validator rejects it, one retry, then route to a human with the reason.
3. Gateway fallback: primary model fails, gateway routes to the secondary, and the trace shows it.
4. Approval rejected or expired: the plan is never executed, and the audit log records it.
5. Audit tamper: modify a row, and the `verify` endpoint reports the chain broken.

## 7. Observability and evals
- One Langfuse trace per incident, with spans for enrich, correlate, triage and plan.
- Scores: severity agreement with ground truth, false-positive rate, mean time to triage.
- Dashboard: alerts/hour, auto-closed share, p95 triage latency, cost per incident.
- Eval script: replay the dataset, compare against ground truth, and print a report. Run it before the demo.

## 8. Milestones
| Day | Deliverable | Done when |
|---|---|---|
| 1 | Repo, docker compose (Redpanda, OpenSearch, Postgres, Redis, LiteLLM, Langfuse), alert schema, replay script | alerts flow into OpenSearch |
| 2 | Enrichment tools (MCP) with cache and failure handling; ATT&CK mapping | an indicator returns a cited verdict |
| 3 | Correlation and incident timeline | 50+ alerts collapse into N incidents |
| 4 | LangGraph triage (severity, confidence, evidence), auto-close path | evals run end to end |
| 5 | Containment planner, dry-run playbooks, approval API, audit log with hash chain | an approved action is logged and verifiable |
| 6 | Next.js analyst console (queue, incident timeline, evidence, approve/reject, audit viewer) | the full flow works in the UI |
| 7 | Dashboards, failure-path demo, evals, deploy, rehearsal | the demo script runs twice without errors |

## 9. Team split (3-4 people; adjust)
- **A. Pipeline:** ingest, Redpanda, OpenSearch, replay, correlation.
- **B. Intel and agents:** MCP enrichment tools, LangGraph triage, gateway, Langfuse.
- **C. Response and audit:** playbooks, approval API, hash-chained audit, S3 mirror.
- **D. Console and demo:** Next.js UI, dashboards, deploy, demo script, slides.

## 10. Demo script (about 5 minutes)
1. Show the architecture slide (30s).
2. Start the replay of 50+ alerts. Show the live queue collapsing into incidents (60s).
3. Open one incident: timeline, enrichment, severity with citations, and the Langfuse trace (90s).
4. Show an auto-closed incident with its written reason (20s).
5. Inject a failure (kill the threat-intel API). Show the degraded confidence and the flag (45s).
6. Approve the containment dry run, execute it, and show the audit entry plus the chain verify (60s).
7. Show the dashboard numbers and the eval results (30s).

## 11. Risks
- Threat-intel rate limits: cache aggressively, pre-warm the cache for the demo dataset.
- Demo-day network: run everything locally with a recorded fallback.
- LLM nondeterminism: temperature 0, structured output, fixed seed data.
- Scope creep: cut order is extra intel sources, then the S3 mirror, then the dashboards. Never cut the approval gate or the audit log.

## 12. Definition of done
- [ ] 50+ alerts replayed and grouped into incidents
- [ ] Severity and confidence with cited evidence on every incident
- [ ] Dry-run containment, with an approval gate that cannot be bypassed (tested)
- [ ] Hash-chained audit log with a working verify endpoint
- [ ] 100% of LLM calls go through the gateway, with Langfuse traces
- [ ] One failure path demoed live
- [ ] Eval report and a README with setup steps