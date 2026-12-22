"""Dashboard numbers, computed from what the system actually recorded.

Every figure here is derived from stored records: triage results from
Postgres, audit entries from the chain, alert buckets from OpenSearch, and the
eval headline from the last report written to disk. Nothing is a constant, and
nothing is an estimate - where a number cannot be computed the payload says so
and says why, because a dashboard that invents a number is worse than one with
a gap in it.

Two choices worth knowing about:

* **Alerts per hour is on the alerts' own clock** (``Alert.ts``), not on
  ingest wall clock. Replay speed is a demo knob; an arrival rate measured
  against it measures the knob. See DECISIONS D82.
* **Severity agreement and the false-positive rate are not recomputed here.**
  They need labelled ground truth, which is an eval's job, so the dashboard
  reads the last saved eval report and shows its provenance - mode, model,
  when it ran - rather than implying it is live. See DECISIONS D83.
"""

from __future__ import annotations

import json
import statistics
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from triage.assess.models import Decision, TriageResult
from triage.audit.models import EventKind
from triage.store.base import HourBucket

#: Where `evals/run.py --out` writes its reports.
EVAL_REPORT_DIR = Path("docs/evals")


def percentile(values: Sequence[float], fraction: float) -> float:
    """Nearest-rank percentile.

    No interpolation: with a handful of incidents, an interpolated p95 is a
    number no single incident ever experienced.
    """
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, int(round(fraction * (len(ordered) - 1)))))
    return round(ordered[index], 3)


def latency_summary(results: Sequence[TriageResult]) -> dict[str, Any]:
    """p50, p95 and the worst case, in milliseconds."""
    values = [r.latency_ms for r in results if r.latency_ms > 0]
    if not values:
        return {"samples": 0, "p50_ms": None, "p95_ms": None, "max_ms": None}
    return {
        "samples": len(values),
        "p50_ms": percentile(values, 0.50),
        "p95_ms": percentile(values, 0.95),
        "max_ms": round(max(values), 3),
    }


def rate_summary(buckets: Sequence[HourBucket]) -> dict[str, Any]:
    """Alerts per hour over the span the alerts themselves cover.

    ``mean_per_hour`` divides by the *span*, including quiet hours, rather
    than by the number of non-empty buckets: an attack that pauses for an hour
    did not go twice as fast.
    """
    if not buckets:
        return {
            "buckets": [],
            "total": 0,
            "span_hours": 0,
            "mean_per_hour": None,
            "peak_per_hour": None,
            "peak_hour": None,
        }
    total = sum(b.alerts for b in buckets)
    span = int((buckets[-1].hour - buckets[0].hour).total_seconds() // 3600) + 1
    peak = max(buckets, key=lambda b: b.alerts)
    return {
        "buckets": [b.to_dict() for b in buckets],
        "total": total,
        "span_hours": span,
        "from": buckets[0].hour.isoformat(),
        "to": buckets[-1].hour.isoformat(),
        "mean_per_hour": round(total / span, 2),
        "peak_per_hour": peak.alerts,
        "peak_hour": peak.hour.isoformat(),
    }


def current_results(results: Sequence[TriageResult]) -> list[TriageResult]:
    """The verdict that stands for each incident, newest first.

    `triage_results` is keyed on (incident_id, input_digest), so re-triaging an
    incident whose enrichment changed writes a *second* row rather than
    overwriting the first. That is deliberate - the degraded verdict and the
    healthy one are both part of the record - but it means the table holds
    more rows than there are triaged incidents.

    Anything expressed as a share of incidents has to be computed over the
    standing verdicts, or breaking a source for the failure demo permanently
    inflates "enrichment degraded" and dilutes "auto-closed" long after the
    source came back. Both repositories return results newest-written first
    (see D85), so the first row seen for an incident is its current one.
    """
    seen: set[str] = set()
    current: list[TriageResult] = []
    for result in results:
        if result.incident_id in seen:
            continue
        seen.add(result.incident_id)
        current.append(result)
    return current


def decision_summary(results: Sequence[TriageResult]) -> dict[str, Any]:
    """Counts and shares by decision.

    The share denominators are triaged incidents, not all incidents: an
    incident nobody has triaged yet is not an auto-close, and counting it as
    one would flatter the number. Superseded verdicts do not count either -
    see `current_results`.
    """
    results = current_results(results)
    by_decision: dict[str, int] = {}
    for result in results:
        by_decision[result.decision.value] = by_decision.get(result.decision.value, 0) + 1
    triaged = len(results)
    return {
        "by_decision": by_decision,
        "triaged": triaged,
        "auto_closed": by_decision.get(Decision.AUTO_CLOSE.value, 0),
        "auto_closed_share": (
            round(by_decision.get(Decision.AUTO_CLOSE.value, 0) / triaged, 4)
            if triaged
            else None
        ),
        "needs_action": by_decision.get(Decision.NEEDS_ACTION.value, 0),
        "needs_human": by_decision.get(Decision.NEEDS_HUMAN.value, 0),
    }


def enrichment_summary(results: Sequence[TriageResult]) -> dict[str, Any]:
    """How often triage had to work with a partial picture, and which source went.

    Over the standing verdicts only: a source that failed an hour ago and has
    since come back is not a degraded incident now.
    """
    results = current_results(results)
    if not results:
        return {
            "degraded": 0,
            "degraded_share": None,
            "failed_sources": {},
            "mean_confidence_penalty": None,
        }
    degraded = [r for r in results if not r.enrichment_complete]
    failures: dict[str, int] = {}
    for result in results:
        for source in result.failed_sources:
            failures[source] = failures.get(source, 0) + 1
    penalties = [r.confidence_penalty for r in results if r.confidence_penalty > 0]
    return {
        "degraded": len(degraded),
        "degraded_share": round(len(degraded) / len(results), 4),
        "failed_sources": dict(sorted(failures.items())),
        "mean_confidence_penalty": (
            round(statistics.fmean(penalties), 4) if penalties else None
        ),
    }


def cost_summary(results: Sequence[TriageResult], *, incidents: int) -> dict[str, Any]:
    """Spend, per triaged incident and per incident in the store.

    Both, because they answer different questions: the first is what a verdict
    costs, the second is what the backlog would cost to clear.
    """
    total = sum(r.cost_usd for r in results)
    tokens = sum(r.prompt_tokens + r.completion_tokens for r in results)
    return {
        "total_usd": round(total, 6),
        "tokens": tokens,
        "per_triaged_incident_usd": round(total / len(results), 6) if results else None,
        "per_incident_usd": round(total / incidents, 6) if incidents else None,
    }


def model_summary(results: Sequence[TriageResult]) -> dict[str, Any]:
    """Which model answered, and how often the gateway had to fall back.

    The logical name is what was asked for; ``model_used`` is the alias that
    replied, and ``provider_model`` is the model behind it. When the first two
    differ the gateway routed somewhere else, and that is worth seeing on a
    dashboard rather than only in a trace.
    """
    answered: dict[str, int] = {}
    for result in results:
        alias = result.model_used or result.model_requested or "unknown"
        name = f"{alias} ({result.provider_model})" if result.provider_model else alias
        answered[name] = answered.get(name, 0) + 1
    return {
        "answered_by": dict(sorted(answered.items())),
        "used_fallback": sum(1 for r in results if r.used_fallback),
        "retried": sum(1 for r in results if r.attempts > 1),
    }


@dataclass(frozen=True, slots=True)
class EvalHeadline:
    """The numbers a dashboard quotes from an eval, and where they came from."""

    path: str
    mode: str
    model: str
    generated_at: str | None
    incidents_scored: int
    severity_agreement: float
    severity_within_one: float
    false_positive_rate: float
    false_negative_rate: float
    mean_seconds_to_triage: float
    passed: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "report": self.path,
            "mode": self.mode,
            "model": self.model,
            "generated_at": self.generated_at,
            "incidents_scored": self.incidents_scored,
            "severity_agreement": self.severity_agreement,
            "severity_within_one": self.severity_within_one,
            "false_positive_rate": self.false_positive_rate,
            "false_negative_rate": self.false_negative_rate,
            "mean_seconds_to_triage": self.mean_seconds_to_triage,
            "passed": self.passed,
            "dataset": (
                "50-odd synthetic alerts with hand-written labels. These are "
                "dataset numbers, not field performance."
            ),
        }


def latest_eval(directory: Path | str = EVAL_REPORT_DIR) -> EvalHeadline | None:
    """Read the most recent eval report, or None if none has been saved.

    Newest by modification time, not by name, so re-running an eval updates
    the dashboard without anyone renaming anything. A malformed or truncated
    report is skipped rather than crashing the endpoint - the next one down is
    still worth showing.
    """
    root = Path(directory)
    if not root.is_dir():
        return None
    candidates = sorted(root.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
    for path in candidates:
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(payload, dict) or "severity_agreement" not in payload:
            continue
        return EvalHeadline(
            path=path.as_posix(),
            mode=str(payload.get("mode", "unknown")),
            model=str(payload.get("model", "unknown")),
            generated_at=payload.get("generated_at"),
            incidents_scored=int(payload.get("incidents_scored", 0)),
            severity_agreement=float(payload.get("severity_agreement", 0.0)),
            severity_within_one=float(payload.get("severity_within_one", 0.0)),
            false_positive_rate=float(payload.get("false_positive_rate", 0.0)),
            false_negative_rate=float(payload.get("false_negative_rate", 0.0)),
            mean_seconds_to_triage=float(payload.get("mean_seconds_to_triage", 0.0)),
            passed=bool(payload.get("passed", False)),
        )
    return None


def gate_summary(entries: Iterable[Any]) -> dict[str, int]:
    """What the approval gate did, straight off the audit chain.

    Refusals are counted first and shown first. A response system whose gate
    has never refused anything is one worth looking at.
    """
    counts = {
        "approvals_granted": 0,
        "approvals_rejected": 0,
        "executions_refused": 0,
        "executions_run": 0,
        "triage_recorded": 0,
    }
    for entry in entries:
        if entry.kind is EventKind.EXECUTION_REFUSED:
            counts["executions_refused"] += 1
        elif entry.kind is EventKind.APPROVAL_GRANTED:
            counts["approvals_granted"] += 1
        elif entry.kind is EventKind.APPROVAL_REJECTED:
            counts["approvals_rejected"] += 1
        elif entry.kind in (EventKind.EXECUTION_COMPLETED, EventKind.EXECUTION_FAILED):
            counts["executions_run"] += 1
        elif entry.kind is EventKind.TRIAGE_COMPLETED:
            counts["triage_recorded"] += 1
    return counts


def build_metrics(
    *,
    results: Sequence[TriageResult],
    incident_count: int,
    severity_counts: dict[str, int],
    buckets: Sequence[HourBucket] | None,
    buckets_unavailable: str | None,
    audit_entries: Iterable[Any],
    audit_count: int,
    audit_intact: bool,
    sandbox: dict[str, Any],
    evaluation: EvalHeadline | None,
    tracing: dict[str, Any] | None = None,
    generated_at: datetime | None = None,
) -> dict[str, Any]:
    """Assemble the payload. Pure: every input is already fetched."""
    decisions = decision_summary(results)
    gate = gate_summary(audit_entries)
    return {
        "generated_at": (generated_at or datetime.now(tz=UTC)).isoformat(),
        # Kept flat as well as nested: these keys predate the dashboard and
        # other callers read them.
        "incidents": incident_count,
        "triaged": decisions["triaged"],
        "by_decision": decisions["by_decision"],
        "by_severity": severity_counts,
        "triage_cost_usd": round(sum(r.cost_usd for r in results), 6),
        "triage_tokens": sum(r.prompt_tokens + r.completion_tokens for r in results),
        "needs_human": decisions["needs_human"],
        "approvals_granted": gate["approvals_granted"],
        "executions_refused": gate["executions_refused"],
        "executions_run": gate["executions_run"],
        "audit_entries": audit_count,
        "audit_intact": audit_intact,
        "sandbox": sandbox,
        # The dashboard's own section.
        "alerts": (
            rate_summary(buckets)
            if buckets is not None
            else {"unavailable": buckets_unavailable or "the alert store did not answer"}
        ),
        "decisions": decisions,
        "latency": latency_summary(results),
        "cost": cost_summary(results, incidents=incident_count),
        "enrichment": enrichment_summary(results),
        "models": model_summary(results),
        "gate": gate,
        "evaluation": evaluation.to_dict() if evaluation else None,
        # Where the per-incident traces are. A host, never a key.
        "tracing": tracing or {"configured": False, "host": None},
        "notes": {
            "alerts_clock": (
                "Alerts per hour is bucketed on each alert's own timestamp, not "
                "on when it was ingested. Replay speed would otherwise set the "
                "rate."
            ),
            "latency": (
                "Triage latency is the agent's own work - enrichment plus the "
                "model call - not wall clock from alert to verdict. Against the "
                "deterministic fake model the model call is near zero, so this "
                "figure only means something on a live run. The eval report's "
                "mean seconds to triage is the live measurement."
            ),
            "shares": (
                "Shares are over triaged incidents, not all incidents: one that "
                "has not been triaged yet is not an auto-close. They count each "
                "incident's standing verdict once, so a verdict that was "
                "re-triaged and superseded - after a failure demo, say - does "
                "not keep counting. Cost, latency and the gateway tally cover "
                "every call, because every call was really made and really "
                "paid for."
            ),
            "evaluation": (
                "Severity agreement and the false-positive rate need labelled "
                "ground truth, so they come from the last saved eval report, "
                "not from live traffic."
            )
            if evaluation
            else "No eval report has been saved yet: run `make eval-save`.",
        },
    }


__all__ = [
    "EVAL_REPORT_DIR",
    "EvalHeadline",
    "build_metrics",
    "cost_summary",
    "current_results",
    "decision_summary",
    "enrichment_summary",
    "gate_summary",
    "latency_summary",
    "latest_eval",
    "model_summary",
    "percentile",
    "rate_summary",
]
