#!/usr/bin/env python
"""End-to-end triage eval against the labelled dataset.

    python evals/run.py                     deterministic fake LLM, no network
    python evals/run.py --live              through the LiteLLM gateway
    python evals/run.py --json              machine-readable report
    python evals/run.py --degrade-intel     force intel failures, check the penalty

Reports four things the brief asks for:

* **severity agreement** - exact match against ``expected_severity``, plus
  near-miss (one rank out) and the direction of each miss. Direction matters
  more than the rate: calling a critical incident "high" is a scheduling
  error, calling it "low" is a miss.
* **false-positive rate** - the benign cluster escalated. Measured on the
  incidents labelled ``auto_close``, because that is the only place a false
  positive can occur by definition.
* **mean time to triage** - wall clock per incident, measured around the
  graph, so it includes enrichment and any retry.
* **total cost** - summed from what the gateway reported, not estimated.

Scores are pushed to Langfuse when it is configured. The run works without it.

A note on matching: the correlator does not know the ground truth's incident
ids, so each produced incident is matched to the labelled incident it shares
the most alerts with. An incident matching nothing labelled is reported
separately rather than scored, because a correlation failure is a milestone 3
result and scoring it here would hide it.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import statistics
import sys
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT / "src") not in sys.path:  # pragma: no cover - script bootstrap
    sys.path.insert(0, str(REPO_ROOT / "src"))

from triage.assess.enrich import Enricher, NullEnricher, ServiceEnricher  # noqa: E402
from triage.assess.graph import TriageConfig, run_triage  # noqa: E402
from triage.assess.models import Decision, TriageResult  # noqa: E402
from triage.config import get_settings  # noqa: E402
from triage.correlate.engine import assemble_incidents  # noqa: E402
from triage.correlate.entities import CorrelationPolicy  # noqa: E402
from triage.correlate.models import Incident  # noqa: E402
from triage.correlate.partition import partition  # noqa: E402
from triage.llm.fake import HeuristicLLM  # noqa: E402
from triage.llm.gateway import LLMClient, gateway_from_settings  # noqa: E402
from triage.logging import configure_logging  # noqa: E402
from triage.normalize import normalize_line  # noqa: E402
from triage.schemas.alert import Alert, Severity  # noqa: E402
from triage.schemas.ground_truth import GroundTruth  # noqa: E402
from triage.tracing import NULL_TRACER, Tracer  # noqa: E402

DEFAULT_ALERTS = REPO_ROOT / "data" / "alerts.ndjson"
DEFAULT_GROUND_TRUTH = REPO_ROOT / "data" / "ground_truth.json"

#: Dispositions the ground truth uses, mapped onto this system's decisions.
#: ``needs_action`` and ``needs_human`` are both escalations - they differ in
#: who picks the incident up, not in whether it was taken seriously.
ESCALATIONS = {Decision.NEEDS_ACTION, Decision.NEEDS_HUMAN}


@dataclass
class Case:
    """One labelled incident, and what triage said about it."""

    gt_id: str
    gt_name: str
    expected_severity: Severity
    expected_disposition: str
    incident_id: str
    matched_alerts: int
    labelled_alerts: int
    result: TriageResult
    seconds: float

    @property
    def severity_exact(self) -> bool:
        return self.result.severity is self.expected_severity

    @property
    def severity_gap(self) -> int:
        """Produced rank minus expected rank. Negative means under-called."""
        return self.result.severity.rank - self.expected_severity.rank

    @property
    def escalated(self) -> bool:
        return self.result.decision in ESCALATIONS

    @property
    def should_escalate(self) -> bool:
        return self.expected_disposition != "auto_close"

    @property
    def disposition_correct(self) -> bool:
        return self.escalated == self.should_escalate

    @property
    def false_positive(self) -> bool:
        """A benign incident that was escalated."""
        return not self.should_escalate and self.escalated

    @property
    def false_negative(self) -> bool:
        """A real incident that was closed. The expensive kind."""
        return self.should_escalate and not self.escalated

    def to_dict(self) -> dict[str, Any]:
        return {
            "ground_truth_id": self.gt_id,
            "name": self.gt_name,
            "incident_id": self.incident_id,
            "matched_alerts": self.matched_alerts,
            "labelled_alerts": self.labelled_alerts,
            "expected_severity": self.expected_severity.value,
            "produced_severity": self.result.severity.value,
            "severity_exact": self.severity_exact,
            "severity_gap": self.severity_gap,
            "expected_disposition": self.expected_disposition,
            "decision": self.result.decision.value,
            "disposition_correct": self.disposition_correct,
            "false_positive": self.false_positive,
            "false_negative": self.false_negative,
            "confidence": self.result.confidence,
            "model_confidence": self.result.model_confidence,
            "confidence_penalty": self.result.confidence_penalty,
            "enrichment_complete": self.result.enrichment_complete,
            "citations": len(self.result.evidence),
            "attempts": self.result.attempts,
            "used_fallback": self.result.used_fallback,
            "cost_usd": self.result.cost_usd,
            "seconds": round(self.seconds, 3),
            "trace_id": self.result.trace_id,
        }


@dataclass
class EvalReport:
    mode: str
    model: str
    #: fixture | live | degraded - which intel the run had, because a
    #: confidence number means something different under each.
    intel: str = "fixture"
    generated_at: str = field(
        default_factory=lambda: datetime.now(tz=UTC).isoformat()
    )
    cases: list[Case] = field(default_factory=list)
    unmatched_incidents: list[str] = field(default_factory=list)
    unlabelled: list[str] = field(default_factory=list)

    @property
    def severity_agreement(self) -> float:
        if not self.cases:
            return 0.0
        return round(sum(c.severity_exact for c in self.cases) / len(self.cases), 4)

    @property
    def severity_within_one(self) -> float:
        if not self.cases:
            return 0.0
        return round(sum(abs(c.severity_gap) <= 1 for c in self.cases) / len(self.cases), 4)

    @property
    def false_positive_rate(self) -> float:
        """Benign incidents escalated, over benign incidents seen."""
        benign = [c for c in self.cases if not c.should_escalate]
        if not benign:
            return 0.0
        return round(sum(c.false_positive for c in benign) / len(benign), 4)

    @property
    def false_negative_rate(self) -> float:
        real = [c for c in self.cases if c.should_escalate]
        if not real:
            return 0.0
        return round(sum(c.false_negative for c in real) / len(real), 4)

    @property
    def mean_seconds(self) -> float:
        if not self.cases:
            return 0.0
        return round(statistics.fmean(c.seconds for c in self.cases), 3)

    @property
    def p95_seconds(self) -> float:
        if not self.cases:
            return 0.0
        ordered = sorted(c.seconds for c in self.cases)
        index = min(len(ordered) - 1, int(round(0.95 * (len(ordered) - 1))))
        return round(ordered[index], 3)

    @property
    def total_cost(self) -> float:
        return round(sum(c.result.cost_usd for c in self.cases), 6)

    @property
    def total_tokens(self) -> int:
        return sum(
            c.result.prompt_tokens + c.result.completion_tokens for c in self.cases
        )

    @property
    def mean_confidence(self) -> float:
        if not self.cases:
            return 0.0
        return round(statistics.fmean(c.result.confidence for c in self.cases), 4)

    @property
    def models_answered(self) -> dict[str, int]:
        """Which model actually replied, by name.

        ``model`` above is what was asked for. When the two differ the
        gateway routed elsewhere, and a report that only prints the request
        would claim a result the requested model never produced.
        """
        answered: dict[str, int] = {}
        for case in self.cases:
            alias = case.result.model_used or case.result.model_requested or "unknown"
            provider = case.result.provider_model
            name = f"{alias} ({provider})" if provider else alias
            answered[name] = answered.get(name, 0) + 1
        return dict(sorted(answered.items()))

    @property
    def used_fallback(self) -> int:
        return sum(1 for c in self.cases if c.result.used_fallback)

    @property
    def degraded_cases(self) -> int:
        return sum(1 for c in self.cases if not c.result.enrichment_complete)

    @property
    def uncited(self) -> int:
        """Verdicts with no evidence. Must be zero: the validator forbids it."""
        return sum(1 for c in self.cases if not c.result.evidence)

    @property
    def passed(self) -> bool:
        """The bar a CI run should hold to.

        Severity agreement is not in it. Severity is a judgement, and pinning
        a judgement to 100% in CI turns the eval into a change detector for
        the fake. The invariants are: no benign incident escalated, no real
        incident closed, no verdict without citations.
        """
        return (
            bool(self.cases)
            and not self.unmatched_incidents
            and self.false_positive_rate == 0.0
            and self.false_negative_rate == 0.0
            and self.uncited == 0
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "model": self.model,
            "intel": self.intel,
            "generated_at": self.generated_at,
            "models_answered": self.models_answered,
            "used_fallback": self.used_fallback,
            "enrichment_degraded_cases": self.degraded_cases,
            "dataset": (
                "Synthetic: 50-odd generated alerts with hand-written labels. "
                "These are dataset numbers, not field performance."
            ),
            # In fake mode the stub prices its own invented tokens. Reporting
            # that as spend would be a lie by omission.
            "cost_is_simulated": self.mode == "fake",
            "incidents_scored": len(self.cases),
            "severity_agreement": self.severity_agreement,
            "severity_within_one": self.severity_within_one,
            "false_positive_rate": self.false_positive_rate,
            "false_negative_rate": self.false_negative_rate,
            "mean_seconds_to_triage": self.mean_seconds,
            "p95_seconds_to_triage": self.p95_seconds,
            "total_cost_usd": self.total_cost,
            "total_tokens": self.total_tokens,
            "mean_confidence": self.mean_confidence,
            "verdicts_without_citations": self.uncited,
            "unmatched_incidents": self.unmatched_incidents,
            "unlabelled_incidents": self.unlabelled,
            "passed": self.passed,
            "cases": [c.to_dict() for c in self.cases],
        }


def load_alerts(path: Path) -> list[Alert]:
    return [
        normalize_line(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def match_incidents(
    incidents: Sequence[Incident],
    truth: GroundTruth,
) -> tuple[dict[str, Incident], list[str]]:
    """Match each labelled incident to the produced incident that best covers it.

    Greedy on overlap, and each produced incident is claimed at most once, so
    two labelled incidents cannot both be scored against one merged blob.
    """
    pairs: list[tuple[int, str, str]] = []
    by_id = {inc.id: inc for inc in incidents}
    for gt in truth.incidents:
        labelled = set(gt.alert_ids)
        for inc in incidents:
            overlap = len(labelled & set(inc.alert_ids))
            if overlap:
                pairs.append((overlap, gt.id, inc.id))
    pairs.sort(key=lambda p: (-p[0], p[1], p[2]))

    matched: dict[str, Incident] = {}
    claimed: set[str] = set()
    for _, gt_id, inc_id in pairs:
        if gt_id in matched or inc_id in claimed:
            continue
        matched[gt_id] = by_id[inc_id]
        claimed.add(inc_id)

    unmatched = [gt.id for gt in truth.incidents if gt.id not in matched]
    return matched, unmatched


class DegradedEnricher:
    """Wraps an enricher and makes every source fail.

    Used by ``--degrade-intel`` to show the confidence penalty doing its job
    on the real dataset rather than only in a unit test.
    """

    def __init__(self) -> None:
        self._inner = NullEnricher()

    async def lookup(self, target: Any) -> Any:
        return await self._inner.lookup(target)


async def evaluate(args: argparse.Namespace) -> EvalReport:
    settings = get_settings()
    alerts = load_alerts(Path(args.alerts))
    truth = GroundTruth.model_validate_json(
        Path(args.ground_truth).read_text(encoding="utf-8")
    )
    incidents = assemble_incidents(alerts, partition(alerts, CorrelationPolicy()))

    client: LLMClient = (
        gateway_from_settings(settings) if args.live else HeuristicLLM()
    )
    enricher: Enricher
    if args.degrade_intel:
        enricher = DegradedEnricher()
    elif args.no_enrich:
        enricher = NullEnricher()
    else:
        from triage.intel.service import IntelService

        enricher = ServiceEnricher(IntelService.from_settings(settings))

    tracer: Tracer = NULL_TRACER if args.no_trace else Tracer.from_settings(settings)
    config = TriageConfig(model=args.model or settings.triage_model)

    matched, unmatched = match_incidents(incidents, truth)
    labelled_ids = {inc.id for inc in matched.values()}
    report = EvalReport(
        mode="live" if args.live else "fake",
        model=config.model,
        intel=(
            "degraded"
            if args.degrade_intel
            else "none"
            if args.no_enrich
            else settings.intel_mode
        ),
        unmatched_incidents=unmatched,
        unlabelled=sorted(
            inc.id for inc in incidents if inc.id not in labelled_ids and len(inc.alert_ids) > 1
        ),
    )

    try:
        for gt in truth.incidents:
            incident = matched.get(gt.id)
            if incident is None:
                continue
            trace = tracer.trace(
                "eval-triage",
                incident_id=incident.id,
                tags=["eval", f"ground-truth:{gt.id}"],
                metadata={
                    "ground_truth_id": gt.id,
                    "expected_severity": gt.expected_severity.value,
                    "expected_disposition": gt.expected_disposition.value,
                    "mode": report.mode,
                },
            )
            started = time.perf_counter()
            result = await run_triage(
                incident,
                alerts,
                client=client,
                enricher=enricher,
                config=config,
                trace=trace,
            )
            elapsed = time.perf_counter() - started

            case = Case(
                gt_id=gt.id,
                gt_name=gt.name,
                expected_severity=gt.expected_severity,
                expected_disposition=gt.expected_disposition.value,
                incident_id=incident.id,
                matched_alerts=len(set(gt.alert_ids) & set(incident.alert_ids)),
                labelled_alerts=len(gt.alert_ids),
                result=result,
                seconds=elapsed,
            )
            report.cases.append(case)

            # Scores go on the same trace as the run they describe, so an
            # analyst opening a trace sees both the verdict and whether it
            # was right.
            trace.score("severity_exact", 1.0 if case.severity_exact else 0.0)
            trace.score("severity_gap", float(case.severity_gap))
            trace.score("disposition_correct", 1.0 if case.disposition_correct else 0.0)
            trace.score("false_positive", 1.0 if case.false_positive else 0.0)
            trace.score("seconds_to_triage", round(elapsed, 3))
    finally:
        tracer.flush()
        await client.aclose()

    return report


def _answered(report: EvalReport) -> str:
    """The model that actually replied, and whether the gateway fell back."""
    if not report.models_answered:
        return "nothing ran"
    parts = [f"{name} x{count}" for name, count in report.models_answered.items()]
    suffix = f"  (fallback used: {report.used_fallback})" if report.used_fallback else ""
    return ", ".join(parts) + suffix


def render(report: EvalReport) -> str:
    lines = [
        "=" * 78,
        f"TRIAGE EVAL  ({report.mode} mode, model={report.model})",
        "=" * 78,
        "",
        f"  incidents scored:       {len(report.cases)}",
        f"  severity agreement:     {report.severity_agreement:.1%}  (exact match)",
        f"  severity within one:    {report.severity_within_one:.1%}",
        f"  false-positive rate:    {report.false_positive_rate:.1%}  "
        f"(benign incident escalated)",
        f"  false-negative rate:    {report.false_negative_rate:.1%}  "
        f"(real incident closed)",
        f"  mean time to triage:    {report.mean_seconds:.3f}s   (p95 {report.p95_seconds:.3f}s)",
        f"  total cost:             ${report.total_cost:.6f}  "
        f"({report.total_tokens} tokens)"
        + ("   SIMULATED - the fake model prices its own tokens" if report.mode == "fake" else ""),
        f"  mean confidence:        {report.mean_confidence:.2f}",
        f"  verdicts uncited:       {report.uncited}",
        f"  answered by:            {_answered(report)}",
        f"  enrichment:             {report.intel}"
        f"  ({report.degraded_cases} of {len(report.cases)} incomplete)",
        "",
        "-" * 78,
        f"  {'ground truth':<14} {'expected':<9} {'produced':<9} {'decision':<13} "
        f"{'conf':<6} {'cites':<6} {'match'}",
        "-" * 78,
    ]
    for case in report.cases:
        mark = "ok" if case.severity_exact else f"{case.severity_gap:+d}"
        if case.false_positive:
            mark = "FALSE POSITIVE"
        elif case.false_negative:
            mark = "FALSE NEGATIVE"
        lines.append(
            f"  {case.gt_id:<14} {case.expected_severity.value:<9} "
            f"{case.result.severity.value:<9} {case.result.decision.value:<13} "
            f"{case.result.confidence:<6.2f} {len(case.result.evidence):<6} {mark}"
        )
    lines.append("-" * 78)

    penalised = [c for c in report.cases if c.result.confidence_penalty]
    if penalised:
        lines.append("")
        lines.append("  enrichment incomplete:")
        for case in penalised:
            lines.append(
                f"    {case.gt_id}: model said {case.result.model_confidence:.2f}, "
                f"penalty {case.result.confidence_penalty:.2f}, "
                f"recorded {case.result.confidence:.2f} "
                f"({', '.join(case.result.failed_sources) or 'unknown'})"
            )

    if report.unmatched_incidents:
        lines.append("")
        lines.append(
            f"  NOT PRODUCED by correlation: {', '.join(report.unmatched_incidents)}"
        )
    if report.unlabelled:
        lines.append(
            f"  produced but unlabelled: {', '.join(report.unlabelled)}"
        )

    lines.append("")
    lines.append(f"  RESULT: {'PASS' if report.passed else 'FAIL'}")
    lines.append("")
    return "\n".join(lines)


def markdown(report: EvalReport) -> str:
    """The report a reader opens, rather than the one a dashboard parses."""
    d = report.to_dict()
    pct = lambda v: f"{v:.1%}"  # noqa: E731 - local formatting shorthand
    lines = [
        f"# Triage eval - {report.mode} mode",
        "",
        f"Run at {report.generated_at}.",
        "",
        "| | |",
        "|---|---|",
        f"| mode | {report.mode} |",
        f"| model requested | `{report.model}` |",
        f"| model that answered | {_answered(report)} |",
        f"| enrichment | {report.intel} "
        f"({report.degraded_cases} of {len(report.cases)} incomplete) |",
        f"| incidents scored | {len(report.cases)} |",
        f"| severity agreement | {pct(report.severity_agreement)} (exact) |",
        f"| severity within one rank | {pct(report.severity_within_one)} |",
        f"| false-positive rate | {pct(report.false_positive_rate)} |",
        f"| false-negative rate | {pct(report.false_negative_rate)} |",
        f"| mean time to triage | {report.mean_seconds:.3f}s (p95 {report.p95_seconds:.3f}s) |",
        f"| cost | ${report.total_cost:.6f} over {report.total_tokens} tokens"
        + (" **(simulated)**" if d["cost_is_simulated"] else "")
        + " |",
        f"| verdicts without citations | {report.uncited} |",
        f"| result | {"PASS" if report.passed else "FAIL"} |",
        "",
        "## Per incident",
        "",
        "| ground truth | expected | produced | decision | confidence | citations | match |",
        "|---|---|---|---|---|---|---|",
    ]
    for case in report.cases:
        mark = "exact" if case.severity_exact else f"{case.severity_gap:+d}"
        if case.false_positive:
            mark = "**FALSE POSITIVE**"
        elif case.false_negative:
            mark = "**FALSE NEGATIVE**"
        lines.append(
            f"| {case.gt_id} | {case.expected_severity.value} | "
            f"{case.result.severity.value} | {case.result.decision.value} | "
            f"{case.result.confidence:.2f} | {len(case.result.evidence)} | {mark} |"
        )
    lines += [
        "",
        "## What these numbers are not",
        "",
        "The dataset is synthetic: about fifty generated alerts, labelled by",
        "hand by the people who generated them. Agreement measured against",
        "labels written alongside the data is not field accuracy, and three or",
        "four scored incidents is not a sample anyone should draw a rate from.",
        "Read these as a regression check - the thing that tells you a change",
        "broke triage - and not as evidence the system works on real traffic.",
        "",
    ]
    if d["cost_is_simulated"]:
        lines += [
            "Cost in fake mode is the stub pricing its own invented tokens. It",
            "exercises the accounting path; no money was spent.",
            "",
        ]
    return "\n".join(lines)


def save_report(report: EvalReport, directory: Path) -> tuple[Path, Path]:
    """Write the machine report and the readable one, side by side.

    The filename carries the mode and the time, so a live run never quietly
    overwrites a fake one and the dashboard's "latest" is unambiguous.
    """
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(tz=UTC).strftime("%Y%m%d-%H%M%S")
    stem = f"{report.mode}-{stamp}"
    json_path = directory / f"{stem}.json"
    md_path = directory / f"{stem}.md"
    json_path.write_text(
        json.dumps(report.to_dict(), indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    md_path.write_text(markdown(report), encoding="utf-8")
    return json_path, md_path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--alerts", default=str(DEFAULT_ALERTS))
    parser.add_argument("--ground-truth", default=str(DEFAULT_GROUND_TRUTH))
    parser.add_argument(
        "--live",
        action="store_true",
        help="use the LiteLLM gateway; needs provider keys and costs money",
    )
    parser.add_argument("--model", help="logical model name")
    parser.add_argument("--no-enrich", action="store_true")
    parser.add_argument("--no-trace", action="store_true")
    parser.add_argument(
        "--degrade-intel",
        action="store_true",
        help="force every intel source to fail, to exercise the confidence penalty",
    )
    parser.add_argument("--json", action="store_true", help="machine-readable report")
    parser.add_argument(
        "--save",
        nargs="?",
        const=str(REPO_ROOT / "docs" / "evals"),
        help="write the report (JSON and Markdown) to this directory",
    )
    parser.add_argument("--quiet", action="store_true", help="suppress triage logging")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    configure_logging(level="WARNING" if (args.quiet or args.json) else "INFO")
    report = asyncio.run(evaluate(args))
    if args.json:
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
    else:
        print(render(report))
    if args.save:
        json_path, md_path = save_report(report, Path(args.save))
        if not args.json:
            print(f"  saved: {json_path}")
            print(f"         {md_path}")
            print()
    return 0 if report.passed else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
