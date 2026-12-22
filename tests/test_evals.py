"""The eval harness, run against the labelled dataset.

This is the test that would catch triage quietly getting worse. It runs the
real graph over the real dataset with the deterministic fake, so it needs no
API key and no network, and it asserts the invariants rather than a score:
the benign cluster is not escalated, no real incident is closed, and no
verdict ships without citations.

Severity agreement is reported but not pinned at 100%. Pinning a judgement in
CI turns the eval into a change detector for the fake.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "evals"))

from run import (  # noqa: E402
    Case,
    EvalReport,
    build_parser,
    evaluate,
    load_alerts,
    main,
    match_incidents,
    render,
)

from triage.assess.models import Decision  # noqa: E402
from triage.correlate.engine import assemble_incidents  # noqa: E402
from triage.correlate.entities import CorrelationPolicy  # noqa: E402
from triage.correlate.partition import partition  # noqa: E402
from triage.schemas.ground_truth import GroundTruth  # noqa: E402

ALERTS_PATH = REPO_ROOT / "data" / "alerts.ndjson"
GROUND_TRUTH_PATH = REPO_ROOT / "data" / "ground_truth.json"


@pytest.fixture(scope="module")
def report() -> EvalReport:
    args = build_parser().parse_args(["--no-enrich", "--no-trace", "--quiet"])
    import asyncio

    return asyncio.run(evaluate(args))


class TestGroundTruthLabels:
    def test_every_labelled_incident_has_a_severity(self) -> None:
        truth = GroundTruth.model_validate_json(
            GROUND_TRUTH_PATH.read_text(encoding="utf-8")
        )
        for incident in truth.incidents:
            assert incident.expected_severity is not None

    def test_every_labelled_incident_has_a_disposition(self) -> None:
        truth = GroundTruth.model_validate_json(
            GROUND_TRUTH_PATH.read_text(encoding="utf-8")
        )
        for incident in truth.incidents:
            assert incident.expected_disposition is not None

    def test_there_is_exactly_one_benign_cluster(self) -> None:
        # The false-positive rate is only measurable because one labelled
        # incident is supposed to be closed.
        truth = GroundTruth.model_validate_json(
            GROUND_TRUTH_PATH.read_text(encoding="utf-8")
        )
        benign = [
            i for i in truth.incidents if i.expected_disposition.value == "auto_close"
        ]
        assert len(benign) == 1


class TestMatching:
    def test_each_labelled_incident_matches_a_produced_one(self) -> None:
        alerts = load_alerts(ALERTS_PATH)
        truth = GroundTruth.model_validate_json(
            GROUND_TRUTH_PATH.read_text(encoding="utf-8")
        )
        incidents = assemble_incidents(alerts, partition(alerts, CorrelationPolicy()))
        matched, unmatched = match_incidents(incidents, truth)
        assert unmatched == []
        assert len(matched) == len(truth.incidents)

    def test_a_produced_incident_is_claimed_at_most_once(self) -> None:
        alerts = load_alerts(ALERTS_PATH)
        truth = GroundTruth.model_validate_json(
            GROUND_TRUTH_PATH.read_text(encoding="utf-8")
        )
        incidents = assemble_incidents(alerts, partition(alerts, CorrelationPolicy()))
        matched, _ = match_incidents(incidents, truth)
        claimed = [inc.id for inc in matched.values()]
        assert len(claimed) == len(set(claimed))


class TestTheEvalOnTheDataset:
    def test_all_three_labelled_incidents_are_scored(self, report: EvalReport) -> None:
        assert len(report.cases) == 3

    def test_no_benign_incident_is_escalated(self, report: EvalReport) -> None:
        assert report.false_positive_rate == 0.0

    def test_no_real_incident_is_closed(self, report: EvalReport) -> None:
        # The expensive failure. An escalation an analyst dismisses costs
        # minutes; a closed intrusion costs the engagement.
        assert report.false_negative_rate == 0.0

    def test_every_verdict_carries_citations(self, report: EvalReport) -> None:
        assert report.uncited == 0
        for case in report.cases:
            assert case.result.evidence

    def test_every_citation_resolves_to_a_real_alert(self, report: EvalReport) -> None:
        alerts = {a.id for a in load_alerts(ALERTS_PATH)}
        for case in report.cases:
            for item in case.result.evidence:
                if item.kind.value == "alert":
                    assert item.ref in alerts

    def test_the_benign_cluster_is_auto_closed(self, report: EvalReport) -> None:
        benign = [c for c in report.cases if not c.should_escalate]
        assert len(benign) == 1
        assert benign[0].result.decision is Decision.AUTO_CLOSE
        assert benign[0].result.reason

    def test_the_critical_incident_is_never_auto_closed(self, report: EvalReport) -> None:
        for case in report.cases:
            if case.expected_severity.value in {"high", "critical"}:
                assert case.result.decision is not Decision.AUTO_CLOSE

    def test_severity_agreement_is_reported(self, report: EvalReport) -> None:
        assert 0.0 <= report.severity_agreement <= 1.0
        assert report.severity_within_one >= report.severity_agreement

    def test_the_run_passes_its_own_bar(self, report: EvalReport) -> None:
        assert report.passed is True

    def test_timing_and_cost_are_measured(self, report: EvalReport) -> None:
        assert report.mean_seconds > 0
        assert report.total_tokens > 0

    def test_the_fake_mode_is_labelled_as_such(self, report: EvalReport) -> None:
        # A report that does not say which mode produced it invites a fake
        # number being read as a live one.
        assert report.mode == "fake"
        assert "fake mode" in render(report)


class TestDeterminism:
    def test_two_fake_runs_agree(self) -> None:
        import asyncio

        args = build_parser().parse_args(["--no-enrich", "--no-trace", "--quiet"])
        first = asyncio.run(evaluate(args))
        second = asyncio.run(evaluate(args))
        assert [c.result.severity for c in first.cases] == [
            c.result.severity for c in second.cases
        ]
        assert first.total_cost == second.total_cost


class TestDegradedIntel:
    def test_forcing_intel_down_lowers_confidence(self) -> None:
        import asyncio

        args = build_parser().parse_args(
            ["--degrade-intel", "--no-trace", "--quiet"]
        )
        degraded = asyncio.run(evaluate(args))
        penalised = [c for c in degraded.cases if c.result.confidence_penalty > 0]
        assert penalised, "no incident was penalised by degraded intel"
        for case in penalised:
            assert case.result.confidence < case.result.model_confidence
            assert case.result.enrichment_complete is False

    def test_degraded_intel_still_does_not_escalate_the_benign_cluster(self) -> None:
        import asyncio

        args = build_parser().parse_args(["--degrade-intel", "--no-trace", "--quiet"])
        degraded = asyncio.run(evaluate(args))
        assert degraded.false_positive_rate == 0.0


class TestReportShape:
    def test_the_json_report_is_serialisable(self, report: EvalReport) -> None:
        payload = json.loads(json.dumps(report.to_dict()))
        assert payload["incidents_scored"] == 3
        assert "severity_agreement" in payload
        assert "false_positive_rate" in payload
        assert "mean_seconds_to_triage" in payload
        assert "total_cost_usd" in payload

    def test_the_rendered_report_names_the_four_required_metrics(
        self, report: EvalReport
    ) -> None:
        text = render(report)
        assert "severity agreement" in text
        assert "false-positive rate" in text
        assert "mean time to triage" in text
        assert "total cost" in text

    def test_an_empty_report_does_not_pass(self) -> None:
        # A run that scored nothing must not report success.
        assert EvalReport(mode="fake", model="m").passed is False

    def test_an_unmatched_incident_fails_the_run(self) -> None:
        empty = EvalReport(mode="fake", model="m", unmatched_incidents=["GT-INC-001"])
        assert empty.passed is False

    def test_the_exit_code_is_zero_on_a_passing_run(self) -> None:
        assert main(["--no-enrich", "--no-trace", "--quiet", "--json"]) == 0


class TestSeverityGapDirection:
    def test_an_under_call_is_negative(self) -> None:
        from triage.assess.models import TriageResult
        from triage.schemas.alert import Severity

        case = Case(
            gt_id="GT",
            gt_name="n",
            expected_severity=Severity.CRITICAL,
            expected_disposition="escalate",
            incident_id="INC-1",
            matched_alerts=1,
            labelled_alerts=1,
            result=TriageResult(
                incident_id="INC-1",
                decision=Decision.NEEDS_ACTION,
                severity=Severity.LOW,
                confidence=0.9,
                model_confidence=0.9,
            ),
            seconds=0.1,
        )
        assert case.severity_gap < 0
        assert case.severity_exact is False

    def test_a_closed_real_incident_is_a_false_negative(self) -> None:
        from triage.assess.models import TriageResult
        from triage.schemas.alert import Severity

        case = Case(
            gt_id="GT",
            gt_name="n",
            expected_severity=Severity.CRITICAL,
            expected_disposition="escalate",
            incident_id="INC-1",
            matched_alerts=1,
            labelled_alerts=1,
            result=TriageResult(
                incident_id="INC-1",
                decision=Decision.AUTO_CLOSE,
                severity=Severity.LOW,
                confidence=0.9,
                model_confidence=0.9,
                reason="r",
            ),
            seconds=0.1,
        )
        assert case.false_negative is True
        assert case.false_positive is False

    def test_an_escalated_benign_incident_is_a_false_positive(self) -> None:
        from triage.assess.models import TriageResult
        from triage.schemas.alert import Severity

        case = Case(
            gt_id="GT",
            gt_name="n",
            expected_severity=Severity.LOW,
            expected_disposition="auto_close",
            incident_id="INC-1",
            matched_alerts=1,
            labelled_alerts=1,
            result=TriageResult(
                incident_id="INC-1",
                decision=Decision.NEEDS_HUMAN,
                severity=Severity.LOW,
                confidence=0.4,
                model_confidence=0.9,
            ),
            seconds=0.1,
        )
        assert case.false_positive is True
        assert case.false_negative is False
