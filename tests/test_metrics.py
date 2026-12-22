"""The dashboard numbers.

The thing these tests are really guarding is that no figure on the dashboard
is a constant. Each one is computed here from records built in the test, and
each test changes the records and checks the number moves with them.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest

from triage.api.metrics import (
    build_metrics,
    cost_summary,
    current_results,
    decision_summary,
    enrichment_summary,
    gate_summary,
    latency_summary,
    latest_eval,
    model_summary,
    percentile,
    rate_summary,
)
from triage.assess.models import Decision, TriageResult
from triage.audit.models import AuditEntry, EventKind
from triage.schemas.alert import Severity
from triage.store.base import HourBucket

NOW = datetime(2026, 3, 14, 9, 0, tzinfo=UTC)


def result(
    incident_id: str = "INC-1",
    *,
    decision: Decision = Decision.NEEDS_ACTION,
    severity: Severity = Severity.HIGH,
    latency_ms: float = 1000.0,
    cost_usd: float = 0.001,
    enrichment_complete: bool = True,
    failed_sources: list[str] | None = None,
    confidence_penalty: float = 0.0,
    model_used: str = "claude-sonnet-5-5",
    used_fallback: bool = False,
    attempts: int = 1,
    prompt_tokens: int = 100,
    completion_tokens: int = 50,
) -> TriageResult:
    return TriageResult(
        incident_id=incident_id,
        decision=decision,
        severity=severity,
        confidence=0.9,
        model_confidence=0.9,
        confidence_penalty=confidence_penalty,
        rationale="because",
        enrichment_complete=enrichment_complete,
        failed_sources=failed_sources or [],
        model_requested="triage-primary",
        model_used=model_used,
        used_fallback=used_fallback,
        attempts=attempts,
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        cost_usd=cost_usd,
        latency_ms=latency_ms,
        input_digest="d",
    )


def entry(kind: EventKind, seq: int = 1) -> AuditEntry:
    return AuditEntry(
        seq=seq,
        ts=NOW,
        actor="service:test",
        kind=kind,
        incident_id="INC-1",
        payload={},
        payload_hash="2" * 64,
        prev_hash="0" * 64,
        hash="1" * 64,
    )


class TestPercentile:
    def test_a_single_sample_is_its_own_percentile(self) -> None:
        assert percentile([42.0], 0.95) == 42.0

    def test_it_does_not_interpolate(self) -> None:
        """p95 of ten samples is a value one of them actually had.

        An interpolated p95 over a handful of incidents is a latency no
        incident experienced, which is not what a dashboard should claim.
        """
        values = [float(n) for n in range(1, 11)]
        assert percentile(values, 0.95) in values

    def test_it_is_order_independent(self) -> None:
        assert percentile([9.0, 1.0, 5.0], 0.5) == percentile([1.0, 5.0, 9.0], 0.5)

    def test_nothing_measured_is_zero(self) -> None:
        assert percentile([], 0.95) == 0.0


class TestLatency:
    def test_it_reports_the_shape_not_just_the_mean(self) -> None:
        summary = latency_summary([result(latency_ms=float(n)) for n in (100, 200, 9000)])
        assert summary["samples"] == 3
        assert summary["p50_ms"] == 200.0
        assert summary["max_ms"] == 9000.0

    def test_unmeasured_results_are_excluded_not_counted_as_zero(self) -> None:
        """A result with no latency recorded is missing data, not a fast one."""
        summary = latency_summary([result(latency_ms=0.0), result(latency_ms=500.0)])
        assert summary["samples"] == 1
        assert summary["p50_ms"] == 500.0

    def test_no_samples_says_none_rather_than_zero(self) -> None:
        summary = latency_summary([])
        assert summary["samples"] == 0
        assert summary["p95_ms"] is None


class TestAlertRate:
    def test_the_rate_divides_by_the_span_including_quiet_hours(self) -> None:
        """Twelve alerts over three hours is four an hour, even if one hour was quiet."""
        buckets = [
            HourBucket(hour=NOW, alerts=8),
            HourBucket(hour=NOW + timedelta(hours=2), alerts=4),
        ]
        summary = rate_summary(buckets)
        assert summary["total"] == 12
        assert summary["span_hours"] == 3
        assert summary["mean_per_hour"] == 4.0

    def test_it_names_the_peak_hour(self) -> None:
        buckets = [
            HourBucket(hour=NOW, alerts=3),
            HourBucket(hour=NOW + timedelta(hours=1), alerts=21),
        ]
        summary = rate_summary(buckets)
        assert summary["peak_per_hour"] == 21
        assert summary["peak_hour"] == (NOW + timedelta(hours=1)).isoformat()

    def test_an_empty_store_reports_none_not_zero_per_hour(self) -> None:
        summary = rate_summary([])
        assert summary["total"] == 0
        assert summary["mean_per_hour"] is None


class TestDecisions:
    def test_shares_are_over_triaged_incidents(self) -> None:
        summary = decision_summary(
            [
                result("INC-1", decision=Decision.AUTO_CLOSE),
                result("INC-2", decision=Decision.AUTO_CLOSE),
                result("INC-3", decision=Decision.NEEDS_ACTION),
                result("INC-4", decision=Decision.NEEDS_HUMAN),
            ]
        )
        assert summary["triaged"] == 4
        assert summary["auto_closed_share"] == 0.5
        assert summary["needs_human"] == 1

    def test_nothing_triaged_has_no_share(self) -> None:
        """Zero would read as 'nothing is being auto-closed', which is a claim."""
        assert decision_summary([])["auto_closed_share"] is None


class TestEnrichment:
    def test_the_degraded_share_counts_incomplete_enrichment(self) -> None:
        summary = enrichment_summary(
            [
                result("INC-1"),
                result(
                    "INC-2",
                    enrichment_complete=False,
                    failed_sources=["virustotal"],
                    confidence_penalty=0.2,
                ),
            ]
        )
        assert summary["degraded"] == 1
        assert summary["degraded_share"] == 0.5
        assert summary["failed_sources"] == {"virustotal": 1}
        assert summary["mean_confidence_penalty"] == 0.2

    def test_it_names_every_source_that_went_down(self) -> None:
        summary = enrichment_summary(
            [
                result(
                    "INC-1",
                    enrichment_complete=False,
                    failed_sources=["virustotal", "abuseipdb"],
                ),
                result("INC-2", enrichment_complete=False, failed_sources=["virustotal"]),
            ]
        )
        assert summary["failed_sources"] == {"abuseipdb": 1, "virustotal": 2}


class TestCost:
    def test_per_incident_and_per_triaged_incident_differ(self) -> None:
        """One is what a verdict costs; the other is what the backlog would cost."""
        summary = cost_summary([result(cost_usd=0.004)], incidents=4)
        assert summary["total_usd"] == 0.004
        assert summary["per_triaged_incident_usd"] == 0.004
        assert summary["per_incident_usd"] == 0.001

    def test_no_incidents_means_no_division(self) -> None:
        summary = cost_summary([], incidents=0)
        assert summary["per_incident_usd"] is None


class TestModels:
    def test_it_reports_which_model_answered(self) -> None:
        summary = model_summary(
            [
                result(model_used="gpt-5.1"),
                result(model_used="gpt-5.1"),
                result(model_used="claude-sonnet-5-5", used_fallback=True),
            ]
        )
        assert summary["answered_by"] == {"claude-sonnet-5-5": 1, "gpt-5.1": 2}
        assert summary["used_fallback"] == 1

    def test_retries_are_visible(self) -> None:
        assert model_summary([result(attempts=2)])["retried"] == 1


class TestGate:
    def test_refusals_are_counted(self) -> None:
        counts = gate_summary(
            [
                entry(EventKind.EXECUTION_REFUSED),
                entry(EventKind.EXECUTION_REFUSED),
                entry(EventKind.APPROVAL_GRANTED),
                entry(EventKind.EXECUTION_COMPLETED),
                entry(EventKind.TRIAGE_COMPLETED),
            ]
        )
        assert counts["executions_refused"] == 2
        assert counts["approvals_granted"] == 1
        assert counts["executions_run"] == 1
        assert counts["triage_recorded"] == 1

    def test_a_failed_execution_still_counts_as_run(self) -> None:
        """It touched the sandbox. Only a refusal means nothing happened."""
        assert gate_summary([entry(EventKind.EXECUTION_FAILED)])["executions_run"] == 1


class TestLatestEval:
    def test_no_directory_is_not_an_error(self, tmp_path) -> None:
        assert latest_eval(tmp_path / "nope") is None

    def test_it_reads_the_newest_report(self, tmp_path) -> None:
        old = tmp_path / "a.json"
        new = tmp_path / "b.json"
        old.write_text(
            json.dumps({"severity_agreement": 0.1, "mode": "fake", "model": "old"}),
            encoding="utf-8",
        )
        new.write_text(
            json.dumps(
                {
                    "severity_agreement": 0.75,
                    "false_positive_rate": 0.0,
                    "mode": "live",
                    "model": "triage-primary",
                    "incidents_scored": 4,
                    "passed": True,
                }
            ),
            encoding="utf-8",
        )
        import os

        os.utime(old, (1_600_000_000, 1_600_000_000))

        headline = latest_eval(tmp_path)
        assert headline is not None
        assert headline.severity_agreement == 0.75
        assert headline.model == "triage-primary"
        assert headline.passed is True

    def test_a_broken_report_is_skipped_not_fatal(self, tmp_path) -> None:
        (tmp_path / "broken.json").write_text("{ not json", encoding="utf-8")
        assert latest_eval(tmp_path) is None

    def test_a_report_that_is_not_an_eval_is_ignored(self, tmp_path) -> None:
        (tmp_path / "other.json").write_text('{"hello": "world"}', encoding="utf-8")
        assert latest_eval(tmp_path) is None

    def test_the_headline_says_the_dataset_is_synthetic(self, tmp_path) -> None:
        """A number quoted without that caveat is a claim about the field."""
        (tmp_path / "r.json").write_text(
            json.dumps({"severity_agreement": 1.0, "mode": "fake", "model": "fake"}),
            encoding="utf-8",
        )
        headline = latest_eval(tmp_path)
        assert headline is not None
        assert "synthetic" in headline.to_dict()["dataset"]


class TestBuildMetrics:
    @pytest.fixture
    def payload(self) -> dict:
        return build_metrics(
            results=[
                result("INC-1", decision=Decision.AUTO_CLOSE, latency_ms=800.0),
                result("INC-2", latency_ms=2400.0, enrichment_complete=False,
                       failed_sources=["virustotal"], confidence_penalty=0.15),
            ],
            incident_count=5,
            severity_counts={"high": 2},
            buckets=[HourBucket(hour=NOW, alerts=30)],
            buckets_unavailable=None,
            audit_entries=[entry(EventKind.EXECUTION_REFUSED)],
            audit_count=12,
            audit_intact=True,
            sandbox={"blocked_ips": []},
            evaluation=None,
            generated_at=NOW,
        )

    def test_the_old_flat_keys_are_still_there(self, payload) -> None:
        """Other callers read them. A dashboard is not a reason to break them."""
        assert payload["incidents"] == 5
        assert payload["triaged"] == 2
        assert payload["audit_intact"] is True
        assert payload["executions_refused"] == 1

    def test_every_headline_the_brief_asks_for_is_present(self, payload) -> None:
        assert payload["alerts"]["total"] == 30
        assert payload["decisions"]["auto_closed_share"] == 0.5
        assert payload["latency"]["p95_ms"] == 2400.0
        assert payload["cost"]["per_incident_usd"] is not None
        assert payload["enrichment"]["degraded_share"] == 0.5

    def test_a_missing_eval_says_so_rather_than_showing_zeroes(self, payload) -> None:
        assert payload["evaluation"] is None
        assert "No eval report" in payload["notes"]["evaluation"]

    def test_an_unreachable_alert_store_is_reported_not_zeroed(self) -> None:
        payload = build_metrics(
            results=[],
            incident_count=0,
            severity_counts={},
            buckets=None,
            buckets_unavailable="the alert store did not answer: ConnectionError",
            audit_entries=[],
            audit_count=0,
            audit_intact=True,
            sandbox={},
            evaluation=None,
        )
        assert "unavailable" in payload["alerts"]
        assert "ConnectionError" in payload["alerts"]["unavailable"]
        assert "total" not in payload["alerts"]

    def test_it_says_which_clock_the_rate_is_on(self, payload) -> None:
        """Otherwise the number silently depends on the replay speed."""
        assert "own timestamp" in payload["notes"]["alerts_clock"]


class TestNamingTheModelThatAnswered:
    """LiteLLM echoes the alias; the provider model comes from a header.

    A dashboard that only shows the alias cannot answer "which model produced
    this verdict?", which is the question anyone auditing a bad call asks.
    See DECISIONS D87.
    """

    def test_the_provider_model_is_named_beside_the_alias(self) -> None:
        summary = model_summary(
            [
                TriageResult(
                    incident_id="INC-1",
                    decision=Decision.NEEDS_ACTION,
                    severity=Severity.HIGH,
                    confidence=0.9,
                    model_confidence=0.9,
                    model_requested="triage-primary",
                    model_used="triage-primary",
                    provider_model="openai/gpt-4.1",
                    input_digest="d",
                )
            ]
        )
        assert summary["answered_by"] == {"triage-primary (openai/gpt-4.1)": 1}

    def test_an_unknown_provider_leaves_the_alias_alone(self) -> None:
        """The fake model reports no provider, and inventing one would lie."""
        summary = model_summary([result(model_used="fake/triage-primary")])
        assert summary["answered_by"] == {"fake/triage-primary": 1}


class TestTheLatencyFigureSaysWhatItCovers:
    """p95 of 1ms is true of the fake model and misleading on its own.

    `latency_ms` is the graph's own work - enrichment plus the model call -
    so against the deterministic fake model it is near zero. A dashboard that
    prints "p95 triage latency: 0.0s" without saying so is overclaiming, and
    the brief forbids presenting synthetic results as real performance.
    """

    @staticmethod
    def _notes() -> dict:
        return build_metrics(
            results=[],
            incident_count=0,
            severity_counts={},
            buckets=[],
            buckets_unavailable=None,
            audit_entries=[],
            audit_count=0,
            audit_intact=True,
            sandbox={},
            evaluation=None,
            generated_at=NOW,
        )["notes"]

    def test_the_note_is_always_present(self) -> None:
        assert "latency" in self._notes()

    def test_it_names_what_is_measured_and_what_is_not(self) -> None:
        note = self._notes()["latency"]
        assert "enrichment plus the model call" in note
        assert "not wall clock" in note
        assert "fake model" in note


class TestOnlyTheStandingVerdictCounts:
    """A re-triage writes a new row; it must not count twice.

    `triage_results` is keyed on (incident_id, input_digest), so breaking a
    source for the failure demo and then restoring it leaves two rows for
    that incident. Both belong in the record. Only one of them is what the
    incident's state is now, and the shares on the dashboard are shares of
    incidents.

    Both repositories return results newest-written first, which is the
    contract this relies on (D85).
    """

    def test_the_newest_row_per_incident_wins(self) -> None:
        standing = current_results(
            [
                result("INC-1", decision=Decision.NEEDS_ACTION),
                result("INC-1", decision=Decision.NEEDS_HUMAN),
                result("INC-2", decision=Decision.AUTO_CLOSE, severity=Severity.LOW),
            ]
        )
        assert [r.incident_id for r in standing] == ["INC-1", "INC-2"]
        assert standing[0].decision is Decision.NEEDS_ACTION

    def test_order_is_preserved(self) -> None:
        standing = current_results([result("INC-2"), result("INC-1"), result("INC-2")])
        assert [r.incident_id for r in standing] == ["INC-2", "INC-1"]

    def test_nothing_in_nothing_out(self) -> None:
        assert current_results([]) == []

    def test_a_restored_incident_is_no_longer_degraded(self) -> None:
        """The exact shape the intel failure demo leaves behind."""
        rows = [
            result("INC-A"),  # the restore, written last
            result(
                "INC-A",
                enrichment_complete=False,
                failed_sources=["virustotal", "abuseipdb"],
                confidence_penalty=0.333,
            ),
            result("INC-B"),
        ]
        summary = enrichment_summary(rows)
        assert summary["degraded"] == 0
        assert summary["degraded_share"] == 0.0
        assert summary["failed_sources"] == {}
        assert summary["mean_confidence_penalty"] is None

    def test_a_still_broken_incident_is_still_degraded(self) -> None:
        rows = [
            result(
                "INC-A",
                enrichment_complete=False,
                failed_sources=["virustotal"],
                confidence_penalty=0.333,
            ),
            result("INC-A"),  # the healthy verdict it superseded
            result("INC-B"),
        ]
        summary = enrichment_summary(rows)
        assert summary["degraded"] == 1
        assert summary["degraded_share"] == 0.5
        assert summary["failed_sources"] == {"virustotal": 1}

    def test_decision_shares_count_each_incident_once(self) -> None:
        rows = [
            result("INC-A", decision=Decision.NEEDS_ACTION),
            result("INC-A", decision=Decision.NEEDS_HUMAN),
            result("INC-B", decision=Decision.AUTO_CLOSE, severity=Severity.LOW),
        ]
        summary = decision_summary(rows)
        assert summary["triaged"] == 2
        assert summary["auto_closed_share"] == 0.5
        assert summary["needs_human"] == 0

    def test_cost_still_counts_every_call(self) -> None:
        """The money was really spent, twice, and the bill says so."""
        rows = [
            result("INC-A", cost_usd=0.002),
            result("INC-A", cost_usd=0.003),
        ]
        assert cost_summary(rows, incidents=1)["total_usd"] == 0.005

    def test_the_gateway_tally_still_counts_every_call(self) -> None:
        rows = [
            result("INC-A", model_used="gpt-4.1"),
            result("INC-A", model_used="gpt-4.1"),
        ]
        assert model_summary(rows)["answered_by"] == {"gpt-4.1": 2}
