"""The triage graph: every path through it, especially the failing ones.

The promise this file holds the graph to is that there is no input - no model
output, no dead gateway, no broken intel source - that produces anything other
than a ``TriageResult``. An exception escaping would leave an incident
silently untriaged, which is worse than a wrong verdict: a wrong verdict is
visible in a queue, a crash an hour ago is not.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest

from triage.assess.enrich import EnrichmentOutcome, NullEnricher
from triage.assess.graph import (
    MAX_ATTEMPTS,
    TriageConfig,
    extract_json,
    node_decide,
    node_load,
    node_validate,
    render_result,
    run_triage,
    should_retry,
)
from triage.assess.models import Decision, TriageFailure
from triage.correlate.engine import assemble_incidents
from triage.correlate.entities import CorrelationPolicy
from triage.correlate.models import Incident
from triage.correlate.partition import partition
from triage.intel.models import (
    Enrichment,
    EnrichmentBundle,
    EnrichmentTarget,
    FailureKind,
    SourceFailure,
    TargetType,
    Verdict,
)
from triage.llm.fake import DeadLLM, HeuristicLLM, ScriptedLLM
from triage.llm.gateway import GatewayUnavailable
from triage.schemas.alert import Alert, Severity

BASE = datetime(2026, 3, 14, 9, 0, 0, tzinfo=UTC)
NO_ENRICH = TriageConfig(enrich=False)


def alert(alert_id: str, offset: float = 0.0, **fields: object) -> Alert:
    payload: dict[str, object] = {
        "id": alert_id,
        "ts": BASE + timedelta(seconds=offset),
        "source": "sysmon",
        "rule": "Office application spawning a shell",
        "severity": Severity.HIGH,
        "host": "ws-fin-07",
    }
    payload.update(fields)
    return Alert(**payload)  # type: ignore[arg-type]


def make_incident(alerts: list[Alert]) -> Incident:
    return assemble_incidents(alerts, partition(alerts, CorrelationPolicy()))[0]


ALERTS = [alert("sysmon-1"), alert("sysmon-2", 30.0), alert("sysmon-3", 60.0)]
INCIDENT = make_incident(ALERTS)


def reply(
    *,
    severity: str = "high",
    confidence: float = 0.9,
    refs: list[str] | None = None,
    kind: str = "alert",
) -> str:
    citations = refs if refs is not None else ["sysmon-1"]
    return json.dumps(
        {
            "severity": severity,
            "confidence": confidence,
            "rationale": "powershell spawned by winword, then credential access",
            "evidence": [{"kind": kind, "ref": r, "note": "supports it"} for r in citations],
        }
    )


def failing_bundle(*sources: str) -> EnrichmentBundle:
    target = EnrichmentTarget.parse(TargetType.IP, "185.220.101.47")
    return EnrichmentBundle(
        indicator=target.value,
        indicator_type=target.type,
        fetched_at=BASE,
        records=[],
        sources_ok=[],
        sources_failed=[
            SourceFailure(source=s, kind=FailureKind.TIMEOUT, detail="timed out")
            for s in sources
        ],
    )


def good_bundle(ref: str = "virustotal:ip:185.220.101.47@sha256:0123456789abcdef"):
    target = EnrichmentTarget.parse(TargetType.IP, "185.220.101.47")
    record = Enrichment(
        indicator=target.value,
        indicator_type=target.type,
        verdict=Verdict.MALICIOUS,
        score=0.95,
        source="virustotal",
        fetched_at=BASE,
        raw_ref=ref,
    )
    return EnrichmentBundle.assemble(target, [record])


class StubEnricher:
    """Returns a fixed bundle list, in order, regardless of the target."""

    def __init__(self, *bundles: EnrichmentBundle) -> None:
        self._bundles = list(bundles)
        self.calls: list[str] = []

    async def lookup(self, target: EnrichmentTarget) -> EnrichmentBundle:
        self.calls.append(target.value)
        if not self._bundles:
            return good_bundle()
        return self._bundles[min(len(self.calls) - 1, len(self._bundles) - 1)]


class ExplodingEnricher:
    async def lookup(self, target: EnrichmentTarget) -> EnrichmentBundle:
        raise RuntimeError("the intel service fell over")


# --------------------------------------------------------------------------
# JSON extraction
# --------------------------------------------------------------------------


class TestExtractJson:
    def test_a_bare_object_parses(self) -> None:
        assert extract_json('{"a": 1}') == {"a": 1}

    def test_a_code_fence_is_tolerated(self) -> None:
        # A stray ``` is a formatting slip, not a reasoning failure. Burning
        # the single retry on one helps nobody.
        assert extract_json('```json\n{"a": 1}\n```') == {"a": 1}

    def test_leading_chatter_is_tolerated(self) -> None:
        assert extract_json('Sure! Here is the result:\n{"a": 1}') == {"a": 1}

    def test_empty_text_raises(self) -> None:
        with pytest.raises(ValueError, match="empty"):
            extract_json("   ")

    def test_prose_with_no_object_raises(self) -> None:
        with pytest.raises(ValueError, match="no JSON object"):
            extract_json("I think this is probably fine, honestly.")

    def test_broken_json_raises(self) -> None:
        with pytest.raises(json.JSONDecodeError):
            extract_json('{"severity": "high",,}')


# --------------------------------------------------------------------------
# The happy path
# --------------------------------------------------------------------------


class TestTheHappyPath:
    async def test_a_good_reply_produces_a_verdict(self) -> None:
        result = await run_triage(
            INCIDENT, ALERTS, client=ScriptedLLM([reply()]), config=NO_ENRICH
        )
        assert result.severity is Severity.HIGH
        assert result.decision is Decision.NEEDS_ACTION
        assert result.failure is None
        assert result.attempts == 1

    async def test_the_citations_are_recorded(self) -> None:
        result = await run_triage(
            INCIDENT,
            ALERTS,
            client=ScriptedLLM([reply(refs=["sysmon-1", "sysmon-3"])]),
            config=NO_ENRICH,
        )
        assert [e.ref for e in result.evidence] == ["sysmon-1", "sysmon-3"]

    async def test_cost_and_tokens_are_carried_onto_the_result(self) -> None:
        result = await run_triage(
            INCIDENT, ALERTS, client=HeuristicLLM(), config=NO_ENRICH
        )
        assert result.prompt_tokens > 0
        assert result.completion_tokens > 0
        assert result.cost_usd > 0

    async def test_an_enrichment_citation_is_accepted(self) -> None:
        ref = "virustotal:ip:185.220.101.47@sha256:0123456789abcdef"
        alerts = [*ALERTS, alert("sysmon-4", 90.0, dst_ip="185.220.101.47")]
        incident = make_incident(alerts)
        result = await run_triage(
            incident,
            alerts,
            client=ScriptedLLM([reply(refs=[ref], kind="enrichment")]),
            enricher=StubEnricher(good_bundle(ref)),
        )
        assert result.failure is None
        assert [e.ref for e in result.evidence] == [ref]

    async def test_the_graph_result_renders_for_an_analyst(self) -> None:
        result = await run_triage(
            INCIDENT, ALERTS, client=ScriptedLLM([reply()]), config=NO_ENRICH
        )
        rendered = render_result(result)
        assert INCIDENT.id in rendered
        assert "sysmon-1" in rendered
        assert "evidence:" in rendered


# --------------------------------------------------------------------------
# Retry, then escalate
# --------------------------------------------------------------------------


class TestRetryThenEscalate:
    async def test_malformed_json_is_retried_once(self) -> None:
        llm = ScriptedLLM(["this is not json at all", reply()])
        result = await run_triage(INCIDENT, ALERTS, client=llm, config=NO_ENRICH)
        assert result.attempts == 2
        assert result.decision is Decision.NEEDS_ACTION
        assert result.failure is None

    async def test_malformed_json_twice_escalates(self) -> None:
        llm = ScriptedLLM(["nope", "still nope"])
        result = await run_triage(INCIDENT, ALERTS, client=llm, config=NO_ENRICH)
        assert result.decision is Decision.NEEDS_HUMAN
        assert result.failure is TriageFailure.MALFORMED_OUTPUT
        assert result.attempts == MAX_ATTEMPTS

    async def test_an_invented_citation_is_retried_once(self) -> None:
        llm = ScriptedLLM([reply(refs=["sysmon-99999"]), reply(refs=["sysmon-2"])])
        result = await run_triage(INCIDENT, ALERTS, client=llm, config=NO_ENRICH)
        assert result.attempts == 2
        assert result.failure is None
        assert [e.ref for e in result.evidence] == ["sysmon-2"]

    async def test_an_invented_citation_twice_escalates(self) -> None:
        llm = ScriptedLLM([reply(refs=["ghost-1"]), reply(refs=["ghost-2"])])
        result = await run_triage(INCIDENT, ALERTS, client=llm, config=NO_ENRICH)
        assert result.decision is Decision.NEEDS_HUMAN
        assert result.failure is TriageFailure.INVALID_CITATIONS
        assert "ghost-2" in result.reason

    async def test_empty_evidence_is_retried_then_escalates(self) -> None:
        empty = json.dumps(
            {"severity": "low", "confidence": 0.95, "rationale": "fine", "evidence": []}
        )
        llm = ScriptedLLM([empty, empty])
        result = await run_triage(INCIDENT, ALERTS, client=llm, config=NO_ENRICH)
        assert result.decision is Decision.NEEDS_HUMAN
        assert result.failure is TriageFailure.NO_EVIDENCE

    async def test_the_retry_tells_the_model_what_was_wrong(self) -> None:
        llm = ScriptedLLM([reply(refs=["sysmon-99999"]), reply()])
        await run_triage(INCIDENT, ALERTS, client=llm, config=NO_ENRICH)
        second = llm.calls[1].text
        assert "rejected by the citation validator" in second
        assert "sysmon-99999" in second

    async def test_it_never_tries_more_than_twice(self) -> None:
        llm = ScriptedLLM(["bad", "bad", reply()])
        result = await run_triage(INCIDENT, ALERTS, client=llm, config=NO_ENRICH)
        assert len(llm.calls) == MAX_ATTEMPTS
        assert result.decision is Decision.NEEDS_HUMAN

    async def test_a_schema_violation_is_retried(self) -> None:
        bad = json.dumps(
            {
                "severity": "catastrophic",
                "confidence": 0.9,
                "rationale": "r",
                "evidence": [{"kind": "alert", "ref": "sysmon-1"}],
            }
        )
        llm = ScriptedLLM([bad, reply()])
        result = await run_triage(INCIDENT, ALERTS, client=llm, config=NO_ENRICH)
        assert result.attempts == 2
        assert result.failure is None

    async def test_an_escalated_result_keeps_the_observed_severity(self) -> None:
        # Not "low by default": a model outage must not make a critical
        # incident look harmless in the queue.
        critical = [alert("sysmon-1", severity=Severity.CRITICAL), alert("sysmon-2", 30.0)]
        incident = make_incident(critical)
        result = await run_triage(
            incident, critical, client=ScriptedLLM(["junk", "junk"]), config=NO_ENRICH
        )
        assert result.severity is Severity.CRITICAL
        assert result.decision is Decision.NEEDS_HUMAN


# --------------------------------------------------------------------------
# Gateway failures
# --------------------------------------------------------------------------


class TestGatewayFailures:
    async def test_a_dead_gateway_gives_needs_human_not_a_crash(self) -> None:
        result = await run_triage(INCIDENT, ALERTS, client=DeadLLM(), config=NO_ENRICH)
        assert result.decision is Decision.NEEDS_HUMAN
        assert result.failure is TriageFailure.GATEWAY_UNAVAILABLE
        assert result.confidence == 0.0

    async def test_a_dead_gateway_is_not_retried(self) -> None:
        # A second call to an endpoint that just refused is a slower failure.
        llm = DeadLLM()
        await run_triage(INCIDENT, ALERTS, client=llm, config=NO_ENRICH)
        assert len(llm.calls) == 1

    async def test_the_reason_says_the_gateway_was_unavailable(self) -> None:
        result = await run_triage(INCIDENT, ALERTS, client=DeadLLM(), config=NO_ENRICH)
        assert "gateway unavailable" in result.reason

    async def test_a_gateway_that_recovers_is_not_the_graphs_problem(self) -> None:
        llm = ScriptedLLM([GatewayUnavailable("down"), reply()])
        result = await run_triage(INCIDENT, ALERTS, client=llm, config=NO_ENRICH)
        assert result.decision is Decision.NEEDS_HUMAN
        assert len(llm.calls) == 1

    async def test_fallback_use_is_recorded_on_the_result(self) -> None:
        import httpx

        from triage.llm.gateway import LiteLLMGateway

        def handler(request: httpx.Request) -> httpx.Response:
            model = json.loads(request.content)["model"]
            if model == "triage-primary":
                return httpx.Response(503, json={"error": "down"})
            return httpx.Response(
                200,
                json={
                    "model": "triage-fallback",
                    "choices": [{"message": {"content": reply()}}],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 5},
                },
            )

        gateway = LiteLLMGateway(
            "http://gw", client=httpx.AsyncClient(transport=httpx.MockTransport(handler))
        )
        result = await run_triage(INCIDENT, ALERTS, client=gateway, config=NO_ENRICH)

        assert result.used_fallback is True
        assert result.model_used == "triage-fallback"
        assert result.failure is None


# --------------------------------------------------------------------------
# Enrichment failures and the confidence penalty
# --------------------------------------------------------------------------


class TestEnrichmentFailures:
    async def test_a_failed_source_lowers_confidence(self) -> None:
        alerts = [*ALERTS, alert("sysmon-4", 90.0, dst_ip="185.220.101.47")]
        incident = make_incident(alerts)
        result = await run_triage(
            incident,
            alerts,
            client=ScriptedLLM([reply(confidence=0.9)]),
            enricher=StubEnricher(failing_bundle("abuseipdb")),
        )
        assert result.model_confidence == pytest.approx(0.9)
        assert result.confidence < result.model_confidence
        assert result.confidence_penalty > 0

    async def test_every_source_down_costs_half(self) -> None:
        alerts = [*ALERTS, alert("sysmon-4", 90.0, dst_ip="185.220.101.47")]
        incident = make_incident(alerts)
        result = await run_triage(
            incident,
            alerts,
            client=ScriptedLLM([reply(confidence=0.9)]),
            enricher=StubEnricher(failing_bundle("virustotal", "abuseipdb", "misp")),
        )
        assert result.confidence_penalty == pytest.approx(0.5)
        assert result.confidence == pytest.approx(0.4)

    async def test_the_failed_sources_are_named_on_the_result(self) -> None:
        alerts = [*ALERTS, alert("sysmon-4", 90.0, dst_ip="185.220.101.47")]
        result = await run_triage(
            make_incident(alerts),
            alerts,
            client=ScriptedLLM([reply()]),
            enricher=StubEnricher(failing_bundle("misp", "virustotal")),
        )
        assert result.failed_sources == ["misp", "virustotal"]
        assert result.enrichment_incomplete is True

    async def test_incomplete_enrichment_is_shown_in_the_output(self) -> None:
        alerts = [*ALERTS, alert("sysmon-4", 90.0, dst_ip="185.220.101.47")]
        result = await run_triage(
            make_incident(alerts),
            alerts,
            client=ScriptedLLM([reply()]),
            enricher=StubEnricher(failing_bundle("misp")),
        )
        assert "enrichment incomplete" in render_result(result)
        assert "enrichment incomplete" in result.reason

    async def test_a_low_incident_on_broken_intel_does_not_auto_close(self) -> None:
        alerts = [
            alert("sysmon-1", severity=Severity.LOW, dst_ip="185.220.101.47"),
            alert("sysmon-2", 30.0, severity=Severity.LOW, dst_ip="185.220.101.47"),
        ]
        result = await run_triage(
            make_incident(alerts),
            alerts,
            client=ScriptedLLM([reply(severity="low", confidence=1.0)]),
            enricher=StubEnricher(failing_bundle("virustotal", "abuseipdb", "misp")),
        )
        assert result.decision is Decision.NEEDS_HUMAN

    async def test_an_exploding_enricher_does_not_stop_triage(self) -> None:
        alerts = [*ALERTS, alert("sysmon-4", 90.0, dst_ip="185.220.101.47")]
        result = await run_triage(
            make_incident(alerts),
            alerts,
            client=ScriptedLLM([reply()]),
            enricher=ExplodingEnricher(),
        )
        assert result.failure is None
        assert result.enrichment_complete is False
        assert any(s.startswith("lookup:") for s in result.failed_sources)

    async def test_nothing_to_enrich_is_not_the_same_as_enrichment_failing(self) -> None:
        # The internal-only incident has no public indicators. "No indicator
        # to check" is complete; "could not check" is not.
        result = await run_triage(
            INCIDENT, ALERTS, client=ScriptedLLM([reply()]), enricher=NullEnricher()
        )
        assert result.indicators_enriched == 0
        assert result.enrichment_complete is True
        assert result.confidence_penalty == 0.0


# --------------------------------------------------------------------------
# The auto-close gate, through the whole graph
# --------------------------------------------------------------------------


class TestAutoCloseThroughTheGraph:
    async def test_a_confident_low_verdict_auto_closes(self) -> None:
        alerts = [
            alert("sysmon-1", severity=Severity.LOW),
            alert("sysmon-2", 30.0, severity=Severity.LOW),
        ]
        result = await run_triage(
            make_incident(alerts),
            alerts,
            client=ScriptedLLM([reply(severity="low", confidence=0.95)]),
            config=NO_ENRICH,
        )
        assert result.decision is Decision.AUTO_CLOSE
        assert result.reason

    async def test_an_auto_close_always_carries_a_written_reason(self) -> None:
        alerts = [alert("sysmon-1", severity=Severity.LOW)]
        result = await run_triage(
            make_incident(alerts),
            alerts,
            client=ScriptedLLM([reply(severity="low", confidence=0.95)]),
            config=NO_ENRICH,
        )
        assert result.decision is Decision.AUTO_CLOSE
        assert len(result.reason) > 20
        assert result.evidence

    @pytest.mark.parametrize("severity", ["high", "critical"])
    async def test_a_model_claiming_high_or_critical_never_auto_closes(
        self, severity: str
    ) -> None:
        result = await run_triage(
            INCIDENT,
            ALERTS,
            client=ScriptedLLM([reply(severity=severity, confidence=1.0)]),
            config=NO_ENRICH,
        )
        assert result.decision is not Decision.AUTO_CLOSE

    async def test_a_low_verdict_the_model_is_unsure_of_goes_to_a_human(self) -> None:
        result = await run_triage(
            INCIDENT,
            ALERTS,
            client=ScriptedLLM([reply(severity="low", confidence=0.65)]),
            config=NO_ENRICH,
        )
        assert result.decision is Decision.NEEDS_HUMAN


# --------------------------------------------------------------------------
# Nodes in isolation
# --------------------------------------------------------------------------


class TestNodes:
    async def test_load_keeps_only_this_incidents_alerts(self) -> None:
        stranger = alert("other-1", 10.0)
        state = await node_load({"incident": INCIDENT, "alerts": [*ALERTS, stranger]})
        assert {a.id for a in state["alerts"]} == set(INCIDENT.alert_ids)

    async def test_load_refuses_an_empty_incident(self) -> None:
        empty = Incident(id="INC-x", seed_alert_id="sysmon-1", alert_ids=[])
        state = await node_load({"incident": empty, "alerts": []})
        assert state["failure"] is TriageFailure.INTERNAL_ERROR

    async def test_validate_with_no_completion_produces_nothing(self) -> None:
        state = await node_validate({"incident": INCIDENT, "completion": None})
        assert state["verdict"] is None

    async def test_decide_without_a_verdict_escalates(self) -> None:
        state = await node_decide(
            {
                "incident": INCIDENT,
                "enrichment": EnrichmentOutcome(),
                "errors": ["something went wrong"],
                "failure": TriageFailure.MALFORMED_OUTPUT,
                "attempts": 2,
            }
        )
        assert state["result"].decision is Decision.NEEDS_HUMAN
        assert "something went wrong" in state["result"].reason

    def test_should_retry_stops_at_the_attempt_cap(self) -> None:
        assert should_retry({"attempts": MAX_ATTEMPTS, "validation": None}) == "decide"

    def test_should_retry_does_not_retry_a_dead_gateway(self) -> None:
        state = {"attempts": 1, "failure": TriageFailure.GATEWAY_UNAVAILABLE}
        assert should_retry(state) == "decide"

    def test_should_retry_retries_a_recoverable_failure(self) -> None:
        state = {"attempts": 1, "failure": TriageFailure.MALFORMED_OUTPUT, "validation": None}
        assert should_retry(state) == "retry"


# --------------------------------------------------------------------------
# It never raises
# --------------------------------------------------------------------------


class TestItNeverRaises:
    async def test_a_client_raising_an_unexpected_error_still_produces_a_result(
        self,
    ) -> None:
        class Chaos:
            calls: list[object] = []

            async def complete(self, *args: object, **kwargs: object) -> object:
                raise KeyError("something nobody anticipated")

            async def aclose(self) -> None:
                return None

        result = await run_triage(INCIDENT, ALERTS, client=Chaos(), config=NO_ENRICH)
        assert result.decision is Decision.NEEDS_HUMAN
        assert result.failure is TriageFailure.INTERNAL_ERROR
        assert result.incident_id == INCIDENT.id

    async def test_a_result_is_produced_for_every_scripted_disaster(self) -> None:
        disasters = [
            ["", ""],
            ["null", "null"],
            ['{"severity": "high"}', '{"severity": "high"}'],
            ["[]", "[]"],
            ['{"evidence": [{"kind": "alert", "ref": ""}]}'] * 2,
        ]
        for script in disasters:
            result = await run_triage(
                INCIDENT, ALERTS, client=ScriptedLLM(script), config=NO_ENRICH
            )
            assert result.decision is Decision.NEEDS_HUMAN
            assert result.failure is not None
