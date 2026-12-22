"""Tracing: one trace per incident, and never a reason triage fails.

The design rule under test is that observability is strictly additive. A
Langfuse outage, a bad key, an SDK raising on a field it does not like - none
of it may change a triage verdict or stop a run. Every method on the tracer
swallows its own exceptions, and these tests prove it by handing it a client
that throws on everything.
"""

from __future__ import annotations

from typing import Any

import pytest

from tests.test_assess_graph import ALERTS, INCIDENT, reply
from triage.assess.graph import TriageConfig, run_triage
from triage.assess.models import Decision
from triage.llm.fake import ScriptedLLM
from triage.tracing import NULL_TRACER, Span, Trace, Tracer

NO_ENRICH = TriageConfig(enrich=False)


class RecordingSpan:
    def __init__(self, name: str) -> None:
        self.name = name
        self.ended: list[dict[str, Any]] = []

    def end(self, **fields: Any) -> None:
        self.ended.append(fields)

    def update(self, **fields: Any) -> None:
        self.ended.append(fields)


class RecordingTrace:
    id = "trace-abc123"

    def __init__(self) -> None:
        self.spans: list[str] = []
        self.generations: list[dict[str, Any]] = []
        self.scores: list[tuple[str, float]] = []
        self.updates: list[dict[str, Any]] = []

    def span(self, *, name: str, **kwargs: Any) -> RecordingSpan:
        self.spans.append(name)
        return RecordingSpan(name)

    def generation(self, *, name: str, model: str, **kwargs: Any) -> RecordingSpan:
        self.generations.append({"name": name, "model": model, **kwargs})
        return RecordingSpan(name)

    def update(self, **fields: Any) -> None:
        self.updates.append(fields)

    def score(self, *, name: str, value: float, comment: str | None = None) -> None:
        self.scores.append((name, value))


class RecordingClient:
    def __init__(self) -> None:
        self.traces: list[RecordingTrace] = []
        self.kwargs: list[dict[str, Any]] = []
        self.flushed = 0

    def trace(self, **kwargs: Any) -> RecordingTrace:
        self.kwargs.append(kwargs)
        handle = RecordingTrace()
        self.traces.append(handle)
        return handle

    def flush(self) -> None:
        self.flushed += 1

    def auth_check(self) -> bool:
        return True


class HostileClient:
    """Fails on every call, in every way an SDK might."""

    def trace(self, **kwargs: Any) -> Any:
        raise RuntimeError("langfuse is down")

    def flush(self) -> None:
        raise RuntimeError("flush failed")

    def auth_check(self) -> bool:
        raise RuntimeError("auth failed")


class HalfBrokenTrace:
    id = None

    def span(self, **kwargs: Any) -> Any:
        raise RuntimeError("span failed")

    def generation(self, **kwargs: Any) -> Any:
        raise RuntimeError("generation failed")

    def update(self, **kwargs: Any) -> None:
        raise RuntimeError("update failed")

    def score(self, **kwargs: Any) -> None:
        raise RuntimeError("score failed")


def tracer_with(client: Any) -> Tracer:
    tracer = Tracer(public_key="pk", secret_key="sk", host="http://localhost:3000")
    tracer._client = client
    return tracer


class TestDisabledTracing:
    def test_no_keys_means_a_disabled_tracer(self) -> None:
        tracer = Tracer(public_key="", secret_key="", host="")
        assert tracer.enabled is False

    def test_a_disabled_tracer_still_yields_a_trace(self) -> None:
        trace = NULL_TRACER.trace("triage", incident_id="INC-1")
        assert isinstance(trace, Trace)
        assert trace.enabled is False
        assert trace.id is None

    def test_a_disabled_trace_still_yields_spans(self) -> None:
        trace = NULL_TRACER.trace("triage", incident_id="INC-1")
        with trace.span("enrich") as span:
            assert isinstance(span, Span)
            span.update(anything=1)

    def test_a_disabled_trace_accepts_scores_and_updates(self) -> None:
        trace = NULL_TRACER.trace("triage", incident_id="INC-1")
        trace.score("confidence", 0.9)
        trace.update(output={"x": 1})

    def test_flush_on_a_disabled_tracer_is_a_no_op(self) -> None:
        NULL_TRACER.flush()

    def test_auth_check_on_a_disabled_tracer_is_false(self) -> None:
        assert NULL_TRACER.auth_check() is False


class TestOneTracePerIncident:
    def test_the_trace_is_tagged_with_the_incident_id(self) -> None:
        client = RecordingClient()
        tracer_with(client).trace("triage", incident_id="INC-abc")
        assert "incident:INC-abc" in client.kwargs[0]["tags"]

    def test_the_incident_id_is_in_the_metadata(self) -> None:
        client = RecordingClient()
        tracer_with(client).trace("triage", incident_id="INC-abc")
        assert client.kwargs[0]["metadata"]["incident_id"] == "INC-abc"

    def test_extra_tags_are_kept_alongside(self) -> None:
        client = RecordingClient()
        tracer_with(client).trace("triage", incident_id="INC-1", tags=["eval"])
        assert set(client.kwargs[0]["tags"]) >= {"eval", "incident:INC-1"}

    def test_the_trace_id_is_exposed(self) -> None:
        trace = tracer_with(RecordingClient()).trace("t", incident_id="INC-1")
        assert trace.id == "trace-abc123"

    async def test_triage_produces_exactly_one_trace_per_incident(self) -> None:
        client = RecordingClient()
        tracer = tracer_with(client)
        await run_triage(
            INCIDENT, ALERTS, client=ScriptedLLM([reply()]), config=NO_ENRICH, tracer=tracer
        )
        assert len(client.traces) == 1

    async def test_the_trace_id_lands_on_the_result(self) -> None:
        result = await run_triage(
            INCIDENT,
            ALERTS,
            client=ScriptedLLM([reply()]),
            config=NO_ENRICH,
            tracer=tracer_with(RecordingClient()),
        )
        assert result.trace_id == "trace-abc123"


class TestWhatGetsRecorded:
    async def test_the_model_call_is_recorded_as_a_generation(self) -> None:
        client = RecordingClient()
        await run_triage(
            INCIDENT,
            ALERTS,
            client=ScriptedLLM([reply()]),
            config=NO_ENRICH,
            tracer=tracer_with(client),
        )
        generations = client.traces[0].generations
        assert len(generations) == 1
        assert generations[0]["name"] == "triage"

    async def test_tokens_and_cost_reach_the_generation(self) -> None:
        from triage.llm.fake import HeuristicLLM

        client = RecordingClient()
        await run_triage(
            INCIDENT,
            ALERTS,
            client=HeuristicLLM(),
            config=NO_ENRICH,
            tracer=tracer_with(client),
        )
        generation = client.traces[0].generations[0]
        assert generation["usage"]["input"] > 0
        assert generation["metadata"]["cost_usd"] > 0
        assert "latency_ms" in generation["metadata"]

    async def test_a_retry_shows_as_two_generations(self) -> None:
        client = RecordingClient()
        await run_triage(
            INCIDENT,
            ALERTS,
            client=ScriptedLLM(["not json", reply()]),
            config=NO_ENRICH,
            tracer=tracer_with(client),
        )
        assert len(client.traces[0].generations) == 2

    async def test_the_decision_is_recorded_on_the_trace(self) -> None:
        client = RecordingClient()
        await run_triage(
            INCIDENT,
            ALERTS,
            client=ScriptedLLM([reply()]),
            config=NO_ENRICH,
            tracer=tracer_with(client),
        )
        update = client.traces[0].updates[0]
        assert update["output"]["decision"] == Decision.NEEDS_ACTION.value
        assert update["output"]["citations"] == ["sysmon-1"]

    async def test_confidence_is_scored(self) -> None:
        client = RecordingClient()
        await run_triage(
            INCIDENT,
            ALERTS,
            client=ScriptedLLM([reply()]),
            config=NO_ENRICH,
            tracer=tracer_with(client),
        )
        names = dict(client.traces[0].scores)
        assert "confidence" in names
        assert "auto_closed" in names

    async def test_a_fallback_is_visible_in_the_trace_metadata(self) -> None:
        import json

        import httpx

        from triage.llm.gateway import LiteLLMGateway

        def handler(request: httpx.Request) -> httpx.Response:
            model = json.loads(request.content)["model"]
            if model == "triage-primary":
                return httpx.Response(503, json={})
            return httpx.Response(
                200,
                json={
                    "model": "triage-fallback",
                    "choices": [{"message": {"content": reply()}}],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 5},
                },
            )

        client = RecordingClient()
        gateway = LiteLLMGateway(
            "http://gw", client=httpx.AsyncClient(transport=httpx.MockTransport(handler))
        )
        await run_triage(
            INCIDENT, ALERTS, client=gateway, config=NO_ENRICH, tracer=tracer_with(client)
        )
        generation = client.traces[0].generations[0]
        assert generation["metadata"]["used_fallback"] is True
        assert client.traces[0].updates[0]["metadata"]["used_fallback"] is True

    async def test_a_gateway_failure_is_recorded_not_hidden(self) -> None:
        from triage.llm.fake import DeadLLM

        client = RecordingClient()
        await run_triage(
            INCIDENT, ALERTS, client=DeadLLM(), config=NO_ENRICH, tracer=tracer_with(client)
        )
        assert client.traces[0].generations
        assert "error" in client.traces[0].generations[0]["metadata"]


class TestUsageMatchesTheSDKContract:
    """Langfuse rejects a usage object that is neither None nor complete.

    A `{}` there does not degrade gracefully: the SDK raises and the whole
    generation is dropped from the trace. That bit on the gateway-failure
    path, where the call never happened and so had no tokens - the one
    generation most worth seeing was the one that disappeared.
    """

    class StrictTrace(RecordingTrace):
        def generation(self, *, name: str, model: str, **kwargs: Any) -> RecordingSpan:
            usage = kwargs.get("usage")
            if usage is not None:
                keys = set(usage)
                complete = {"input", "output", "total", "unit"} <= keys or {
                    "promptTokens",
                    "completionTokens",
                    "totalTokens",
                } <= keys
                if not complete:
                    raise ValueError(
                        "Usage object must have either {input, output, total, unit} "
                        "or {promptTokens, completionTokens, totalTokens}"
                    )
            return super().generation(name=name, model=model, **kwargs)

    class StrictClient(RecordingClient):
        def trace(self, **kwargs: Any) -> Any:
            self.kwargs.append(kwargs)
            handle = TestUsageMatchesTheSDKContract.StrictTrace()
            self.traces.append(handle)
            return handle

    async def test_a_successful_call_sends_a_complete_usage_object(self) -> None:
        from triage.llm.fake import HeuristicLLM

        client = self.StrictClient()
        await run_triage(
            INCIDENT,
            ALERTS,
            client=HeuristicLLM(),
            config=NO_ENRICH,
            tracer=tracer_with(client),
        )
        assert client.traces[0].generations, "the generation was rejected and lost"

    async def test_a_gateway_failure_still_reaches_the_trace(self) -> None:
        from triage.llm.fake import DeadLLM

        client = self.StrictClient()
        await run_triage(
            INCIDENT, ALERTS, client=DeadLLM(), config=NO_ENRICH, tracer=tracer_with(client)
        )
        generations = client.traces[0].generations
        assert generations, "the failure generation was rejected and lost"
        assert "error" in generations[0]["metadata"]

    def test_cost_is_sent_in_a_field_langfuse_aggregates(self) -> None:
        client = RecordingClient()
        trace = tracer_with(client).trace("t", incident_id="INC-1")
        trace.generation(
            "triage",
            model="m",
            usage={"input": 10, "output": 2, "total": 12},
            cost_usd=0.0125,
        )
        usage = client.traces[0].generations[0]["usage"]
        assert usage["totalCost"] == pytest.approx(0.0125)
        assert usage["unit"] == "TOKENS"

    def test_no_usage_and_no_cost_sends_nothing_rather_than_an_empty_dict(self) -> None:
        client = RecordingClient()
        trace = tracer_with(client).trace("t", incident_id="INC-1")
        trace.generation("triage", model="m")
        assert client.traces[0].generations[0]["usage"] is None


class TestTracingNeverBreaksTriage:
    async def test_a_dead_tracing_backend_does_not_stop_triage(self) -> None:
        result = await run_triage(
            INCIDENT,
            ALERTS,
            client=ScriptedLLM([reply()]),
            config=NO_ENRICH,
            tracer=tracer_with(HostileClient()),
        )
        assert result.decision is Decision.NEEDS_ACTION
        assert result.failure is None

    async def test_a_trace_that_throws_on_every_method_does_not_stop_triage(self) -> None:
        trace = Trace("INC-1", HalfBrokenTrace())
        result = await run_triage(
            INCIDENT, ALERTS, client=ScriptedLLM([reply()]), config=NO_ENRICH, trace=trace
        )
        assert result.decision is Decision.NEEDS_ACTION
        assert result.failure is None

    async def test_the_verdict_is_identical_with_and_without_tracing(self) -> None:
        traced = await run_triage(
            INCIDENT,
            ALERTS,
            client=ScriptedLLM([reply()]),
            config=NO_ENRICH,
            tracer=tracer_with(RecordingClient()),
        )
        untraced = await run_triage(
            INCIDENT, ALERTS, client=ScriptedLLM([reply()]), config=NO_ENRICH
        )
        assert traced.severity is untraced.severity
        assert traced.decision is untraced.decision
        assert traced.confidence == untraced.confidence
        assert [e.ref for e in traced.evidence] == [e.ref for e in untraced.evidence]

    def test_a_failing_flush_is_swallowed(self) -> None:
        tracer_with(HostileClient()).flush()

    def test_a_failing_auth_check_reads_as_false(self) -> None:
        assert tracer_with(HostileClient()).auth_check() is False

    def test_a_failing_trace_creation_yields_a_disabled_trace(self) -> None:
        trace = tracer_with(HostileClient()).trace("t", incident_id="INC-1")
        assert trace.enabled is False


class TestFromSettings:
    def test_settings_supply_the_keys(self) -> None:
        class S:
            langfuse_public_key = "pk-lf-x"
            langfuse_secret_key = "sk-lf-x"
            langfuse_host = "http://localhost:3000"

        tracer = Tracer.from_settings(S())
        assert tracer.enabled is True
        assert tracer.host == "http://localhost:3000"

    def test_the_tracer_does_not_hold_onto_the_secret_key(self) -> None:
        # It hands the key to the SDK and forgets it. A credential kept as an
        # attribute ends up in a repr, a log line, or an exception payload.
        class S:
            langfuse_public_key = "pk-lf-x"
            langfuse_secret_key = "sk-lf-SECRET"
            langfuse_host = "http://localhost:3000"

        tracer = Tracer.from_settings(S())
        assert "sk-lf-SECRET" not in repr(vars(tracer))

    def test_missing_keys_give_a_disabled_tracer(self) -> None:
        class S:
            langfuse_public_key = ""
            langfuse_secret_key = ""
            langfuse_host = ""

        assert Tracer.from_settings(S()).enabled is False

    def test_the_env_switch_disables_tracing(self, monkeypatch: pytest.MonkeyPatch) -> None:
        class S:
            langfuse_public_key = "pk"
            langfuse_secret_key = "sk"
            langfuse_host = "http://localhost:3000"

        monkeypatch.setenv("TRIAGE_TRACING", "0")
        assert Tracer.from_settings(S()).enabled is False


class TestTheDisabledNoticeIsAboutThisRun:
    """Importing the module must not claim tracing is off.

    ``NULL_TRACER`` is built when the module loads, so it used to log
    ``tracing_disabled`` on every run that imported tracing at all -
    including runs that then sent traces to Langfuse. An operator reading the
    demo output saw a line saying tracing was not configured while it was.
    The notice now belongs to a tracer somebody asked for.

    These swap the module's logger rather than capture a stream: structlog
    holds the stream it was configured with, so neither ``capsys`` nor
    ``capfd`` sees it once the suite has configured logging.
    """

    class Recorder:
        def __init__(self) -> None:
            self.events: list[tuple[str, dict[str, Any]]] = []

        def info(self, event: str, **fields: Any) -> None:
            self.events.append((event, fields))

        def warning(self, event: str, **fields: Any) -> None:
            self.events.append((event, fields))

        def debug(self, event: str, **fields: Any) -> None:
            self.events.append((event, fields))

        @property
        def names(self) -> list[str]:
            return [name for name, _ in self.events]

    def test_the_null_sentinel_says_nothing(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """What the module does at import time, re-enacted exactly."""
        import triage.tracing as module

        recorder = self.Recorder()
        monkeypatch.setattr(module, "log", recorder)
        sentinel = module.Tracer(enabled=False, announce=False)
        assert sentinel.enabled is False
        assert recorder.names == []

    def test_a_tracer_somebody_asked_for_still_says_so(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import triage.tracing as module

        recorder = self.Recorder()
        monkeypatch.setattr(module, "log", recorder)
        tracer = module.Tracer(public_key="", secret_key="", host="")
        assert tracer.enabled is False
        assert recorder.names == ["tracing_disabled"]
        assert recorder.events[0][1] == {"reason": "not configured"}

    def test_the_sentinel_is_still_disabled(self) -> None:
        assert NULL_TRACER.enabled is False
