"""The triage graph.

    load -> enrich -> triage -> validate -> (auto_close | needs_action | needs_human)

Written as a LangGraph ``StateGraph`` because the shape of this work *is* a
graph: validate loops back to triage exactly once, and three terminal routes
leave it. The nodes are plain async functions over a ``TypedDict`` state, so
each one can be called directly in a test without standing up the graph.

Three properties hold across every path through it:

**It never raises.** ``run_triage`` catches everything. A dead gateway, a
model that returns prose, a source that times out, an unexpected
``KeyError`` - all of them come out as a ``TriageResult`` routed to
needs_human with a written reason. An exception escaping here would leave an
incident silently untriaged, which is the worst outcome available: an analyst
looking at a queue cannot see a crash that happened an hour ago.

**It retries once, then escalates.** Malformed JSON, a schema violation, or an
invented citation gets one more attempt, with the validator's own complaint
fed back in. A second failure routes to needs_human carrying both reasons. It
does not retry forever, and it does not retry a gateway that is down - a
second call to a dead endpoint is just a slower failure.

**The model cannot widen its own authority.** Severity, confidence and
citations come back as data and are then checked by code: citations against
what exists in this run, the decision against a routing table where high and
critical can never auto-close. The prompt asks for honest confidence; the
gate does not depend on getting it.
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, TypedDict

from pydantic import ValidationError

from triage.assess.enrich import (
    Enricher,
    EnrichmentOutcome,
    NullEnricher,
    enrich_incident,
    indicators_for,
)
from triage.assess.models import (
    Decision,
    EvidenceRef,
    TriageFailure,
    TriageResult,
    TriageVerdict,
    input_digest,
)
from triage.assess.prompts import TriagePrompt, build_prompt
from triage.assess.validation import (
    CitationUniverse,
    ValidationOutcome,
    apply_penalty,
    enrichment_penalty,
    failed_source_names,
    route,
    validate_citations,
)
from triage.correlate.models import Incident
from triage.llm.gateway import Completion, GatewayError, LLMClient, Usage
from triage.logging import get_logger
from triage.schemas.alert import Alert, Severity
from triage.tracing import NULL_TRACER, Trace, Tracer

log = get_logger(__name__)

#: One retry, then escalate. The brief's number, and the right one: a second
#: failure on the same input is evidence about the input, not about luck.
MAX_ATTEMPTS = 2

_FENCE_RE = re.compile(r"```(?:json)?\s*(?P<body>.*?)```", re.DOTALL)


class TriageState(TypedDict, total=False):
    """What flows between nodes."""

    incident: Incident
    alerts: list[Alert]
    enrichment: EnrichmentOutcome
    prompt: TriagePrompt
    completion: Completion | None
    verdict: TriageVerdict | None
    validation: ValidationOutcome | None
    attempts: int
    retry_reason: str
    errors: list[str]
    failure: TriageFailure | None
    usage: Usage
    cost_usd: float
    latency_ms: float
    model_requested: str
    model_used: str
    provider_model: str
    used_fallback: bool
    result: TriageResult | None


def extract_json(text: str) -> Any:
    """Pull one JSON object out of a model reply.

    Tolerant of a code fence and of leading chatter, because those are
    formatting slips rather than reasoning failures and burning the single
    retry on a stray ``` helps nobody. Not tolerant of anything else: if there
    is no parseable object, this raises and the caller retries.
    """
    candidate = text.strip()
    if not candidate:
        raise ValueError("empty response")

    fenced = _FENCE_RE.search(candidate)
    if fenced:
        candidate = fenced.group("body").strip()

    try:
        return json.loads(candidate)
    except json.JSONDecodeError:
        pass

    start = candidate.find("{")
    end = candidate.rfind("}")
    if start == -1 or end <= start:
        raise ValueError("no JSON object in response")
    return json.loads(candidate[start : end + 1])


@dataclass(frozen=True)
class TriageConfig:
    """Knobs. Defaults are the safe ones."""

    model: str = "triage-primary"
    max_tokens: int = 1500
    technique_names: Mapping[str, str] | None = None
    enrich: bool = True


# -- nodes -----------------------------------------------------------------


async def node_load(state: TriageState) -> TriageState:
    """Confirm the incident is triageable and record its identity."""
    incident = state["incident"]
    alerts = state.get("alerts") or []
    known = set(incident.alert_ids)
    kept = [a for a in alerts if a.id in known]
    if not incident.alert_ids:
        return {
            "alerts": kept,
            "errors": [*state.get("errors", []), "incident has no alerts"],
            "failure": TriageFailure.INTERNAL_ERROR,
        }
    return {"alerts": kept, "attempts": 0, "errors": state.get("errors", [])}


async def node_enrich(
    state: TriageState,
    *,
    enricher: Enricher,
    cfg: TriageConfig,
) -> TriageState:
    """Look up the incident's indicators. Failures lower confidence later."""
    if not cfg.enrich:
        return {"enrichment": EnrichmentOutcome()}
    targets = indicators_for(state["incident"], state.get("alerts") or [])
    outcome = await enrich_incident(enricher, targets)
    return {"enrichment": outcome}


async def node_triage(
    state: TriageState,
    *,
    client: LLMClient,
    cfg: TriageConfig,
    trace: Trace,
) -> TriageState:
    """One model call. Builds the prompt from allow-listed projections only."""
    incident = state["incident"]
    enrichment = state.get("enrichment") or EnrichmentOutcome()
    prompt = build_prompt(
        incident,
        enrichment.bundles,
        technique_names=cfg.technique_names,
        retry_reason=state.get("retry_reason", ""),
    )
    attempts = state.get("attempts", 0) + 1

    call_started = datetime.now(tz=UTC)
    started = time.perf_counter()
    try:
        completion = await client.complete(
            prompt.messages(),
            model=cfg.model,
            max_tokens=cfg.max_tokens,
        )
    except GatewayError as exc:
        elapsed = (time.perf_counter() - started) * 1000
        # Reported without the response body: a gateway error can carry
        # provider prose, and prose from outside the repo does not go in logs
        # that an analyst reads as fact.
        detail = f"gateway unavailable: {exc}"
        log.error("triage_gateway_error", incident_id=incident.id, error=str(exc))
        span = trace.generation(
            "triage",
            model=cfg.model,
            metadata={"error": str(exc), "attempt": attempts},
            started_at=call_started,
            ended_at=datetime.now(tz=UTC),
        )
        span.end(level="ERROR", status_message=detail)
        return {
            "prompt": prompt,
            "attempts": attempts,
            "completion": None,
            "verdict": None,
            "errors": [*state.get("errors", []), detail],
            "failure": TriageFailure.GATEWAY_UNAVAILABLE,
            "latency_ms": state.get("latency_ms", 0.0) + elapsed,
        }

    usage = state.get("usage") or Usage()
    merged = Usage(
        prompt_tokens=usage.prompt_tokens + completion.usage.prompt_tokens,
        completion_tokens=usage.completion_tokens + completion.usage.completion_tokens,
        total_tokens=usage.total_tokens + completion.usage.total_tokens,
    )

    span = trace.generation(
        "triage",
        model=completion.model_used or cfg.model,
        usage={
            "input": completion.usage.prompt_tokens,
            "output": completion.usage.completion_tokens,
            "total": completion.usage.total_tokens,
        },
        metadata={**completion.as_trace_metadata(), "attempt": attempts},
        cost_usd=completion.cost_usd,
        started_at=call_started,
        ended_at=datetime.now(tz=UTC),
    )
    span.end()

    return {
        "prompt": prompt,
        "attempts": attempts,
        "completion": completion,
        "usage": merged,
        "cost_usd": state.get("cost_usd", 0.0) + completion.cost_usd,
        "latency_ms": state.get("latency_ms", 0.0) + completion.latency_ms,
        "model_requested": completion.model_requested or cfg.model,
        "model_used": completion.model_used,
        "provider_model": completion.provider_model,
        "used_fallback": bool(state.get("used_fallback")) or completion.used_fallback,
        "errors": state.get("errors", []),
    }


async def node_validate(state: TriageState) -> TriageState:
    """Parse, schema-check, then citation-check. Each failure is named."""
    completion = state.get("completion")
    if completion is None:
        return {"verdict": None, "validation": None}

    incident = state["incident"]
    enrichment = state.get("enrichment") or EnrichmentOutcome()
    universe = CitationUniverse.from_run(incident, enrichment.bundles)

    try:
        payload = extract_json(completion.text)
    except (ValueError, json.JSONDecodeError) as exc:
        detail = f"malformed output: {exc}"
        return {
            "verdict": None,
            "validation": ValidationOutcome(errors=(detail,)),
            "errors": [*state.get("errors", []), detail],
            "failure": TriageFailure.MALFORMED_OUTPUT,
            "retry_reason": "your reply was not a single JSON object",
        }

    try:
        verdict = TriageVerdict.model_validate(payload)
    except ValidationError as exc:
        problems = "; ".join(
            f"{'.'.join(str(p) for p in e['loc']) or 'root'}: {e['msg']}" for e in exc.errors()[:4]
        )
        detail = f"schema violation: {problems}"
        empty_evidence = any("evidence" in str(e.get("loc", ())) for e in exc.errors()) or (
            "at least one piece of evidence" in str(exc)
        )
        return {
            "verdict": None,
            "validation": ValidationOutcome(errors=(detail,)),
            "errors": [*state.get("errors", []), detail],
            "failure": (
                TriageFailure.NO_EVIDENCE if empty_evidence else TriageFailure.SCHEMA_VIOLATION
            ),
            "retry_reason": f"your reply did not match the required shape ({problems})",
        }

    outcome = validate_citations(verdict, universe)
    if not outcome.ok:
        detail = outcome.reason()
        return {
            "verdict": verdict,
            "validation": outcome,
            "errors": [*state.get("errors", []), detail],
            "failure": outcome.failure,
            "retry_reason": detail,
        }

    if outcome.repairs:
        log.info("triage_citation_repaired", incident_id=incident.id, repairs=list(outcome.repairs))

    return {
        "verdict": verdict.model_copy(update={"evidence": list(outcome.evidence)}),
        "validation": outcome,
        "errors": state.get("errors", []),
        "failure": None,
        "retry_reason": "",
    }


def should_retry(state: TriageState) -> str:
    """Edge condition after validate: retry, or decide."""
    if state.get("validation") is not None and state["validation"].ok:
        return "decide"
    if state.get("failure") is TriageFailure.GATEWAY_UNAVAILABLE:
        # A second call to an endpoint that just refused is a slower failure,
        # not a better answer.
        return "decide"
    if state.get("attempts", 0) >= MAX_ATTEMPTS:
        return "decide"
    return "retry"


async def node_decide(state: TriageState) -> TriageState:
    """Turn the validated verdict - or the failure - into a TriageResult."""
    incident = state["incident"]
    enrichment = state.get("enrichment") or EnrichmentOutcome()
    penalty = enrichment_penalty(enrichment.bundles)
    failed = failed_source_names(enrichment.bundles)
    if enrichment.errored:
        failed = sorted({*failed, *(f"lookup:{i}" for i in enrichment.errored)})
    complete = enrichment.complete

    digest = input_digest(
        incident.id,
        incident.alert_ids,
        enrichment_refs=enrichment.citations,
    )

    base: dict[str, Any] = {
        "incident_id": incident.id,
        "enrichment_complete": complete,
        "failed_sources": failed,
        "indicators_enriched": len(enrichment.bundles),
        "model_requested": state.get("model_requested", ""),
        "model_used": state.get("model_used", ""),
        "provider_model": state.get("provider_model", ""),
        "used_fallback": bool(state.get("used_fallback")),
        "attempts": state.get("attempts", 0),
        "prompt_tokens": (state.get("usage") or Usage()).prompt_tokens,
        "completion_tokens": (state.get("usage") or Usage()).completion_tokens,
        "cost_usd": round(state.get("cost_usd", 0.0), 6),
        "latency_ms": round(state.get("latency_ms", 0.0), 1),
        "confidence_penalty": penalty,
        "input_digest": digest,
        "created_at": datetime.now(tz=UTC),
        "validation_errors": list(state.get("errors", [])),
    }

    verdict = state.get("verdict")
    validation = state.get("validation")
    usable = verdict is not None and validation is not None and validation.ok

    if not usable:
        errors = list(state.get("errors", [])) or ["triage produced no usable verdict"]
        reason = (
            f"escalated to a human after {state.get('attempts', 0)} attempt(s): "
            f"{'; '.join(errors[-2:])}"
        )
        # The severity recorded on a failed run is the worst severity the
        # alerts themselves carried. Defaulting to low would hide a critical
        # incident behind a model outage.
        result = TriageResult(
            decision=Decision.NEEDS_HUMAN,
            severity=incident.max_severity,
            confidence=0.0,
            model_confidence=0.0,
            rationale="",
            evidence=[],
            reason=reason,
            failure=state.get("failure") or TriageFailure.INTERNAL_ERROR,
            **base,
        )
        return {"result": result}

    assert verdict is not None  # noqa: S101 - narrowing for type checkers
    confidence = apply_penalty(verdict.confidence, penalty)
    routing = route(
        verdict.severity,
        confidence,
        enrichment_complete=complete,
        evidence_count=len(verdict.evidence),
    )

    reason = routing.reason
    if not complete:
        reason = f"{reason} [enrichment incomplete: {', '.join(failed) or 'unknown'}]"

    result = TriageResult(
        decision=routing.decision,
        severity=verdict.severity,
        confidence=confidence,
        model_confidence=verdict.confidence,
        rationale=verdict.rationale,
        evidence=list(verdict.evidence),
        reason=reason,
        failure=None,
        **base,
    )
    return {"result": result}


# -- graph -----------------------------------------------------------------


def build_graph(
    client: LLMClient,
    enricher: Enricher,
    config: TriageConfig,
    trace: Trace,
) -> Any:
    """Compile the LangGraph state machine for one run.

    Compiled per run because the trace handle is per incident; the graph is
    cheap to build and binding the trace in is clearer than threading a
    mutable handle through the state.
    """
    from langgraph.graph import END, START, StateGraph

    builder: Any = StateGraph(TriageState)

    # Async closures rather than lambdas or `functools.partial`: LangGraph
    # inspects a node callable to decide whether to await it and to check its
    # signature, and neither of those survives that inspection - a lambda
    # comes back as a sync node returning a coroutine object, and a partial is
    # rejected outright.
    async def enrich_node(state: TriageState) -> TriageState:
        return await node_enrich(state, enricher=enricher, cfg=config)

    async def triage_node(state: TriageState) -> TriageState:
        return await node_triage(state, client=client, cfg=config, trace=trace)

    builder.add_node("load", node_load)
    builder.add_node("enrich", enrich_node)
    builder.add_node("triage", triage_node)
    builder.add_node("validate", node_validate)
    builder.add_node("decide", node_decide)

    builder.add_edge(START, "load")
    builder.add_edge("load", "enrich")
    builder.add_edge("enrich", "triage")
    builder.add_edge("triage", "validate")
    builder.add_conditional_edges(
        "validate",
        should_retry,
        {"retry": "triage", "decide": "decide"},
    )
    builder.add_edge("decide", END)
    return builder.compile()


async def run_triage(
    incident: Incident,
    alerts: Sequence[Alert],
    *,
    client: LLMClient,
    enricher: Enricher | None = None,
    config: TriageConfig | None = None,
    tracer: Tracer | None = None,
    trace: Trace | None = None,
) -> TriageResult:
    """Triage one incident. Returns a result on every path; never raises."""
    cfg = config or TriageConfig()
    active_enricher = enricher if enricher is not None else NullEnricher()
    span_tracer = tracer or NULL_TRACER
    active_trace = trace or span_tracer.trace(
        "triage",
        incident_id=incident.id,
        tags=["triage"],
        metadata={
            "alert_count": len(incident.alert_ids),
            "max_severity_observed": incident.max_severity.value,
            "model": cfg.model,
        },
    )

    started = time.perf_counter()
    try:
        graph = build_graph(client, active_enricher, cfg, active_trace)
        final: TriageState = await graph.ainvoke(
            {
                "incident": incident,
                "alerts": list(alerts),
                "attempts": 0,
                "errors": [],
                "usage": Usage(),
                "cost_usd": 0.0,
                "latency_ms": 0.0,
            }
        )
        result = final.get("result")
        if result is None:  # pragma: no cover - decide always sets it
            raise RuntimeError("graph finished without a result")
    except Exception as exc:  # noqa: BLE001 - a crash must still produce a result
        log.error(
            "triage_crashed",
            incident_id=incident.id,
            error=f"{type(exc).__name__}: {exc}",
        )
        result = TriageResult(
            incident_id=incident.id,
            decision=Decision.NEEDS_HUMAN,
            severity=incident.max_severity,
            confidence=0.0,
            model_confidence=0.0,
            reason=f"triage failed internally ({type(exc).__name__}); escalated to a human",
            failure=TriageFailure.INTERNAL_ERROR,
            model_requested=cfg.model,
            input_digest=input_digest(incident.id, incident.alert_ids),
            created_at=datetime.now(tz=UTC),
            latency_ms=round((time.perf_counter() - started) * 1000, 1),
        )

    result = result.model_copy(update={"trace_id": active_trace.id})

    active_trace.update(
        output={
            "decision": result.decision.value,
            "severity": result.severity.value,
            "confidence": result.confidence,
            "citations": [e.ref for e in result.evidence],
        },
        metadata={
            "decision": result.decision.value,
            "enrichment_complete": result.enrichment_complete,
            "confidence_penalty": result.confidence_penalty,
            "attempts": result.attempts,
            "cost_usd": result.cost_usd,
            "used_fallback": result.used_fallback,
        },
    )
    active_trace.score("confidence", result.confidence)
    active_trace.score("auto_closed", 1.0 if result.decision is Decision.AUTO_CLOSE else 0.0)

    log.info(
        "triage_complete",
        incident_id=incident.id,
        decision=result.decision.value,
        severity=result.severity.value,
        confidence=result.confidence,
        penalty=result.confidence_penalty,
        attempts=result.attempts,
        citations=len(result.evidence),
        cost_usd=result.cost_usd,
        fallback=result.used_fallback,
    )
    return result


def render_result(result: TriageResult, *, verbose: bool = True) -> str:
    """The analyst-facing rendering: verdict, then the evidence behind it."""
    lines = [
        f"{result.incident_id}",
        f"  decision:   {result.decision.value}",
        f"  severity:   {result.severity.value}",
        f"  confidence: {result.confidence:.2f}"
        + (
            f"  (model said {result.model_confidence:.2f}, "
            f"penalty {result.confidence_penalty:.2f})"
            if result.confidence_penalty
            else ""
        ),
    ]
    if result.enrichment_incomplete:
        lines.append(
            f"  enrichment incomplete: {', '.join(result.failed_sources) or 'unknown'}"
        )
    if result.rationale:
        lines.append(f"  rationale:  {result.rationale}")
    if result.reason:
        lines.append(f"  reason:     {result.reason}")
    if result.evidence:
        lines.append("  evidence:")
        for item in result.evidence:
            note = f" - {item.note}" if item.note and verbose else ""
            lines.append(f"    [{item.kind.value}] {item.ref}{note}")
    if verbose:
        lines.append(
            f"  model: {result.model_used or result.model_requested or 'n/a'}"
            + (f" ({result.provider_model})" if result.provider_model else "")
            + ("  (fallback)" if result.used_fallback else "")
            + f"  attempts={result.attempts}"
            f"  tokens={result.prompt_tokens}/{result.completion_tokens}"
            f"  cost=${result.cost_usd:.6f}  latency={result.latency_ms:.0f}ms"
        )
        if result.trace_id:
            lines.append(f"  trace: {result.trace_id}")
    return "\n".join(lines)


__all__ = [
    "MAX_ATTEMPTS",
    "EvidenceRef",
    "Severity",
    "TriageConfig",
    "TriageState",
    "build_graph",
    "extract_json",
    "node_decide",
    "node_enrich",
    "node_load",
    "node_triage",
    "node_validate",
    "render_result",
    "run_triage",
    "should_retry",
]
