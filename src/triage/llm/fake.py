"""A deterministic stand-in for the gateway.

Two jobs:

1. **CI and tests run with no key and no network.** Every failure path in this
   milestone - malformed JSON, invented citations, retry-then-escalate, the
   gateway being down - has to be reproducible on a laptop with no
   ``ANTHROPIC_API_KEY``, or it is not really tested.
2. **The demo is repeatable.** ``evals/run.py --fake`` gives the same scores
   every run, so a change in the numbers means a change in the code.

``ScriptedLLM`` replays a fixed list of responses. ``HeuristicLLM`` reads the
prompt and answers plausibly - it is not pretending to be a model, it is a
rule-based stub whose output happens to be valid triage JSON, so the graph,
the validator and the eval harness can all be exercised end to end.

The heuristic deliberately makes its decision from the *fenced evidence block*,
the same text a real model would see. That is what makes the injection test
meaningful: if an injected instruction could change the outcome, it would
change this stub's outcome too, because the stub reads the same characters.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from triage.llm.gateway import Attempt, Completion, GatewayUnavailable, LLMClient, Usage

#: Rough stand-in so token and cost reporting has something to exercise.
FAKE_PROMPT_COST_PER_1K = 0.003
FAKE_COMPLETION_COST_PER_1K = 0.015


def _estimate_tokens(text: str) -> int:
    """Four characters to a token is close enough for a stub."""
    return max(1, len(text) // 4)


@dataclass(slots=True)
class FakeCall:
    """What a fake client was asked, so tests can assert on the prompt."""

    messages: list[dict[str, str]]
    model: str

    @property
    def text(self) -> str:
        return "\n".join(m.get("content", "") for m in self.messages)


class _FakeBase(LLMClient):
    def __init__(self, *, model: str = "triage-primary") -> None:
        self.model = model
        self.calls: list[FakeCall] = []

    @property
    def last_prompt(self) -> str:
        return self.calls[-1].text if self.calls else ""

    @property
    def all_prompt_text(self) -> str:
        """Every character ever sent, for leak assertions."""
        return "\n".join(call.text for call in self.calls)

    def _record(self, messages: Sequence[Mapping[str, str]], model: str | None) -> None:
        self.calls.append(
            FakeCall(
                messages=[
                    {"role": m.get("role", ""), "content": m.get("content", "")} for m in messages
                ],
                model=model or self.model,
            )
        )

    def _completion(self, text: str, prompt: str, model: str | None) -> Completion:
        prompt_tokens = _estimate_tokens(prompt)
        completion_tokens = _estimate_tokens(text)
        requested = model or self.model
        return Completion(
            text=text,
            model_requested=requested,
            model_used=f"fake/{requested}",
            usage=Usage(
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                total_tokens=prompt_tokens + completion_tokens,
            ),
            cost_usd=(
                prompt_tokens / 1000 * FAKE_PROMPT_COST_PER_1K
                + completion_tokens / 1000 * FAKE_COMPLETION_COST_PER_1K
            ),
            latency_ms=1.0,
            attempts=[Attempt(model=requested, ok=True, latency_ms=1.0)],
        )

    async def aclose(self) -> None:
        return None


class ScriptedLLM(_FakeBase):
    """Replays prepared responses in order.

    A response may be a string (returned verbatim, so malformed JSON can be
    staged) or an exception instance (raised, so gateway failure can be).
    Running out of responses repeats the last one, which keeps a retry test
    from depending on how many calls the graph happens to make.
    """

    def __init__(
        self,
        responses: Sequence[str | BaseException],
        *,
        model: str = "triage-primary",
    ) -> None:
        super().__init__(model=model)
        if not responses:
            raise ValueError("ScriptedLLM needs at least one response")
        self.responses = list(responses)
        self.index = 0

    async def complete(
        self,
        messages: Sequence[Mapping[str, str]],
        *,
        model: str | None = None,
        max_tokens: int = 1500,
        response_format_json: bool = True,
    ) -> Completion:
        self._record(messages, model)
        position = min(self.index, len(self.responses) - 1)
        self.index += 1
        response = self.responses[position]
        if isinstance(response, BaseException):
            raise response
        prompt = "\n".join(m.get("content", "") for m in messages)
        return self._completion(response, prompt, model)


class DeadLLM(_FakeBase):
    """A gateway that is simply not there. Every call raises."""

    def __init__(self, message: str = "connection refused") -> None:
        super().__init__()
        self.message = message

    async def complete(
        self,
        messages: Sequence[Mapping[str, str]],
        *,
        model: str | None = None,
        max_tokens: int = 1500,
        response_format_json: bool = True,
    ) -> Completion:
        self._record(messages, model)
        raise GatewayUnavailable(self.message)


@dataclass(slots=True)
class HeuristicRules:
    """Thresholds the stub scores against. Tunable from a test."""

    critical_techniques: frozenset[str] = field(
        default_factory=lambda: frozenset(
            {"T1003", "T1003.001", "T1486", "T1490", "T1021.002", "T1572"}
        )
    )
    high_techniques: frozenset[str] = field(
        default_factory=lambda: frozenset(
            {"T1190", "T1505.003", "T1041", "T1071.001", "T1566.001", "T1059.001"}
        )
    )
    benign_rule_markers: tuple[str, ...] = (
        "scan::address_scan",
        "port scan detected",
        "user.session.start",
    )


class HeuristicLLM(_FakeBase):
    """Rule-based triage over the same prompt text a model would receive.

    Reads only what the prompt contains: alert ids, rule names, severities,
    technique ids and enrichment verdicts. It cites real ids pulled out of the
    prompt, so the citation validator is genuinely exercised rather than
    waved through.
    """

    ALERT_ID_RE = re.compile(r"^\s*-\s*\[(?P<id>[^\]]+)\]", re.MULTILINE)
    CITATION_RE = re.compile(r"(?P<ref>[a-z]+:[a-z0-9]+:[^\s@]+@sha256:[0-9a-f]{16})")
    TECHNIQUE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
    SEVERITY_RE = re.compile(r"severity=(?P<sev>low|medium|high|critical)")
    MALICIOUS_RE = re.compile(r"verdict=(?P<verdict>malicious|suspicious|benign|unknown)")

    def __init__(
        self,
        *,
        model: str = "triage-primary",
        rules: HeuristicRules | None = None,
        max_evidence: int = 4,
    ) -> None:
        super().__init__(model=model)
        self.rules = rules or HeuristicRules()
        self.max_evidence = max_evidence

    async def complete(
        self,
        messages: Sequence[Mapping[str, str]],
        *,
        model: str | None = None,
        max_tokens: int = 1500,
        response_format_json: bool = True,
    ) -> Completion:
        self._record(messages, model)
        prompt = "\n".join(m.get("content", "") for m in messages)
        verdict = self._decide(prompt)
        text = json.dumps(verdict, sort_keys=True)
        return self._completion(text, prompt, model)

    # -- the "model" ------------------------------------------------------

    def _decide(self, prompt: str) -> dict[str, Any]:
        alert_ids = self.ALERT_ID_RE.findall(prompt)
        citations = [m.group("ref") for m in self.CITATION_RE.finditer(prompt)]
        techniques = set(self.TECHNIQUE_RE.findall(prompt))
        severities = set(self.SEVERITY_RE.findall(prompt))
        verdicts = set(self.MALICIOUS_RE.findall(prompt))
        lowered = prompt.lower()

        malicious_intel = "malicious" in verdicts
        suspicious_intel = "suspicious" in verdicts

        if techniques & self.rules.critical_techniques or (
            malicious_intel and "critical" in severities
        ):
            severity, confidence = "critical", 0.92
        elif techniques & self.rules.high_techniques or malicious_intel:
            severity, confidence = "high", 0.86
        elif suspicious_intel or "high" in severities:
            severity, confidence = "medium", 0.74
        elif any(marker in lowered for marker in self.rules.benign_rule_markers):
            severity, confidence = "low", 0.88
        else:
            severity, confidence = "low", 0.6

        evidence: list[dict[str, str]] = []
        for alert_id in alert_ids[: self.max_evidence]:
            evidence.append(
                {
                    "kind": "alert",
                    "ref": alert_id,
                    "note": f"alert supports a {severity} assessment",
                }
            )
        for citation in citations[:2]:
            evidence.append(
                {
                    "kind": "enrichment",
                    "ref": citation,
                    "note": "threat intel on an indicator in this incident",
                }
            )

        rationale = self._rationale(severity, sorted(techniques), malicious_intel, len(alert_ids))
        return {
            "severity": severity,
            "confidence": confidence,
            "rationale": rationale,
            "evidence": evidence,
        }

    def _rationale(
        self,
        severity: str,
        techniques: list[str],
        malicious_intel: bool,
        alert_count: int,
    ) -> str:
        parts = [f"{alert_count} correlated alerts assessed as {severity}."]
        if techniques:
            parts.append(f"ATT&CK techniques observed: {', '.join(techniques[:6])}.")
        if malicious_intel:
            parts.append("At least one indicator is rated malicious by threat intel.")
        if severity == "low":
            parts.append(
                "Activity matches an expected administrative or authorised pattern "
                "and no indicator is rated malicious."
            )
        return " ".join(parts)
