"""The triage output contract.

``TriageVerdict`` is what the model must produce. Everything on it is
structured, and ``evidence`` is the part that matters: a severity without a
citation is an opinion, and this system is built so an analyst can check the
reasoning rather than trust it. The validator in ``validation.py`` enforces
that every citation resolves to something that actually exists in this run.

``TriageResult`` is what the system records: the verdict, the decision it led
to, what it cost, and - importantly - how confident the system is *after*
accounting for enrichment that failed. The model's own confidence is kept
alongside, because the two differing is information.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Sequence
from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from triage.schemas.alert import Severity

#: A model that writes an essay is not citing, it is narrating.
MAX_NOTE_CHARS = 240
MAX_RATIONALE_CHARS = 1200
MAX_EVIDENCE_ITEMS = 20


class Decision(StrEnum):
    """Where an incident goes after triage."""

    AUTO_CLOSE = "auto_close"
    NEEDS_ACTION = "needs_action"
    NEEDS_HUMAN = "needs_human"


class EvidenceKind(StrEnum):
    ALERT = "alert"
    ENRICHMENT = "enrichment"


class EvidenceRef(BaseModel):
    """One citation. ``ref`` must resolve inside this run or it is rejected."""

    model_config = ConfigDict(extra="forbid")

    kind: EvidenceKind
    #: An alert id from this incident, or an enrichment ``raw_ref``.
    ref: str = Field(min_length=1)
    #: The model's own words about why this supports the verdict. Model-written,
    #: not copied from an alert, so it is safe to store and show.
    note: str = ""

    @field_validator("ref")
    @classmethod
    def _strip(cls, value: str) -> str:
        text = value.strip()
        if not text:
            raise ValueError("citation ref cannot be blank")
        return text

    @field_validator("note")
    @classmethod
    def _trim_note(cls, value: str) -> str:
        text = " ".join(str(value).split())
        return text[:MAX_NOTE_CHARS]


class TriageVerdict(BaseModel):
    """The model's structured answer. Parsed from JSON, never from prose."""

    model_config = ConfigDict(extra="forbid")

    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    rationale: str = Field(min_length=1)
    evidence: list[EvidenceRef] = Field(default_factory=list)

    @field_validator("rationale")
    @classmethod
    def _trim_rationale(cls, value: str) -> str:
        text = " ".join(str(value).split())
        if not text:
            raise ValueError("rationale cannot be blank")
        return text[:MAX_RATIONALE_CHARS]

    @field_validator("evidence")
    @classmethod
    def _cap_evidence(cls, value: list[EvidenceRef]) -> list[EvidenceRef]:
        return value[:MAX_EVIDENCE_ITEMS]

    @model_validator(mode="after")
    def _evidence_required(self) -> TriageVerdict:
        # Empty evidence is rejected at the contract level, before the
        # citation validator even runs. A verdict with nothing behind it is
        # not a cheaper verdict, it is a different kind of object.
        if not self.evidence:
            raise ValueError("a verdict must cite at least one piece of evidence")
        return self

    def alert_refs(self) -> list[str]:
        return [e.ref for e in self.evidence if e.kind is EvidenceKind.ALERT]

    def enrichment_refs(self) -> list[str]:
        return [e.ref for e in self.evidence if e.kind is EvidenceKind.ENRICHMENT]


class TriageFailure(StrEnum):
    """Why triage could not produce a usable verdict."""

    GATEWAY_UNAVAILABLE = "gateway_unavailable"
    MALFORMED_OUTPUT = "malformed_output"
    INVALID_CITATIONS = "invalid_citations"
    NO_EVIDENCE = "no_evidence"
    SCHEMA_VIOLATION = "schema_violation"
    INTERNAL_ERROR = "internal_error"


class TriageResult(BaseModel):
    """What the system records for one incident, one run."""

    model_config = ConfigDict(extra="forbid")

    incident_id: str
    decision: Decision
    severity: Severity
    #: Confidence after the enrichment penalty is applied. This is the number
    #: any downstream gate must read.
    confidence: float = Field(ge=0.0, le=1.0)
    #: What the model claimed before the penalty. Kept because the gap between
    #: the two is the cost of degraded enrichment, and it should be visible.
    model_confidence: float = Field(ge=0.0, le=1.0)
    confidence_penalty: float = Field(default=0.0, ge=0.0, le=1.0)
    rationale: str = ""
    evidence: list[EvidenceRef] = Field(default_factory=list)

    #: Enrichment state, copied from the bundle so the record stands alone.
    enrichment_complete: bool = True
    failed_sources: list[str] = Field(default_factory=list)
    indicators_enriched: int = 0

    #: Set when the decision is needs_human or auto_close.
    reason: str = ""
    failure: TriageFailure | None = None
    validation_errors: list[str] = Field(default_factory=list)

    #: Provenance.
    model_requested: str = ""
    model_used: str = ""
    #: The provider model behind the logical name - "openai/gpt-4.1" - when
    #: the gateway reported one. Empty for the fake model, and for verdicts
    #: written before this was recorded. See DECISIONS D87.
    provider_model: str = ""
    used_fallback: bool = False
    attempts: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cost_usd: float = 0.0
    latency_ms: float = 0.0
    trace_id: str | None = None

    #: Identity of the input this verdict describes. Re-triaging an unchanged
    #: incident produces the same digest, which is what makes storage
    #: idempotent; a changed alert set produces a different one.
    input_digest: str = ""
    created_at: datetime | None = None

    @property
    def enrichment_incomplete(self) -> bool:
        return not self.enrichment_complete

    @property
    def escalated(self) -> bool:
        return self.decision is not Decision.AUTO_CLOSE

    def summary_line(self) -> str:
        flag = "  [enrichment incomplete]" if self.enrichment_incomplete else ""
        return (
            f"{self.incident_id}  {self.decision.value:<12} "
            f"{self.severity.value:<8} confidence={self.confidence:.2f}{flag}"
        )


def input_digest(
    incident_id: str,
    alert_ids: Iterable[str],
    *,
    enrichment_refs: Iterable[str] = (),
) -> str:
    """Stable identity of a triage input.

    Covers the incident and its alert set. Enrichment refs are included when
    given, so a materially different enrichment picture also counts as a new
    input. Both are sorted, because membership is a set, not a sequence.
    """
    payload = "\x00".join(
        [
            incident_id,
            ",".join(sorted(set(alert_ids))),
            ",".join(sorted(set(enrichment_refs))),
        ]
    )
    return hashlib.sha256(payload.encode()).hexdigest()[:32]


def parse_verdict(payload: Any) -> TriageVerdict:
    """Validate a decoded JSON payload into a verdict.

    Raises ``pydantic.ValidationError``; the graph converts that into a
    retry and then into needs_human. It never reaches a caller.
    """
    return TriageVerdict.model_validate(payload)


def evidence_from(items: Sequence[Any]) -> list[EvidenceRef]:
    return [EvidenceRef.model_validate(item) for item in items]
