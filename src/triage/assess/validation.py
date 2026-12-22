"""Citation validation and decision routing.

Two jobs, both deliberately pure functions with no I/O, because they are the
parts an analyst has to be able to trust and a reviewer has to be able to read.

**Citations.** A model that cites `sysmon-00042` when no such alert exists has
not made a small error - it has produced a verdict backed by nothing, phrased
so it looks backed by something. ``validate_citations`` compares every ref
against the universe of things that actually exist in this run: the alert ids
of this incident, and the ``raw_ref`` values the enrichment calls returned
*this time*. A ref from a previous run is not in the universe either, because
the evidence behind it was not re-fetched.

**Routing.** ``route`` decides auto_close / needs_action / needs_human from the
verdict and the enrichment state. It is a table, not a judgement call, so the
rules can be read off the code and tested one by one. The rule that matters
most: an incident is auto-closed only when it is low severity, the model is
confident, and enrichment was complete. High and critical can never be
auto-closed, and that is enforced here rather than trusted to the prompt.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field

from triage.assess.models import (
    Decision,
    EvidenceKind,
    EvidenceRef,
    TriageFailure,
    TriageVerdict,
)
from triage.correlate.models import Incident
from triage.intel.models import EnrichmentBundle
from triage.schemas.alert import Severity

#: Below this, the system does not claim to have decided anything.
MIN_DECISION_CONFIDENCE = 0.60

#: Closing an incident unattended is the one irreversible-ish action triage can
#: take on its own, so it asks for more than a bare majority of belief.
AUTO_CLOSE_MIN_CONFIDENCE = 0.80

#: Incident severities that may never be auto-closed, whatever the confidence.
NEVER_AUTO_CLOSE: frozenset[Severity] = frozenset({Severity.HIGH, Severity.CRITICAL})


@dataclass(frozen=True)
class CitationUniverse:
    """Everything a verdict in this run is allowed to cite."""

    alert_ids: frozenset[str] = field(default_factory=frozenset)
    enrichment_refs: frozenset[str] = field(default_factory=frozenset)

    @classmethod
    def from_run(
        cls,
        incident: Incident,
        bundles: Iterable[EnrichmentBundle] = (),
    ) -> CitationUniverse:
        refs: set[str] = set()
        for bundle in bundles:
            refs.update(bundle.citations)
        return cls(alert_ids=frozenset(incident.alert_ids), enrichment_refs=frozenset(refs))

    @property
    def size(self) -> int:
        return len(self.alert_ids) + len(self.enrichment_refs)

    def kind_of(self, ref: str) -> EvidenceKind | None:
        if ref in self.alert_ids:
            return EvidenceKind.ALERT
        if ref in self.enrichment_refs:
            return EvidenceKind.ENRICHMENT
        return None


@dataclass(frozen=True)
class ValidationOutcome:
    """The result of checking one verdict's citations."""

    errors: tuple[str, ...] = ()
    #: Evidence with the ``kind`` corrected where the ref was real but
    #: mislabelled. Empty when ``errors`` is non-empty.
    evidence: tuple[EvidenceRef, ...] = ()
    repairs: tuple[str, ...] = ()

    @property
    def ok(self) -> bool:
        return not self.errors

    @property
    def failure(self) -> TriageFailure | None:
        if self.ok:
            return None
        if any(e.startswith("no evidence") for e in self.errors):
            return TriageFailure.NO_EVIDENCE
        return TriageFailure.INVALID_CITATIONS

    def reason(self) -> str:
        return "; ".join(self.errors)


def validate_citations(
    verdict: TriageVerdict,
    universe: CitationUniverse,
) -> ValidationOutcome:
    """Check every citation against what exists in this run.

    A ref that exists under the other kind is repaired rather than rejected:
    the evidence is real and only the label is wrong, and escalating a correct
    verdict over a mislabelled tag would train analysts to ignore escalations.
    A ref that exists nowhere is rejected - that is an invention.
    """
    if not verdict.evidence:
        return ValidationOutcome(errors=("no evidence cited",))

    if universe.size == 0:
        # Nothing exists to cite, so nothing can be cited. This is a bug
        # upstream (an empty incident reached triage), not a model failure,
        # but it must not pass as a validated verdict.
        return ValidationOutcome(errors=("no evidence cited: nothing citable in this run",))

    errors: list[str] = []
    repairs: list[str] = []
    checked: list[EvidenceRef] = []
    seen: set[tuple[str, str]] = set()

    for item in verdict.evidence:
        actual = universe.kind_of(item.ref)
        if actual is None:
            errors.append(f"cited {item.kind.value} {item.ref!r} does not exist in this run")
            continue
        if actual is not item.kind:
            repairs.append(f"{item.ref!r} cited as {item.kind.value}, recorded as {actual.value}")
        key = (actual.value, item.ref)
        if key in seen:
            continue
        seen.add(key)
        checked.append(item.model_copy(update={"kind": actual}))

    if errors:
        return ValidationOutcome(errors=tuple(errors))
    if not checked:  # pragma: no cover - unreachable while errors is empty
        return ValidationOutcome(errors=("no evidence cited",))
    return ValidationOutcome(evidence=tuple(checked), repairs=tuple(repairs))


def apply_penalty(model_confidence: float, penalty: float) -> float:
    """Confidence after the enrichment penalty, clamped to [0, 1].

    Subtractive, not multiplicative: a model claiming 0.95 on half-missing
    intel should land near the "look at this" line, and multiplying would let
    high confidence survive the discount.
    """
    return round(max(0.0, min(1.0, model_confidence - max(0.0, penalty))), 4)


def enrichment_penalty(bundles: Sequence[EnrichmentBundle]) -> float:
    """The worst penalty across the indicators enriched for this incident.

    Worst, not mean: if one indicator could not be checked at all, the picture
    has a hole in it regardless of how well the others resolved.
    """
    if not bundles:
        return 0.0
    return round(max(b.confidence_penalty for b in bundles), 3)


def failed_source_names(bundles: Iterable[EnrichmentBundle]) -> list[str]:
    names: set[str] = set()
    for bundle in bundles:
        names.update(f.source for f in bundle.sources_failed)
    return sorted(names)


@dataclass(frozen=True)
class Routing:
    decision: Decision
    reason: str


def route(
    severity: Severity,
    confidence: float,
    *,
    enrichment_complete: bool,
    evidence_count: int,
) -> Routing:
    """Map a validated verdict onto a decision.

    ``confidence`` must already have the enrichment penalty applied: the whole
    point of the penalty is that it moves incidents across these lines.
    """
    if evidence_count <= 0:
        return Routing(Decision.NEEDS_HUMAN, "no evidence supports the verdict")

    if confidence < MIN_DECISION_CONFIDENCE:
        detail = " (enrichment incomplete)" if not enrichment_complete else ""
        return Routing(
            Decision.NEEDS_HUMAN,
            f"confidence {confidence:.2f} is below the {MIN_DECISION_CONFIDENCE:.2f} "
            f"threshold for an automated decision{detail}",
        )

    if severity in NEVER_AUTO_CLOSE:
        return Routing(
            Decision.NEEDS_ACTION,
            f"{severity.value} severity always goes to an analyst for containment",
        )

    if severity is Severity.MEDIUM:
        return Routing(
            Decision.NEEDS_ACTION,
            "medium severity is reviewed rather than closed",
        )

    # Low severity from here down.
    if not enrichment_complete:
        return Routing(
            Decision.NEEDS_HUMAN,
            "looks low severity, but enrichment incomplete: not closing on partial intel",
        )
    if confidence < AUTO_CLOSE_MIN_CONFIDENCE:
        return Routing(
            Decision.NEEDS_HUMAN,
            f"low severity but confidence {confidence:.2f} is below the "
            f"{AUTO_CLOSE_MIN_CONFIDENCE:.2f} needed to close unattended",
        )
    return Routing(
        Decision.AUTO_CLOSE,
        f"low severity with confidence {confidence:.2f} on complete enrichment "
        f"across {evidence_count} cited item(s)",
    )


def may_auto_close(severity: Severity, confidence: float, *, enrichment_complete: bool) -> bool:
    """Standalone predicate, so the gate can be asserted without routing."""
    return (
        severity is Severity.LOW
        and enrichment_complete
        and confidence >= AUTO_CLOSE_MIN_CONFIDENCE
    )
