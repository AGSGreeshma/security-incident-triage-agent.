"""Citation validation and the routing table.

The two things an analyst has to be able to trust: that a citation points at
something real, and that the auto-close gate cannot be talked past.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from triage.assess.models import (
    Decision,
    EvidenceKind,
    EvidenceRef,
    TriageFailure,
    TriageResult,
    TriageVerdict,
    input_digest,
)
from triage.assess.validation import (
    AUTO_CLOSE_MIN_CONFIDENCE,
    MIN_DECISION_CONFIDENCE,
    NEVER_AUTO_CLOSE,
    CitationUniverse,
    apply_penalty,
    enrichment_penalty,
    failed_source_names,
    may_auto_close,
    route,
    validate_citations,
)
from triage.correlate.models import Incident
from triage.intel.models import (
    Enrichment,
    EnrichmentBundle,
    FailureKind,
    SourceFailure,
    TargetType,
    Verdict,
)
from triage.schemas.alert import Severity

NOW = datetime(2026, 3, 14, 9, 0, 0, tzinfo=UTC)


def incident(alert_ids: list[str] | None = None, **fields: object) -> Incident:
    ids = ["sysmon-1", "sysmon-2"] if alert_ids is None else alert_ids
    payload: dict[str, object] = {
        "id": "INC-test",
        "seed_alert_id": ids[0] if ids else "sysmon-1",
        "alert_ids": ids,
    }
    payload.update(fields)
    return Incident(**payload)  # type: ignore[arg-type]


def enrichment(raw_ref: str | None, *, source: str = "virustotal") -> Enrichment:
    return Enrichment(
        indicator="185.220.101.47",
        indicator_type=TargetType.IP,
        verdict=Verdict.MALICIOUS,
        score=0.9,
        source=source,
        fetched_at=NOW,
        raw_ref=raw_ref,
    )


def bundle(*records: Enrichment, failed: list[str] | None = None) -> EnrichmentBundle:
    return EnrichmentBundle(
        indicator="185.220.101.47",
        indicator_type=TargetType.IP,
        verdict=Verdict.MALICIOUS,
        score=0.9,
        fetched_at=NOW,
        records=list(records),
        sources_ok=[r.source for r in records],
        sources_failed=[
            SourceFailure(source=name, kind=FailureKind.TIMEOUT, detail="timed out")
            for name in (failed or [])
        ],
    )


def verdict(
    *,
    severity: Severity = Severity.HIGH,
    confidence: float = 0.9,
    evidence: list[EvidenceRef] | None = None,
) -> TriageVerdict:
    items = evidence
    if items is None:
        items = [EvidenceRef(kind=EvidenceKind.ALERT, ref="sysmon-1", note="because")]
    return TriageVerdict(
        severity=severity,
        confidence=confidence,
        rationale="a rationale",
        evidence=items,
    )


# --------------------------------------------------------------------------
# The contract
# --------------------------------------------------------------------------


class TestTheVerdictContract:
    def test_a_verdict_without_evidence_is_rejected(self) -> None:
        with pytest.raises(ValidationError, match="at least one piece of evidence"):
            TriageVerdict(
                severity=Severity.LOW,
                confidence=0.9,
                rationale="looks fine",
                evidence=[],
            )

    def test_a_verdict_with_no_evidence_key_at_all_is_rejected(self) -> None:
        with pytest.raises(ValidationError):
            TriageVerdict.model_validate(
                {"severity": "low", "confidence": 0.9, "rationale": "fine"}
            )

    def test_confidence_outside_zero_to_one_is_rejected(self) -> None:
        with pytest.raises(ValidationError):
            verdict(confidence=1.4)

    def test_an_unknown_severity_is_rejected(self) -> None:
        with pytest.raises(ValidationError):
            TriageVerdict.model_validate(
                {
                    "severity": "catastrophic",
                    "confidence": 0.9,
                    "rationale": "r",
                    "evidence": [{"kind": "alert", "ref": "sysmon-1"}],
                }
            )

    def test_extra_keys_are_rejected(self) -> None:
        # A model inventing a field is a model that has drifted from the
        # contract, and silently ignoring it hides the drift.
        with pytest.raises(ValidationError):
            TriageVerdict.model_validate(
                {
                    "severity": "low",
                    "confidence": 0.9,
                    "rationale": "r",
                    "evidence": [{"kind": "alert", "ref": "sysmon-1"}],
                    "auto_close": True,
                }
            )

    def test_a_blank_rationale_is_rejected(self) -> None:
        with pytest.raises(ValidationError):
            TriageVerdict(
                severity=Severity.LOW,
                confidence=0.9,
                rationale="   ",
                evidence=[EvidenceRef(kind=EvidenceKind.ALERT, ref="sysmon-1")],
            )

    def test_a_blank_citation_ref_is_rejected(self) -> None:
        with pytest.raises(ValidationError):
            EvidenceRef(kind=EvidenceKind.ALERT, ref="   ")

    def test_a_long_note_is_truncated_not_rejected(self) -> None:
        item = EvidenceRef(kind=EvidenceKind.ALERT, ref="sysmon-1", note="A" * 5000)
        assert len(item.note) <= 240


# --------------------------------------------------------------------------
# The citation universe
# --------------------------------------------------------------------------


class TestCitationUniverse:
    def test_it_is_built_from_this_incident_and_this_run(self) -> None:
        universe = CitationUniverse.from_run(
            incident(["a", "b"]),
            [bundle(enrichment("virustotal:ip:1.2.3.4@sha256:0123456789abcdef"))],
        )
        assert universe.alert_ids == frozenset({"a", "b"})
        assert universe.enrichment_refs == {"virustotal:ip:1.2.3.4@sha256:0123456789abcdef"}

    def test_a_record_without_a_raw_ref_is_not_citable(self) -> None:
        # No raw_ref means nothing was stored to go back to. Citing it would
        # produce a reference an analyst cannot follow.
        universe = CitationUniverse.from_run(incident(), [bundle(enrichment(None))])
        assert universe.enrichment_refs == frozenset()

    def test_alerts_from_another_incident_are_not_in_the_universe(self) -> None:
        universe = CitationUniverse.from_run(incident(["a"]), [])
        assert universe.kind_of("b") is None

    def test_kind_of_identifies_what_a_ref_is(self) -> None:
        universe = CitationUniverse.from_run(
            incident(["a"]), [bundle(enrichment("misp:ip:x@sha256:0000000000000000"))]
        )
        assert universe.kind_of("a") is EvidenceKind.ALERT
        assert universe.kind_of("misp:ip:x@sha256:0000000000000000") is EvidenceKind.ENRICHMENT
        assert universe.kind_of("nope") is None


class TestInventedCitations:
    def test_an_invented_alert_id_is_rejected(self) -> None:
        universe = CitationUniverse.from_run(incident(["sysmon-1"]), [])
        bad = verdict(
            evidence=[EvidenceRef(kind=EvidenceKind.ALERT, ref="sysmon-99999", note="n")]
        )
        outcome = validate_citations(bad, universe)
        assert outcome.ok is False
        assert "sysmon-99999" in outcome.reason()
        assert outcome.failure is TriageFailure.INVALID_CITATIONS

    def test_an_invented_enrichment_ref_is_rejected(self) -> None:
        universe = CitationUniverse.from_run(
            incident(["sysmon-1"]),
            [bundle(enrichment("virustotal:ip:1.2.3.4@sha256:0123456789abcdef"))],
        )
        bad = verdict(
            evidence=[
                EvidenceRef(
                    kind=EvidenceKind.ENRICHMENT,
                    ref="virustotal:ip:9.9.9.9@sha256:ffffffffffffffff",
                )
            ]
        )
        outcome = validate_citations(bad, universe)
        assert outcome.ok is False
        assert outcome.failure is TriageFailure.INVALID_CITATIONS

    def test_an_alert_id_from_a_different_incident_is_rejected(self) -> None:
        universe = CitationUniverse.from_run(incident(["sysmon-1"]), [])
        bad = verdict(evidence=[EvidenceRef(kind=EvidenceKind.ALERT, ref="sysmon-2")])
        assert validate_citations(bad, universe).ok is False

    def test_an_enrichment_ref_from_a_previous_run_is_rejected(self) -> None:
        # The evidence behind a stale ref was not re-fetched, so it is not
        # evidence for this verdict.
        previous = "virustotal:ip:1.2.3.4@sha256:aaaaaaaaaaaaaaaa"
        universe = CitationUniverse.from_run(
            incident(["sysmon-1"]),
            [bundle(enrichment("virustotal:ip:1.2.3.4@sha256:bbbbbbbbbbbbbbbb"))],
        )
        bad = verdict(evidence=[EvidenceRef(kind=EvidenceKind.ENRICHMENT, ref=previous)])
        assert validate_citations(bad, universe).ok is False

    def test_one_bad_citation_invalidates_the_whole_verdict(self) -> None:
        # Not "drop the bad one and keep the rest": a model that invented one
        # reference has demonstrated it will invent references, and the
        # remaining ones have not earned more trust than that.
        universe = CitationUniverse.from_run(incident(["sysmon-1"]), [])
        bad = verdict(
            evidence=[
                EvidenceRef(kind=EvidenceKind.ALERT, ref="sysmon-1"),
                EvidenceRef(kind=EvidenceKind.ALERT, ref="invented"),
            ]
        )
        assert validate_citations(bad, universe).ok is False

    def test_every_bad_citation_is_named_in_the_reason(self) -> None:
        universe = CitationUniverse.from_run(incident(["sysmon-1"]), [])
        bad = verdict(
            evidence=[
                EvidenceRef(kind=EvidenceKind.ALERT, ref="ghost-1"),
                EvidenceRef(kind=EvidenceKind.ALERT, ref="ghost-2"),
            ]
        )
        reason = validate_citations(bad, universe).reason()
        assert "ghost-1" in reason
        assert "ghost-2" in reason


class TestGoodCitations:
    def test_a_real_alert_citation_passes(self) -> None:
        universe = CitationUniverse.from_run(incident(["sysmon-1"]), [])
        outcome = validate_citations(verdict(), universe)
        assert outcome.ok is True
        assert [e.ref for e in outcome.evidence] == ["sysmon-1"]

    def test_a_real_enrichment_citation_passes(self) -> None:
        ref = "virustotal:ip:1.2.3.4@sha256:0123456789abcdef"
        universe = CitationUniverse.from_run(incident(["sysmon-1"]), [bundle(enrichment(ref))])
        good = verdict(evidence=[EvidenceRef(kind=EvidenceKind.ENRICHMENT, ref=ref)])
        assert validate_citations(good, universe).ok is True

    def test_a_mislabelled_but_real_ref_is_repaired_not_rejected(self) -> None:
        # The evidence exists; only the tag is wrong. Escalating a correct
        # verdict over a cosmetic slip teaches analysts to ignore escalations.
        universe = CitationUniverse.from_run(incident(["sysmon-1"]), [])
        mislabelled = verdict(
            evidence=[EvidenceRef(kind=EvidenceKind.ENRICHMENT, ref="sysmon-1")]
        )
        outcome = validate_citations(mislabelled, universe)
        assert outcome.ok is True
        assert outcome.evidence[0].kind is EvidenceKind.ALERT
        assert outcome.repairs

    def test_a_duplicate_citation_is_collapsed(self) -> None:
        universe = CitationUniverse.from_run(incident(["sysmon-1"]), [])
        dupes = verdict(
            evidence=[
                EvidenceRef(kind=EvidenceKind.ALERT, ref="sysmon-1", note="one"),
                EvidenceRef(kind=EvidenceKind.ALERT, ref="sysmon-1", note="again"),
            ]
        )
        outcome = validate_citations(dupes, universe)
        assert len(outcome.evidence) == 1

    def test_whitespace_around_a_ref_does_not_break_it(self) -> None:
        universe = CitationUniverse.from_run(incident(["sysmon-1"]), [])
        padded = verdict(evidence=[EvidenceRef(kind=EvidenceKind.ALERT, ref="  sysmon-1  ")])
        assert validate_citations(padded, universe).ok is True


class TestNothingToCite:
    def test_an_empty_universe_cannot_be_cited_against(self) -> None:
        universe = CitationUniverse()
        outcome = validate_citations(verdict(), universe)
        assert outcome.ok is False
        assert outcome.failure is TriageFailure.NO_EVIDENCE


# --------------------------------------------------------------------------
# Confidence
# --------------------------------------------------------------------------


class TestConfidencePenalty:
    def test_a_complete_bundle_carries_no_penalty(self) -> None:
        assert enrichment_penalty([bundle(enrichment("x@sha256:0000000000000000"))]) == 0.0

    def test_one_failed_source_of_two_costs_a_quarter(self) -> None:
        one_down = bundle(enrichment("x@sha256:0000000000000000"), failed=["abuseipdb"])
        assert enrichment_penalty([one_down]) == pytest.approx(0.25)

    def test_every_source_down_costs_the_full_half(self) -> None:
        all_down = bundle(failed=["virustotal", "abuseipdb", "misp"])
        assert enrichment_penalty([all_down]) == pytest.approx(0.5)

    def test_the_worst_indicator_sets_the_penalty(self) -> None:
        # Not the average: one indicator nobody could check is a hole in the
        # picture however well the others resolved.
        clean = bundle(enrichment("x@sha256:0000000000000000"))
        broken = bundle(failed=["virustotal", "abuseipdb"])
        assert enrichment_penalty([clean, broken]) == pytest.approx(0.5)

    def test_no_enrichment_at_all_is_no_penalty_here(self) -> None:
        # "Nothing to check" is not "could not check". The graph marks a run
        # with zero indicators as complete, which this reflects.
        assert enrichment_penalty([]) == 0.0

    def test_the_penalty_is_subtracted_not_multiplied(self) -> None:
        assert apply_penalty(0.9, 0.25) == pytest.approx(0.65)

    def test_confidence_cannot_go_below_zero(self) -> None:
        assert apply_penalty(0.3, 0.5) == 0.0

    def test_confidence_cannot_go_above_one(self) -> None:
        assert apply_penalty(1.0, 0.0) == 1.0

    def test_a_negative_penalty_cannot_raise_confidence(self) -> None:
        assert apply_penalty(0.5, -0.4) == pytest.approx(0.5)

    def test_failed_source_names_are_collected_and_sorted(self) -> None:
        bundles = [bundle(failed=["misp"]), bundle(failed=["abuseipdb", "misp"])]
        assert failed_source_names(bundles) == ["abuseipdb", "misp"]


# --------------------------------------------------------------------------
# Routing
# --------------------------------------------------------------------------


class TestAutoCloseGate:
    def test_low_and_confident_on_complete_intel_auto_closes(self) -> None:
        routing = route(Severity.LOW, 0.9, enrichment_complete=True, evidence_count=2)
        assert routing.decision is Decision.AUTO_CLOSE
        assert routing.reason

    @pytest.mark.parametrize("severity", sorted(NEVER_AUTO_CLOSE, key=lambda s: s.rank))
    def test_high_and_critical_never_auto_close(self, severity: Severity) -> None:
        for confidence in (0.8, 0.95, 1.0):
            routing = route(
                severity, confidence, enrichment_complete=True, evidence_count=5
            )
            assert routing.decision is not Decision.AUTO_CLOSE
            assert routing.decision is Decision.NEEDS_ACTION

    def test_medium_is_reviewed_not_closed(self) -> None:
        routing = route(Severity.MEDIUM, 1.0, enrichment_complete=True, evidence_count=3)
        assert routing.decision is Decision.NEEDS_ACTION

    def test_low_but_unconfident_goes_to_a_human(self) -> None:
        routing = route(
            Severity.LOW,
            AUTO_CLOSE_MIN_CONFIDENCE - 0.01,
            enrichment_complete=True,
            evidence_count=2,
        )
        assert routing.decision is Decision.NEEDS_HUMAN

    def test_low_on_incomplete_intel_goes_to_a_human(self) -> None:
        # A source that did not answer is not a source that said "clean".
        routing = route(Severity.LOW, 1.0, enrichment_complete=False, evidence_count=2)
        assert routing.decision is Decision.NEEDS_HUMAN
        assert "incomplete" in routing.reason

    def test_no_evidence_goes_to_a_human_whatever_the_severity(self) -> None:
        routing = route(Severity.LOW, 1.0, enrichment_complete=True, evidence_count=0)
        assert routing.decision is Decision.NEEDS_HUMAN

    def test_below_the_decision_floor_goes_to_a_human(self) -> None:
        routing = route(
            Severity.CRITICAL,
            MIN_DECISION_CONFIDENCE - 0.01,
            enrichment_complete=True,
            evidence_count=4,
        )
        assert routing.decision is Decision.NEEDS_HUMAN

    def test_the_auto_close_bar_is_higher_than_the_decision_floor(self) -> None:
        assert AUTO_CLOSE_MIN_CONFIDENCE > MIN_DECISION_CONFIDENCE

    def test_the_predicate_agrees_with_the_router(self) -> None:
        for severity in Severity:
            for confidence in (0.0, 0.5, 0.79, 0.8, 0.99):
                for complete in (True, False):
                    predicted = may_auto_close(
                        severity, confidence, enrichment_complete=complete
                    )
                    routed = route(
                        severity,
                        confidence,
                        enrichment_complete=complete,
                        evidence_count=2,
                    ).decision
                    assert predicted == (routed is Decision.AUTO_CLOSE)

    def test_a_penalised_confidence_can_cross_the_line(self) -> None:
        # This is the point of the penalty: it must be able to change the
        # decision, not merely decorate it.
        raw = 0.95
        assert route(
            Severity.LOW, raw, enrichment_complete=True, evidence_count=2
        ).decision is Decision.AUTO_CLOSE
        penalised = apply_penalty(raw, 0.25)
        assert route(
            Severity.LOW, penalised, enrichment_complete=True, evidence_count=2
        ).decision is Decision.NEEDS_HUMAN


# --------------------------------------------------------------------------
# The result record
# --------------------------------------------------------------------------


class TestInputDigest:
    def test_the_same_input_gives_the_same_digest(self) -> None:
        assert input_digest("INC-1", ["a", "b"]) == input_digest("INC-1", ["a", "b"])

    def test_alert_order_does_not_change_the_digest(self) -> None:
        assert input_digest("INC-1", ["a", "b"]) == input_digest("INC-1", ["b", "a"])

    def test_a_new_alert_changes_the_digest(self) -> None:
        assert input_digest("INC-1", ["a"]) != input_digest("INC-1", ["a", "b"])

    def test_a_different_incident_changes_the_digest(self) -> None:
        assert input_digest("INC-1", ["a"]) != input_digest("INC-2", ["a"])

    def test_different_enrichment_changes_the_digest(self) -> None:
        assert input_digest("INC-1", ["a"], enrichment_refs=["r1"]) != input_digest(
            "INC-1", ["a"], enrichment_refs=["r2"]
        )

    def test_the_digest_is_a_fixed_width_hex_string(self) -> None:
        digest = input_digest("INC-1", ["a"])
        assert len(digest) == 32
        assert all(c in "0123456789abcdef" for c in digest)


class TestTriageResult:
    def test_enrichment_incomplete_is_the_inverse_of_complete(self) -> None:
        result = TriageResult(
            incident_id="INC-1",
            decision=Decision.NEEDS_HUMAN,
            severity=Severity.LOW,
            confidence=0.5,
            model_confidence=0.5,
            enrichment_complete=False,
        )
        assert result.enrichment_incomplete is True
        assert result.escalated is True

    def test_the_summary_line_flags_incomplete_enrichment(self) -> None:
        result = TriageResult(
            incident_id="INC-1",
            decision=Decision.NEEDS_HUMAN,
            severity=Severity.HIGH,
            confidence=0.4,
            model_confidence=0.9,
            confidence_penalty=0.5,
            enrichment_complete=False,
        )
        assert "enrichment incomplete" in result.summary_line()

    def test_an_auto_close_is_not_an_escalation(self) -> None:
        result = TriageResult(
            incident_id="INC-1",
            decision=Decision.AUTO_CLOSE,
            severity=Severity.LOW,
            confidence=0.9,
            model_confidence=0.9,
            reason="benign",
        )
        assert result.escalated is False
