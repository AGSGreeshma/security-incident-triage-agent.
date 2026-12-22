"""Triage verdicts in the audit chain.

The brief for this step was "payload hashes only", and that is what most of
these tests check: that the rationale and the citation notes - the two
model-written strings on a verdict - appear in the chain as digests and never
as text, and that everything else in the payload is an identifier or a number.

The last class checks the failure behaviour. A verdict that reaches Postgres
but not the chain is a gap, and the gap must be loud in the logs and invisible
to the caller: losing the verdict as well would be the worse outcome.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from triage.assess.audit import (
    TRIAGE_ACTOR,
    evidence_digest,
    record_triage,
    triage_payload,
)
from triage.assess.models import Decision, EvidenceKind, EvidenceRef, TriageFailure, TriageResult
from triage.audit.chain import sha256_hex
from triage.audit.models import EventKind, build_payload
from triage.audit.repository import InMemoryAuditLog
from triage.respond.models import is_agent_actor
from triage.schemas.alert import Severity

RATIONALE = (
    "Three hosts beaconed to 185.220.101.47 within four minutes, and "
    "VirusTotal reports the destination as malicious."
)


def verdict(**overrides: object) -> TriageResult:
    base: dict[str, object] = {
        "incident_id": "INC-audit0001",
        "decision": Decision.NEEDS_ACTION,
        "severity": Severity.CRITICAL,
        "confidence": 0.91,
        "model_confidence": 0.95,
        "confidence_penalty": 0.04,
        "rationale": RATIONALE,
        "evidence": [
            EvidenceRef(kind=EvidenceKind.ALERT, ref="a-001", note="the first beacon"),
            EvidenceRef(
                kind=EvidenceKind.ENRICHMENT,
                ref="virustotal:ip:185.220.101.47@sha256:0123456789abcdef",
                note="malicious, 31 of 70 engines",
            ),
        ],
        "enrichment_complete": True,
        "indicators_enriched": 4,
        "model_requested": "triage-primary",
        "model_used": "gpt-4.1",
        "attempts": 1,
        "prompt_tokens": 2100,
        "completion_tokens": 240,
        "cost_usd": 0.00612345,
        "latency_ms": 4312.77,
        "trace_id": "943c0596-20a9-462e-8891-a2e73103e3da",
        "input_digest": "d4c3b2a1" * 8,
        "created_at": datetime.now(tz=UTC),
    }
    base.update(overrides)
    return TriageResult(**base)  # type: ignore[arg-type]


class TestPayloadCarriesNoProse:
    def test_the_rationale_is_not_in_the_payload(self) -> None:
        payload = triage_payload(verdict())
        assert RATIONALE not in str(payload)

    def test_no_fragment_of_the_rationale_is_in_the_payload(self) -> None:
        """Not even a sentence of it. Truncation is not redaction."""
        payload = str(triage_payload(verdict()))
        for word in ("beaconed", "VirusTotal", "destination", "malicious"):
            assert word not in payload

    def test_the_rationale_is_there_as_a_hash(self) -> None:
        payload = triage_payload(verdict())
        assert payload["rationale_sha256"] == sha256_hex(RATIONALE)

    def test_the_hash_commits_to_the_exact_text(self) -> None:
        a = triage_payload(verdict())["rationale_sha256"]
        b = triage_payload(verdict(rationale=RATIONALE + "."))["rationale_sha256"]
        assert a != b

    def test_an_empty_rationale_hashes_to_nothing_rather_than_to_the_empty_string(self) -> None:
        """``sha256("")`` is a real hash and would read as "there was a
        rationale". An absent one is recorded as absent."""
        assert triage_payload(verdict(rationale=""))["rationale_sha256"] == ""

    def test_the_rationale_length_is_recorded(self) -> None:
        """Enough to tell "the model said nothing" from "the model wrote a
        paragraph" without storing the paragraph."""
        assert triage_payload(verdict())["rationale_chars"] == len(RATIONALE)

    def test_citation_notes_are_not_in_the_payload(self) -> None:
        payload = str(triage_payload(verdict()))
        assert "the first beacon" not in payload
        assert "31 of 70 engines" not in payload

    def test_the_failure_reason_prose_is_not_in_the_payload(self) -> None:
        result = verdict(
            decision=Decision.NEEDS_HUMAN,
            failure=TriageFailure.GATEWAY_UNAVAILABLE,
            reason="connection refused talking to http://localhost:4000",
            rationale="",
            evidence=[],
            confidence=0.0,
            model_confidence=0.0,
        )
        payload = triage_payload(result)
        assert "connection refused" not in str(payload)
        assert payload["failure"] == "gateway_unavailable"

    def test_validation_errors_are_counted_not_quoted(self) -> None:
        result = verdict(
            validation_errors=["citation 'a-999' is not on this incident"],
        )
        payload = triage_payload(result)
        assert payload["validation_error_count"] == 1
        assert "a-999" not in str(payload)


class TestPayloadCarriesTheDecision:
    @pytest.mark.parametrize(
        "field,expected",
        [
            ("incident_id", "INC-audit0001"),
            ("decision", "needs_action"),
            ("severity", "critical"),
            ("evidence_count", 2),
            ("evidence_alerts", 1),
            ("evidence_enrichment", 1),
            ("indicators_enriched", 4),
            ("enrichment_complete", True),
            ("model_used", "gpt-4.1"),
            ("used_fallback", False),
            ("attempts", 1),
        ],
    )
    def test_the_field_is_recorded(self, field: str, expected: object) -> None:
        assert triage_payload(verdict())[field] == expected

    def test_the_confidence_penalty_is_recorded_separately(self) -> None:
        """The console shows the penalty; the chain records that it was
        applied, so a later argument about why confidence was 0.91 and not
        0.95 has an answer."""
        payload = triage_payload(verdict())
        assert payload["confidence"] == pytest.approx(0.91)
        assert payload["model_confidence"] == pytest.approx(0.95)
        assert payload["confidence_penalty"] == pytest.approx(0.04)

    def test_the_input_digest_ties_the_verdict_to_what_it_judged(self) -> None:
        assert triage_payload(verdict())["input_digest"] == "d4c3b2a1" * 8

    def test_failed_sources_are_named_and_sorted(self) -> None:
        payload = triage_payload(verdict(failed_sources=["virustotal", "abuseipdb"]))
        assert payload["failed_sources"] == ["abuseipdb", "virustotal"]

    def test_the_trace_id_is_recorded(self) -> None:
        payload = triage_payload(verdict())
        assert payload["trace_id"] == "943c0596-20a9-462e-8891-a2e73103e3da"


class TestEvidenceDigest:
    def test_the_same_citations_digest_the_same(self) -> None:
        assert evidence_digest(verdict()) == evidence_digest(verdict())

    def test_reordering_the_citations_changes_the_digest(self) -> None:
        original = verdict()
        reordered = verdict(evidence=list(reversed(original.evidence)))
        assert evidence_digest(original) != evidence_digest(reordered)

    def test_changing_a_ref_changes_the_digest(self) -> None:
        original = verdict()
        swapped = verdict(
            evidence=[
                EvidenceRef(kind=EvidenceKind.ALERT, ref="a-002", note="the first beacon"),
                original.evidence[1],
            ]
        )
        assert evidence_digest(original) != evidence_digest(swapped)

    def test_changing_only_a_note_changes_the_digest(self) -> None:
        """The note is the model's reasoning about that citation. Editing it
        afterwards is editing the verdict."""
        original = verdict()
        renoted = verdict(
            evidence=[
                EvidenceRef(kind=EvidenceKind.ALERT, ref="a-001", note="something else"),
                original.evidence[1],
            ]
        )
        assert evidence_digest(original) != evidence_digest(renoted)

    def test_no_citations_still_digests(self) -> None:
        assert len(evidence_digest(verdict(evidence=[], decision=Decision.NEEDS_HUMAN))) == 64


class TestThePayloadIsAcceptable:
    def test_the_audit_log_accepts_it(self) -> None:
        """``build_payload`` is the gate every audit write passes. A payload
        this module builds must never be one it refuses."""
        assert build_payload(triage_payload(verdict()))

    def test_a_rationale_that_looks_like_a_credential_is_still_accepted(self) -> None:
        """A model that writes "the alert contained api_key=sk-live-..." would
        make an audit payload carrying that text illegal. Hashing the
        rationale is what keeps the chain writable as well as clean."""
        risky = verdict(rationale="the alert quoted api_key=sk-live-not-a-real-key")
        payload = triage_payload(risky)
        assert build_payload(payload)
        assert "sk-live" not in str(payload)

    def test_a_very_long_rationale_does_not_overflow_the_payload(self) -> None:
        payload = triage_payload(verdict(rationale="x" * 5000))
        assert build_payload(payload)
        assert payload["rationale_chars"] == 5000


class TestRecording:
    async def test_the_entry_lands_in_the_chain(self) -> None:
        audit = InMemoryAuditLog()
        seq = await record_triage(audit, verdict())
        assert seq is not None
        entry = await audit.head()
        assert entry is not None
        assert entry.kind is EventKind.TRIAGE_COMPLETED

    async def test_the_entry_is_filed_under_the_incident(self) -> None:
        audit = InMemoryAuditLog()
        await record_triage(audit, verdict())
        entries = await audit.entries(incident_id="INC-audit0001")
        assert [e.kind for e in entries] == [EventKind.TRIAGE_COMPLETED]

    async def test_the_author_is_a_service_identity(self) -> None:
        audit = InMemoryAuditLog()
        await record_triage(audit, verdict())
        head = await audit.head()
        assert head is not None
        assert head.actor == TRIAGE_ACTOR
        assert is_agent_actor(head.actor), "triage must never be able to approve"

    async def test_the_chain_still_verifies(self) -> None:
        audit = InMemoryAuditLog()
        for n in range(3):
            await record_triage(audit, verdict(incident_id=f"INC-chain{n:04d}"))
        assert (await audit.verify()).ok

    async def test_no_audit_log_is_not_an_error(self) -> None:
        """``--dry-run`` and the tests pass ``None``; triage still runs."""
        assert await record_triage(None, verdict()) is None

    async def test_an_unwritable_chain_does_not_lose_the_verdict(self) -> None:
        class Broken(InMemoryAuditLog):
            async def append(self, *args: object, **kwargs: object):  # type: ignore[override]
                raise RuntimeError("the audit database is unreachable")

        assert await record_triage(Broken(), verdict()) is None

    async def test_two_verdicts_for_one_incident_are_two_entries(self) -> None:
        """Triage is re-runnable, and a second verdict does not replace the
        first in the chain. It cannot: the chain is append-only."""
        audit = InMemoryAuditLog()
        await record_triage(audit, verdict())
        await record_triage(audit, verdict(confidence=0.5, model_confidence=0.5))
        entries = await audit.entries(incident_id="INC-audit0001")
        assert len(entries) == 2
        assert entries[0].payload_hash != entries[1].payload_hash
