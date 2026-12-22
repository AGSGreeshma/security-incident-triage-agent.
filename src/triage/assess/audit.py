"""The bridge from a triage verdict to the audit chain.

The chain is the record of what the system decided, not a second copy of what
it decided it about. So this module writes *identifiers, scalars and hashes*:
the incident id, the decision, the severity, the confidence and its penalty,
the model and what it cost - plus a SHA-256 of the rationale and a digest over
the citation list.

Nothing model-written and nothing alert-derived goes in as text. The rationale
is the model's own prose and the citation notes are too; both are shown in the
console, read from ``triage_results``, where they are already typed and
escaped. In the audit log they appear only as hashes, so an investigator can
prove the stored rationale is the one that was decided on without the chain
itself carrying free text that was never meant to be read as a record.

``build_payload`` in :mod:`triage.audit.models` would reject a credential or an
over-long string anyway; this module's job is to not hand it one.
"""

from __future__ import annotations

from triage.assess.models import TriageResult
from triage.audit.chain import canonical_json, sha256_hex
from triage.audit.models import EventKind
from triage.audit.repository import AuditLog
from triage.logging import get_logger

log = get_logger(__name__)

#: Who the chain records as the author of a triage entry. The triage worker is
#: a service identity: it can never approve anything (see
#: ``triage.respond.models.is_agent_actor``).
TRIAGE_ACTOR = "service:triage"


def evidence_digest(result: TriageResult) -> str:
    """A hash over the citation list: kinds and refs, in order, notes hashed.

    Two runs that cite the same alerts in the same order with the same notes
    agree here. Reordering the citations changes it, which is the point: the
    order is part of the verdict the model gave.
    """
    rows = [
        {
            "kind": ref.kind.value,
            "ref": ref.ref,
            "note_sha256": sha256_hex(ref.note) if ref.note else "",
        }
        for ref in result.evidence
    ]
    return sha256_hex(canonical_json(rows))


def triage_payload(result: TriageResult) -> dict[str, object]:
    """The audit payload for one triage verdict. Hashes and scalars only."""
    return {
        "incident_id": result.incident_id,
        "decision": result.decision.value,
        "severity": result.severity.value,
        "confidence": round(result.confidence, 4),
        "model_confidence": round(result.model_confidence, 4),
        "confidence_penalty": round(result.confidence_penalty, 4),
        # The verdict's own content, as commitments rather than copies.
        "input_digest": result.input_digest,
        "rationale_sha256": sha256_hex(result.rationale) if result.rationale else "",
        "rationale_chars": len(result.rationale),
        "evidence_count": len(result.evidence),
        "evidence_alerts": sum(1 for r in result.evidence if r.kind.value == "alert"),
        "evidence_enrichment": sum(
            1 for r in result.evidence if r.kind.value == "enrichment"
        ),
        "evidence_digest": evidence_digest(result),
        # Enrichment health, as counts and source names - never source text.
        "enrichment_complete": result.enrichment_complete,
        "indicators_enriched": result.indicators_enriched,
        "failed_sources": sorted(result.failed_sources),
        # Provenance. An investigator needs to know which model said this.
        "model_requested": result.model_requested,
        "model_used": result.model_used,
        "provider_model": result.provider_model,
        "used_fallback": result.used_fallback,
        "attempts": result.attempts,
        "prompt_tokens": result.prompt_tokens,
        "completion_tokens": result.completion_tokens,
        "cost_usd": round(result.cost_usd, 6),
        "latency_ms": round(result.latency_ms, 1),
        "trace_id": result.trace_id or "",
        # Failure, by code. ``reason`` and ``validation_errors`` are prose.
        "failure": result.failure.value if result.failure else "",
        "validation_error_count": len(result.validation_errors),
    }


async def record_triage(
    audit: AuditLog | None,
    result: TriageResult,
    *,
    actor: str = TRIAGE_ACTOR,
) -> int | None:
    """Append one ``triage_completed`` entry. Returns its seq, or ``None``.

    Never raises. A verdict that reached the database but not the chain is a
    gap worth shouting about in the logs, but losing the verdict as well
    because the audit log was briefly unreachable would be worse.
    """
    if audit is None:
        return None
    try:
        entry = await audit.append(
            EventKind.TRIAGE_COMPLETED,
            actor,
            triage_payload(result),
            incident_id=result.incident_id,
        )
    except Exception as exc:  # noqa: BLE001 - a gap in the chain is loud, not fatal
        log.error(
            "triage_audit_failed",
            incident_id=result.incident_id,
            error=f"{type(exc).__name__}: {exc}",
        )
        return None
    return entry.seq
