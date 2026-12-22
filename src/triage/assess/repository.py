"""Triage result persistence.

Idempotence lives in the key, not in the caller: ``(incident_id,
input_digest)`` is unique, so re-triaging an unchanged incident updates the
row that is already there instead of adding a second one. An incident that
gained or lost an alert hashes to a different digest and gets its own row, so
the history reads as "this is what we thought when the incident looked like
that", which is what an analyst reviewing a decision actually needs.

``save`` replaces the result's evidence and validation errors inside one
transaction. A verdict stored without its citations would be exactly the thing
this system exists to prevent - a severity with nothing behind it - so a
half-written result must not be reachable.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any, Protocol, runtime_checkable

from triage.assess.models import (
    Decision,
    EvidenceKind,
    EvidenceRef,
    TriageFailure,
    TriageResult,
)
from triage.db.pool import connect
from triage.logging import get_logger
from triage.schemas.alert import Severity

log = get_logger(__name__)


@runtime_checkable
class TriageRepository(Protocol):
    """Read/write contract for triage results."""

    async def save(self, result: TriageResult) -> int: ...

    async def latest_for(self, incident_id: str) -> TriageResult | None: ...

    async def get_by_digest(self, incident_id: str, digest: str) -> TriageResult | None: ...

    async def history(self, incident_id: str, *, limit: int = 20) -> list[TriageResult]: ...

    async def list_results(self, *, limit: int = 100) -> list[TriageResult]: ...

    async def count(self) -> int: ...

    async def clear(self) -> None: ...

    async def close(self) -> None: ...


def _reject_illegal_auto_close(result: TriageResult) -> None:
    """The gate, restated where the write happens.

    The database has the same CHECK constraints. Both exist: the constraint
    is the one that cannot be bypassed, and this one gives a readable error
    and holds for the in-memory repository that tests run against.
    """
    if result.decision is not Decision.AUTO_CLOSE:
        return
    if result.severity is not Severity.LOW:
        raise ValueError(
            f"refusing to store an auto_close for a {result.severity.value} incident "
            f"({result.incident_id}): only low severity may be closed unattended"
        )
    if not result.reason.strip():
        raise ValueError(
            f"refusing to store an auto_close with no written reason ({result.incident_id})"
        )


class InMemoryTriageRepository:
    """Test double with the same key and the same refusals as the database."""

    def __init__(self) -> None:
        self._rows: dict[tuple[str, str], TriageResult] = {}
        self._order: dict[tuple[str, str], int] = {}
        #: Write order, which is not row order. Re-triaging an incident whose
        #: enrichment recovered writes the *earlier* input digest again; that
        #: verdict is the current one even though its row is older. Ordering
        #: history by row id would keep showing the degraded verdict. See D85.
        self._written: dict[tuple[str, str], int] = {}
        self._writes = 0
        self._next_id = 1

    async def save(self, result: TriageResult) -> int:
        _reject_illegal_auto_close(result)
        key = (result.incident_id, result.input_digest)
        stored = result.model_copy(deep=True)
        if stored.created_at is None:
            stored.created_at = datetime.now(UTC)
        if key in self._order:
            row_id = self._order[key]
            # Keep the original created_at: the row is the verdict for this
            # input, and the input has not changed.
            stored.created_at = self._rows[key].created_at
        else:
            row_id = self._next_id
            self._next_id += 1
            self._order[key] = row_id
        self._writes += 1
        self._written[key] = self._writes
        self._rows[key] = stored
        return row_id

    async def get_by_digest(self, incident_id: str, digest: str) -> TriageResult | None:
        found = self._rows.get((incident_id, digest))
        return found.model_copy(deep=True) if found else None

    async def history(self, incident_id: str, *, limit: int = 20) -> list[TriageResult]:
        rows = [
            (self._written[key], value)
            for key, value in self._rows.items()
            if key[0] == incident_id
        ]
        rows.sort(key=lambda pair: pair[0], reverse=True)
        return [value.model_copy(deep=True) for _, value in rows[:limit]]

    async def latest_for(self, incident_id: str) -> TriageResult | None:
        rows = await self.history(incident_id, limit=1)
        return rows[0] if rows else None

    async def list_results(self, *, limit: int = 100) -> list[TriageResult]:
        rows = sorted(self._rows.items(), key=lambda pair: self._written[pair[0]], reverse=True)
        return [value.model_copy(deep=True) for _, value in rows[:limit]]

    async def count(self) -> int:
        return len(self._rows)

    async def clear(self) -> None:
        self._rows.clear()
        self._order.clear()
        self._written.clear()
        self._writes = 0
        self._next_id = 1

    async def close(self) -> None:
        return None


_SELECT = """
    SELECT id, incident_id, input_digest, decision, severity, confidence,
           model_confidence, confidence_penalty, rationale, reason, failure,
           enrichment_complete, failed_sources, indicators_enriched,
           model_requested, model_used, used_fallback, attempts,
           prompt_tokens, completion_tokens, cost_usd, latency_ms,
           trace_id, created_at, provider_model
    FROM triage_results
"""


class PostgresTriageRepository:
    """Triage results in Postgres. One connection, opened on first use."""

    def __init__(self, url: str) -> None:
        self.url = url
        self._ctx: Any | None = None
        self._conn: Any | None = None

    async def _connection(self) -> Any:
        if self._conn is None:
            self._ctx = connect(self.url, autocommit=True)
            self._conn = await self._ctx.__aenter__()
        return self._conn

    async def close(self) -> None:
        if self._ctx is not None:
            await self._ctx.__aexit__(None, None, None)
            self._ctx = None
            self._conn = None

    async def save(self, result: TriageResult) -> int:
        _reject_illegal_auto_close(result)
        conn = await self._connection()
        now = datetime.now(UTC)
        async with conn.transaction(), conn.cursor() as cur:
            await cur.execute(
                """
                INSERT INTO triage_results
                    (incident_id, input_digest, decision, severity, confidence,
                     model_confidence, confidence_penalty, rationale, reason,
                     failure, enrichment_complete, failed_sources,
                     indicators_enriched, model_requested, model_used,
                     provider_model, used_fallback, attempts, prompt_tokens,
                     completion_tokens, cost_usd, latency_ms, trace_id,
                     created_at, updated_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                        %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (incident_id, input_digest) DO UPDATE SET
                    decision            = EXCLUDED.decision,
                    severity            = EXCLUDED.severity,
                    confidence          = EXCLUDED.confidence,
                    model_confidence    = EXCLUDED.model_confidence,
                    confidence_penalty  = EXCLUDED.confidence_penalty,
                    rationale           = EXCLUDED.rationale,
                    reason              = EXCLUDED.reason,
                    failure             = EXCLUDED.failure,
                    enrichment_complete = EXCLUDED.enrichment_complete,
                    failed_sources      = EXCLUDED.failed_sources,
                    indicators_enriched = EXCLUDED.indicators_enriched,
                    model_requested     = EXCLUDED.model_requested,
                    model_used          = EXCLUDED.model_used,
                    provider_model      = EXCLUDED.provider_model,
                    used_fallback       = EXCLUDED.used_fallback,
                    attempts            = EXCLUDED.attempts,
                    prompt_tokens       = EXCLUDED.prompt_tokens,
                    completion_tokens   = EXCLUDED.completion_tokens,
                    cost_usd            = EXCLUDED.cost_usd,
                    latency_ms          = EXCLUDED.latency_ms,
                    trace_id            = EXCLUDED.trace_id,
                    updated_at          = EXCLUDED.updated_at
                RETURNING id
                """,
                (
                    result.incident_id,
                    result.input_digest,
                    result.decision.value,
                    result.severity.value,
                    result.confidence,
                    result.model_confidence,
                    result.confidence_penalty,
                    result.rationale,
                    result.reason,
                    result.failure.value if result.failure else None,
                    result.enrichment_complete,
                    list(result.failed_sources),
                    result.indicators_enriched,
                    result.model_requested,
                    result.model_used,
                    result.provider_model,
                    result.used_fallback,
                    result.attempts,
                    result.prompt_tokens,
                    result.completion_tokens,
                    result.cost_usd,
                    result.latency_ms,
                    result.trace_id,
                    result.created_at or now,
                    now,
                ),
            )
            row = await cur.fetchone()
            result_id = int(row[0])

            # Replace, do not append: the evidence belongs to this verdict,
            # and a re-run that cited fewer items must not leave the old
            # citations behind looking like support it no longer has.
            await cur.execute(
                "DELETE FROM triage_evidence WHERE result_id = %s", (result_id,)
            )
            for ordinal, item in enumerate(result.evidence):
                await cur.execute(
                    """
                    INSERT INTO triage_evidence (result_id, ordinal, kind, ref, note)
                    VALUES (%s, %s, %s, %s, %s)
                    """,
                    (result_id, ordinal, item.kind.value, item.ref, item.note),
                )

            await cur.execute(
                "DELETE FROM triage_validation_errors WHERE result_id = %s", (result_id,)
            )
            for ordinal, detail in enumerate(result.validation_errors):
                await cur.execute(
                    """
                    INSERT INTO triage_validation_errors (result_id, ordinal, detail)
                    VALUES (%s, %s, %s)
                    """,
                    (result_id, ordinal, detail[:2000]),
                )
        return result_id

    async def _hydrate(self, conn: Any, rows: Sequence[Any]) -> list[TriageResult]:
        results: list[TriageResult] = []
        for row in rows:
            result_id = int(row[0])
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    SELECT kind, ref, note FROM triage_evidence
                    WHERE result_id = %s ORDER BY ordinal
                    """,
                    (result_id,),
                )
                evidence = [
                    EvidenceRef(kind=EvidenceKind(k), ref=r, note=n or "")
                    for k, r, n in await cur.fetchall()
                ]
                await cur.execute(
                    """
                    SELECT detail FROM triage_validation_errors
                    WHERE result_id = %s ORDER BY ordinal
                    """,
                    (result_id,),
                )
                errors = [detail for (detail,) in await cur.fetchall()]
            results.append(
                TriageResult(
                    incident_id=row[1],
                    input_digest=row[2],
                    decision=Decision(row[3]),
                    severity=Severity(row[4]),
                    confidence=float(row[5]),
                    model_confidence=float(row[6]),
                    confidence_penalty=float(row[7]),
                    rationale=row[8] or "",
                    reason=row[9] or "",
                    failure=TriageFailure(row[10]) if row[10] else None,
                    enrichment_complete=bool(row[11]),
                    failed_sources=list(row[12] or []),
                    indicators_enriched=int(row[13] or 0),
                    model_requested=row[14] or "",
                    model_used=row[15] or "",
                    used_fallback=bool(row[16]),
                    attempts=int(row[17] or 0),
                    prompt_tokens=int(row[18] or 0),
                    completion_tokens=int(row[19] or 0),
                    cost_usd=float(row[20] or 0),
                    latency_ms=float(row[21] or 0),
                    trace_id=row[22],
                    created_at=row[23],
                    provider_model=row[24] or "",
                    evidence=evidence,
                    validation_errors=errors,
                )
            )
        return results

    async def get_by_digest(self, incident_id: str, digest: str) -> TriageResult | None:
        conn = await self._connection()
        async with conn.cursor() as cur:
            await cur.execute(
                _SELECT + " WHERE incident_id = %s AND input_digest = %s",
                (incident_id, digest),
            )
            rows = await cur.fetchall()
        found = await self._hydrate(conn, rows)
        return found[0] if found else None

    async def history(self, incident_id: str, *, limit: int = 20) -> list[TriageResult]:
        conn = await self._connection()
        async with conn.cursor() as cur:
            await cur.execute(
                _SELECT
                + " WHERE incident_id = %s ORDER BY updated_at DESC, id DESC LIMIT %s",
                (incident_id, limit),
            )
            rows = await cur.fetchall()
        return await self._hydrate(conn, rows)

    async def latest_for(self, incident_id: str) -> TriageResult | None:
        rows = await self.history(incident_id, limit=1)
        return rows[0] if rows else None

    async def list_results(self, *, limit: int = 100) -> list[TriageResult]:
        conn = await self._connection()
        async with conn.cursor() as cur:
            await cur.execute(
                _SELECT + " ORDER BY updated_at DESC, id DESC LIMIT %s", (limit,)
            )
            rows = await cur.fetchall()
        return await self._hydrate(conn, rows)

    async def count(self) -> int:
        conn = await self._connection()
        async with conn.cursor() as cur:
            await cur.execute("SELECT count(*) FROM triage_results")
            row = await cur.fetchone()
        return int(row[0]) if row else 0

    async def clear(self) -> None:
        conn = await self._connection()
        async with conn.cursor() as cur:
            await cur.execute("TRUNCATE triage_results CASCADE")


def triage_repository_for(url: str | None) -> TriageRepository:
    """Postgres when a URL is given, otherwise the in-memory double."""
    if not url:
        return InMemoryTriageRepository()
    return PostgresTriageRepository(url)
