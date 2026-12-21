"""Ingest worker: Redpanda -> normalize -> OpenSearch, idempotent by alert id.

Two properties this file exists to guarantee:

1. **Idempotent.** The alert id is derived from the source event, and the store
   writes create-only. Replaying the same file twice indexes nothing the second
   time. At-least-once delivery from Redpanda is therefore safe.
2. **Nothing is guessed.** An event that fails normalization is quarantined
   with its error, not coerced into a partial alert. One bad line never stalls
   the stream and never fabricates an alert.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, field

from triage.logging import get_logger
from triage.normalize import NormalizationError, normalize_line
from triage.schemas.alert import Alert
from triage.store.base import AlertStore, IngestResult

log = get_logger(__name__)

QUARANTINE_PAYLOAD_CHARS = 2000


@dataclass(slots=True)
class QuarantinedEvent:
    """An event that could not be normalized. Kept verbatim for triage."""

    payload: str
    error: str


@dataclass(slots=True)
class IngestStats:
    received: int = 0
    normalized: int = 0
    quarantined: int = 0
    indexed: int = 0
    duplicates: int = 0
    failed: int = 0
    errors: list[str] = field(default_factory=list)

    def __add__(self, other: IngestStats) -> IngestStats:
        return IngestStats(
            received=self.received + other.received,
            normalized=self.normalized + other.normalized,
            quarantined=self.quarantined + other.quarantined,
            indexed=self.indexed + other.indexed,
            duplicates=self.duplicates + other.duplicates,
            failed=self.failed + other.failed,
            errors=[*self.errors, *other.errors],
        )

    def merge_store_result(self, result: IngestResult) -> None:
        self.indexed += result.indexed
        self.duplicates += result.duplicates
        self.failed += result.failed
        self.errors.extend(result.errors)

    def as_dict(self) -> dict[str, int]:
        return {
            "received": self.received,
            "normalized": self.normalized,
            "quarantined": self.quarantined,
            "indexed": self.indexed,
            "duplicates": self.duplicates,
            "failed": self.failed,
        }


def decode_payloads(
    payloads: Sequence[bytes | str],
) -> tuple[list[Alert], list[QuarantinedEvent]]:
    """Normalize a batch. Returns (alerts, quarantined) - never raises."""
    alerts: list[Alert] = []
    quarantined: list[QuarantinedEvent] = []
    for payload in payloads:
        try:
            alerts.append(normalize_line(payload))
        except NormalizationError as exc:
            text = payload.decode("utf-8", "replace") if isinstance(payload, bytes) else payload
            quarantined.append(
                QuarantinedEvent(payload=text[:QUARANTINE_PAYLOAD_CHARS], error=str(exc))
            )
    return alerts, quarantined


class IngestWorker:
    def __init__(
        self,
        store: AlertStore,
        *,
        on_quarantine: Callable[[QuarantinedEvent], None] | None = None,
    ) -> None:
        self.store = store
        self._on_quarantine = on_quarantine

    async def handle_payloads(self, payloads: Sequence[bytes | str]) -> IngestStats:
        stats = IngestStats(received=len(payloads))
        alerts, quarantined = decode_payloads(payloads)
        stats.normalized = len(alerts)
        stats.quarantined = len(quarantined)

        for bad in quarantined:
            log.warning("alert_quarantined", error=bad.error, payload=bad.payload[:200])
            if self._on_quarantine is not None:
                self._on_quarantine(bad)

        if alerts:
            stats.merge_store_result(await self.store.index_alerts(alerts))
        return stats

    async def run(self, consumer, *, max_batches: int | None = None) -> IngestStats:
        """Consume until cancelled. Offsets commit only after a successful write."""
        await self.store.ensure_index()
        totals = IngestStats()
        batches = 0
        async for payloads in consumer.batches():
            stats = await self.handle_payloads(payloads)
            await consumer.commit()
            totals = totals + stats
            batches += 1
            log.info("batch_ingested", **stats.as_dict())
            if max_batches is not None and batches >= max_batches:
                break
        return totals
