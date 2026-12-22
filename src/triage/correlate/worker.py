"""Correlation worker: alerts in, incidents updated, incidents persisted.

Runs beside the ingest worker on its own consumer group, so correlation lagging
or crashing never stalls ingest. Both read the same topic; ingest owns the
alert store, this owns the incident store.

Offsets are committed only after the incidents are saved, so a crash mid-batch
replays those alerts. That is safe because the engine is idempotent: re-adding
an alert it already holds changes nothing.

One honest limitation: the engine keeps the alert corpus in memory, so a
restart starts from an empty graph and only correlates what arrives next. The
worker therefore warms itself from the alert store on startup, and the rebuild
CLI is the recovery path for anything larger than that. See DECISIONS D28.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field

from triage.correlate.engine import CorrelationEngine
from triage.correlate.entities import CorrelationPolicy
from triage.correlate.models import Incident
from triage.correlate.repository import IncidentRepository
from triage.correlate.techniques import TechniqueResolver
from triage.logging import get_logger
from triage.normalize import NormalizationError, normalize_line
from triage.schemas.alert import Alert

log = get_logger(__name__)


@dataclass(slots=True)
class CorrelationStats:
    received: int = 0
    normalized: int = 0
    rejected: int = 0
    duplicates: int = 0
    incidents_touched: int = 0
    merges: int = 0
    splits: int = 0
    errors: list[str] = field(default_factory=list)

    def __add__(self, other: CorrelationStats) -> CorrelationStats:
        return CorrelationStats(
            received=self.received + other.received,
            normalized=self.normalized + other.normalized,
            rejected=self.rejected + other.rejected,
            duplicates=self.duplicates + other.duplicates,
            incidents_touched=self.incidents_touched + other.incidents_touched,
            merges=self.merges + other.merges,
            splits=self.splits + other.splits,
            errors=[*self.errors, *other.errors],
        )


class CorrelationWorker:
    """Keeps the incident store in step with the alert stream."""

    def __init__(
        self,
        repository: IncidentRepository,
        *,
        policy: CorrelationPolicy | None = None,
        resolver: TechniqueResolver | None = None,
        engine: CorrelationEngine | None = None,
    ) -> None:
        self.repository = repository
        self.engine = engine or CorrelationEngine(policy=policy, resolver=resolver)
        self.stats = CorrelationStats()

    async def warm_from_store(self, store: object) -> int:
        """Load existing alerts so a restart does not start blind."""
        count = 0
        async for alert in store.iter_alerts():  # type: ignore[attr-defined]
            self.engine.add(alert)
            count += 1
        if count:
            await self.repository.save_many(self.engine.incidents())
            log.info("correlation_warmed", alerts=count, incidents=len(self.engine.incidents()))
        return count

    async def handle_alerts(self, alerts: Sequence[Alert]) -> list[Incident]:
        """Add alerts and persist every incident they touched."""
        if not alerts:
            return []

        merges_before = len(self.engine.merges)
        splits_before = len(self.engine.splits)
        touched: dict[str, Incident] = {}

        for alert in alerts:
            if self.engine.has_alert(alert.id):
                self.stats.duplicates += 1
                continue
            self.engine.add(alert)

        # A merge or split can change incidents beyond the ones just touched,
        # so persist everything the engine currently holds. At this scale that
        # is cheaper and far easier to reason about than tracking dirty rows.
        for incident in self.engine.incidents():
            touched[incident.id] = incident
        await self.repository.save_many(list(touched.values()))

        self.stats.merges += len(self.engine.merges) - merges_before
        self.stats.splits += len(self.engine.splits) - splits_before
        self.stats.incidents_touched += len(touched)
        return list(touched.values())

    async def handle_payloads(self, payloads: Sequence[bytes]) -> list[Incident]:
        """Decode stream payloads, then correlate. Bad lines never raise."""
        alerts: list[Alert] = []
        for payload in payloads:
            self.stats.received += 1
            try:
                alerts.append(normalize_line(payload))
                self.stats.normalized += 1
            except NormalizationError as exc:
                self.stats.rejected += 1
                self.stats.errors.append(str(exc))
                log.warning("correlation_payload_rejected", error=str(exc))
        return await self.handle_alerts(alerts)

    async def run(self, consumer: object) -> CorrelationStats:
        """Consume batches until cancelled, committing after each save."""
        async for payloads in consumer.batches():  # type: ignore[attr-defined]
            incidents = await self.handle_payloads(payloads)
            await consumer.commit()  # type: ignore[attr-defined]
            log.info(
                "correlation_batch",
                received=len(payloads),
                incidents=len(incidents),
                total_alerts=self.engine.alert_count,
                merges=self.stats.merges,
                splits=self.stats.splits,
            )
        return self.stats
