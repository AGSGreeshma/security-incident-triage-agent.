"""In-memory alert store with the same create-only semantics as OpenSearch.

Used by the tests and by ``replay.py --dry-run``. It reproduces the one
behaviour the ingest path depends on - a repeated ``_id`` is rejected, not
overwritten - so idempotency tests exercise the worker's real logic.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Sequence
from datetime import UTC, datetime

from triage.schemas.alert import Alert
from triage.store.base import HourBucket, IngestResult


class InMemoryAlertStore:
    def __init__(self, index: str = "alerts") -> None:
        self.index = index
        self.docs: dict[str, dict] = {}
        self.ensure_index_calls = 0

    async def ensure_index(self) -> None:
        self.ensure_index_calls += 1

    async def index_alerts(self, alerts: Sequence[Alert]) -> IngestResult:
        result = IngestResult()
        for alert in alerts:
            if alert.id in self.docs:
                result.duplicates += 1
                continue
            self.docs[alert.id] = alert.model_dump(mode="json")
            result.indexed += 1
        return result

    async def get(self, alert_id: str) -> dict | None:
        return self.docs.get(alert_id)

    async def iter_alerts(self) -> AsyncIterator[Alert]:
        for doc in sorted(self.docs.values(), key=lambda d: (d["ts"], d["id"])):
            yield Alert.model_validate(doc)

    async def count(self) -> int:
        return len(self.docs)

    async def hourly_counts(self) -> list[HourBucket]:
        counts: dict[datetime, int] = {}
        for doc in self.docs.values():
            moment = datetime.fromisoformat(doc["ts"])
            if moment.tzinfo is None:  # pragma: no cover - the schema requires one
                moment = moment.replace(tzinfo=UTC)
            hour = moment.astimezone(UTC).replace(minute=0, second=0, microsecond=0)
            counts[hour] = counts.get(hour, 0) + 1
        return [HourBucket(hour=hour, alerts=counts[hour]) for hour in sorted(counts)]

    async def close(self) -> None:
        return None
