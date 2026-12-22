"""Alert store interface shared by the OpenSearch client and the test double."""

from __future__ import annotations

from collections.abc import AsyncIterator, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Protocol, runtime_checkable

from triage.schemas.alert import Alert


@dataclass(slots=True)
class IngestResult:
    """Outcome of one bulk write.

    ``duplicates`` is the idempotency signal: the alert id already existed, so
    the write was rejected and nothing changed.
    """

    indexed: int = 0
    duplicates: int = 0
    failed: int = 0
    errors: list[str] = field(default_factory=list)

    def __add__(self, other: IngestResult) -> IngestResult:
        return IngestResult(
            indexed=self.indexed + other.indexed,
            duplicates=self.duplicates + other.duplicates,
            failed=self.failed + other.failed,
            errors=[*self.errors, *other.errors],
        )

    @property
    def total(self) -> int:
        return self.indexed + self.duplicates + self.failed


@dataclass(frozen=True, slots=True)
class HourBucket:
    """One hour of alert arrivals, on the alerts' own clock."""

    hour: datetime
    alerts: int

    def to_dict(self) -> dict[str, object]:
        return {"hour": self.hour.isoformat(), "alerts": self.alerts}


@runtime_checkable
class AlertStore(Protocol):
    """Write-side contract. Writes are create-only, so replays are no-ops."""

    async def ensure_index(self) -> None: ...

    async def index_alerts(self, alerts: Sequence[Alert]) -> IngestResult: ...

    async def get(self, alert_id: str) -> dict | None: ...

    def iter_alerts(self) -> AsyncIterator[Alert]:
        """Every stored alert. Read side, used by the correlation rebuild."""
        ...

    async def count(self) -> int: ...

    async def hourly_counts(self) -> list[HourBucket]:
        """Alerts per hour, bucketed on the alert's own clock.

        Deliberately not on ingest time: replay speed is a demo knob, and an
        arrival rate measured against it says more about the knob than about
        the attack. See DECISIONS D82.
        """
        ...

    async def close(self) -> None: ...
