"""The contract every intel source implements.

A source does two things and nothing else: describe the request it wants made,
and parse an outcome into a typed `Enrichment`. Caching, timeouts, retries,
the circuit breaker and failure conversion all live in `IntelService`, so each
source stays small and `parse()` stays a pure function that tests can hit
directly with a hostile payload.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import UTC, datetime

from triage.intel.models import (
    Enrichment,
    EnrichmentTarget,
    TargetType,
    Verdict,
    make_raw_ref,
)
from triage.intel.transport import FetchOutcome, Request


class IntelSource(ABC):
    """One threat-intel provider."""

    #: Stable identifier. Appears in citations, so it must not change casually.
    name: str = "source"
    #: Indicator types this source can answer for.
    supports: frozenset[TargetType] = frozenset()
    #: False for sources that read local data (ATT&CK).
    network: bool = True

    def handles(self, target: EnrichmentTarget) -> bool:
        return target.type in self.supports

    def configured(self) -> bool:
        """Is this source usable? A source with no API key is not."""
        return True

    @abstractmethod
    def build_request(self, target: EnrichmentTarget) -> Request:
        """Describe the call. Must not perform it."""

    @abstractmethod
    def parse(self, target: EnrichmentTarget, outcome: FetchOutcome) -> Enrichment:
        """Project an outcome onto the common record. Must not raise."""

    async def lookup_local(self, target: EnrichmentTarget) -> Enrichment:
        """Answer without a fetcher. Only valid when ``network`` is False."""
        raise NotImplementedError(f"{self.name} is a network source")

    # -- helpers for subclasses --------------------------------------------

    def _empty(
        self, target: EnrichmentTarget, outcome: FetchOutcome, *, note: str = "no_record"
    ) -> Enrichment:
        """The source answered and has nothing on this indicator.

        That is a real, citable answer - "VirusTotal has never seen this hash"
        is evidence - so it carries a raw_ref and is not an error.
        """
        marker = {"source": self.name, "status": outcome.status, "result": note}
        return Enrichment(
            indicator=target.value,
            indicator_type=target.type,
            verdict=Verdict.UNKNOWN,
            score=0.0,
            source=self.name,
            fetched_at=datetime.now(tz=UTC),
            cached=False,
            raw_ref=make_raw_ref(self.name, target, marker),
            labels=[note],
        )

    def _raw_ref(self, target: EnrichmentTarget, payload: object) -> str:
        return make_raw_ref(self.name, target, payload)


def epoch_to_datetime(value: object) -> datetime | None:
    """Several APIs hand out Unix seconds. Tolerate junk without raising."""
    try:
        if value is None or isinstance(value, bool):
            return None
        seconds = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    if seconds <= 0 or seconds > 4_102_444_800:  # year 2100 sanity bound
        return None
    try:
        return datetime.fromtimestamp(seconds, tz=UTC)
    except (OverflowError, OSError, ValueError):
        return None


def as_mapping(value: object) -> dict:
    """Coerce to a dict, because untrusted JSON is whatever it wants to be."""
    return value if isinstance(value, dict) else {}


def as_int(value: object, default: int = 0) -> int:
    try:
        if isinstance(value, bool):
            return default
        return int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return default
