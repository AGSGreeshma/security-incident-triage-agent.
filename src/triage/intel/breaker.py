"""Circuit breaker, one per source.

Why it matters here: enrichment runs over a stream of alerts, so a dead
VirusTotal would otherwise cost every single alert a 5s timeout plus a retry.
At 53 alerts that is minutes of wall time spent waiting on a service already
known to be down. The breaker converts that into an instant `unknown`.

States: CLOSED -> (failures reach the threshold) -> OPEN -> (recovery timeout
elapses) -> HALF_OPEN -> (a probe succeeds) -> CLOSED, or (the probe fails)
-> OPEN again.

The clock is injectable so tests can open and recover a breaker without
sleeping.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from enum import StrEnum

from triage.logging import get_logger

log = get_logger(__name__)

DEFAULT_FAILURE_THRESHOLD = 3
DEFAULT_RECOVERY_TIMEOUT = 30.0


class BreakerState(StrEnum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class CircuitBreaker:
    def __init__(
        self,
        name: str,
        *,
        failure_threshold: int = DEFAULT_FAILURE_THRESHOLD,
        recovery_timeout: float = DEFAULT_RECOVERY_TIMEOUT,
        success_threshold: int = 1,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if failure_threshold < 1:
            raise ValueError("failure_threshold must be >= 1")
        self.name = name
        self.failure_threshold = failure_threshold
        self.recovery_timeout = recovery_timeout
        self.success_threshold = success_threshold
        self._clock = clock

        self._state = BreakerState.CLOSED
        self._failures = 0
        self._successes = 0
        self._opened_at: float | None = None
        self._probing = False

    @property
    def state(self) -> BreakerState:
        """Reading the state also performs the OPEN -> HALF_OPEN transition."""
        if self._state is BreakerState.OPEN and self._opened_at is not None:
            if self._clock() - self._opened_at >= self.recovery_timeout:
                self._state = BreakerState.HALF_OPEN
                self._successes = 0
                self._probing = False
                log.info("breaker_half_open", source=self.name)
        return self._state

    @property
    def failures(self) -> int:
        return self._failures

    def allow(self) -> bool:
        """May a call proceed? In HALF_OPEN, exactly one probe is let through."""
        state = self.state
        if state is BreakerState.CLOSED:
            return True
        if state is BreakerState.OPEN:
            return False
        if self._probing:
            return False
        self._probing = True
        return True

    def record_success(self) -> None:
        if self._state is BreakerState.HALF_OPEN:
            self._successes += 1
            self._probing = False
            if self._successes >= self.success_threshold:
                self._close()
            return
        self._failures = 0

    def record_failure(self) -> None:
        if self._state is BreakerState.HALF_OPEN:
            # The probe failed: straight back to OPEN for another full timeout.
            self._probing = False
            self._open()
            return
        self._failures += 1
        if self._failures >= self.failure_threshold:
            self._open()

    def reset(self) -> None:
        self._close()

    def _open(self) -> None:
        self._state = BreakerState.OPEN
        self._opened_at = self._clock()
        self._successes = 0
        log.warning(
            "breaker_open",
            source=self.name,
            failures=self._failures,
            recovery_in_s=self.recovery_timeout,
        )

    def _close(self) -> None:
        was = self._state
        self._state = BreakerState.CLOSED
        self._failures = 0
        self._successes = 0
        self._opened_at = None
        self._probing = False
        if was is not BreakerState.CLOSED:
            log.info("breaker_closed", source=self.name)

    def snapshot(self) -> dict[str, object]:
        return {
            "source": self.name,
            "state": self.state.value,
            "failures": self._failures,
            "failure_threshold": self.failure_threshold,
        }


class BreakerRegistry:
    """One breaker per source name, created on first use."""

    def __init__(
        self,
        *,
        failure_threshold: int = DEFAULT_FAILURE_THRESHOLD,
        recovery_timeout: float = DEFAULT_RECOVERY_TIMEOUT,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.failure_threshold = failure_threshold
        self.recovery_timeout = recovery_timeout
        self._clock = clock
        self._breakers: dict[str, CircuitBreaker] = {}

    def get(self, name: str) -> CircuitBreaker:
        breaker = self._breakers.get(name)
        if breaker is None:
            breaker = CircuitBreaker(
                name,
                failure_threshold=self.failure_threshold,
                recovery_timeout=self.recovery_timeout,
                clock=self._clock,
            )
            self._breakers[name] = breaker
        return breaker

    def snapshot(self) -> list[dict[str, object]]:
        return [b.snapshot() for b in self._breakers.values()]

    def reset(self) -> None:
        for breaker in self._breakers.values():
            breaker.reset()
