"""Langfuse tracing: one trace per incident, spans for each graph stage.

Degrades to a no-op when Langfuse is not configured. That is deliberate rather
than lazy: tests, CI and an offline demo must run without an observability
backend, and a tracing failure must never be the reason an incident goes
untriaged. Every method here swallows its own errors for the same reason - if
Langfuse is down, triage still happens and the log says tracing was lost.

Scores are pushed for the eval harness (``evals/run.py``), so severity
agreement and false-positive rate land next to the traces that produced them.
"""

from __future__ import annotations

import os
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from datetime import datetime
from typing import Any

from triage.logging import get_logger

log = get_logger(__name__)


class Span:
    """One stage of the graph. ``update`` records output and metadata."""

    __slots__ = ("_handle", "name")

    def __init__(self, name: str, handle: Any = None) -> None:
        self.name = name
        self._handle = handle

    @property
    def enabled(self) -> bool:
        return self._handle is not None

    def update(self, **fields: Any) -> None:
        if self._handle is None:
            return
        try:
            self._handle.update(**fields)
        except Exception as exc:  # pragma: no cover - backend dependent
            log.debug("trace_span_update_failed", span=self.name, error=type(exc).__name__)

    def end(self, **fields: Any) -> None:
        if self._handle is None:
            return
        try:
            self._handle.end(**fields)
        except Exception as exc:  # pragma: no cover - backend dependent
            log.debug("trace_span_end_failed", span=self.name, error=type(exc).__name__)


class Trace:
    """One incident's trace."""

    __slots__ = ("_handle", "id", "incident_id")

    def __init__(self, incident_id: str, handle: Any = None, trace_id: str | None = None) -> None:
        self.incident_id = incident_id
        self._handle = handle
        self.id = trace_id

    @property
    def enabled(self) -> bool:
        return self._handle is not None

    @contextmanager
    def span(self, name: str, **kwargs: Any) -> Iterator[Span]:
        """A named stage. Always yields a Span, enabled or not."""
        handle = None
        if self._handle is not None:
            try:
                handle = self._handle.span(name=name, **kwargs)
            except Exception as exc:  # pragma: no cover - backend dependent
                log.debug("trace_span_failed", span=name, error=type(exc).__name__)
        span = Span(name, handle)
        try:
            yield span
        finally:
            span.end()

    def generation(
        self,
        name: str,
        *,
        model: str,
        usage: Mapping[str, int] | None = None,
        metadata: Mapping[str, Any] | None = None,
        cost_usd: float | None = None,
        started_at: datetime | None = None,
        ended_at: datetime | None = None,
        **kwargs: Any,
    ) -> Span:
        """Record a model call: which model answered, tokens, cost, latency.

        Cost and the start/end times go in the fields Langfuse aggregates on,
        not only into metadata. A cost that is merely readable in a metadata
        blob does not add up across a dashboard, and the brief asks for cost
        and latency per trace rather than per curious reader.
        """
        if self._handle is None:
            return Span(name)
        payload: dict[str, Any] = dict(usage or {})
        if cost_usd is not None:
            payload["totalCost"] = round(float(cost_usd), 8)
        if payload:
            # Langfuse rejects a usage object that is neither None nor a
            # complete shape, so an empty dict is worse than no dict. This
            # matters on the failure path: a call that never happened has no
            # tokens, and sending {} there made the whole generation vanish
            # from the trace - hiding exactly the event worth seeing.
            payload.setdefault("unit", "TOKENS")
            payload.setdefault("input", 0)
            payload.setdefault("output", 0)
            payload.setdefault("total", payload["input"] + payload["output"])
        usage_arg: dict[str, Any] | None = payload or None
        if started_at is not None:
            kwargs.setdefault("start_time", started_at)
        if ended_at is not None:
            kwargs.setdefault("end_time", ended_at)
        try:
            handle = self._handle.generation(
                name=name,
                model=model,
                usage=usage_arg,
                metadata=dict(metadata or {}),
                **kwargs,
            )
            return Span(name, handle)
        except Exception as exc:  # pragma: no cover - backend dependent
            log.debug("trace_generation_failed", span=name, error=type(exc).__name__)
            return Span(name)

    def update(self, **fields: Any) -> None:
        if self._handle is None:
            return
        try:
            self._handle.update(**fields)
        except Exception as exc:  # pragma: no cover - backend dependent
            log.debug("trace_update_failed", error=type(exc).__name__)

    def score(self, name: str, value: float, comment: str | None = None) -> None:
        if self._handle is None:
            return
        try:
            self._handle.score(name=name, value=value, comment=comment)
        except Exception as exc:  # pragma: no cover - backend dependent
            log.debug("trace_score_failed", score=name, error=type(exc).__name__)


class Tracer:
    """Creates traces. A disabled tracer yields disabled traces."""

    def __init__(
        self,
        public_key: str = "",
        secret_key: str = "",
        host: str = "",
        *,
        enabled: bool = True,
        release: str | None = None,
        announce: bool = True,
    ) -> None:
        self.host = host
        self._client: Any = None
        self.enabled = False
        if not (enabled and public_key and secret_key and host):
            # Only say so when somebody actually wanted a tracer. The null
            # sentinel below is built at import time, and announcing it there
            # printed "tracing_disabled" on runs that went on to trace
            # perfectly well - a log line that contradicts the traces.
            if announce:
                log.info("tracing_disabled", reason="not configured")
            return
        try:
            from langfuse import Langfuse

            self._client = Langfuse(
                public_key=public_key,
                secret_key=secret_key,
                host=host,
                release=release,
            )
            self.enabled = True
            log.info("tracing_enabled", host=host)
        except Exception as exc:
            # A missing package or an unreachable host must not stop triage.
            log.warning("tracing_unavailable", error=type(exc).__name__, host=host)
            self._client = None
            self.enabled = False

    @classmethod
    def from_settings(cls, settings: Any, *, release: str | None = None) -> Tracer:
        return cls(
            public_key=getattr(settings, "langfuse_public_key", "") or "",
            secret_key=getattr(settings, "langfuse_secret_key", "") or "",
            host=getattr(settings, "langfuse_host", "") or "",
            enabled=_truthy(os.environ.get("TRIAGE_TRACING", "1")),
            release=release,
        )

    def trace(
        self,
        name: str,
        *,
        incident_id: str,
        tags: list[str] | None = None,
        metadata: Mapping[str, Any] | None = None,
        session_id: str | None = None,
    ) -> Trace:
        """One trace per incident, tagged with the incident id."""
        if self._client is None:
            return Trace(incident_id)
        all_tags = sorted({*(tags or []), f"incident:{incident_id}"})
        try:
            handle = self._client.trace(
                name=name,
                user_id=None,
                session_id=session_id,
                tags=all_tags,
                metadata={"incident_id": incident_id, **dict(metadata or {})},
            )
            return Trace(incident_id, handle, trace_id=getattr(handle, "id", None))
        except Exception as exc:  # pragma: no cover - backend dependent
            log.warning("trace_create_failed", error=type(exc).__name__)
            return Trace(incident_id)

    def flush(self) -> None:
        """Block until queued events are sent. Call before a process exits."""
        if self._client is None:
            return
        try:
            self._client.flush()
        except Exception as exc:  # pragma: no cover - backend dependent
            log.debug("trace_flush_failed", error=type(exc).__name__)

    def auth_check(self) -> bool:
        if self._client is None:
            return False
        try:
            return bool(self._client.auth_check())
        except Exception:
            return False


def _truthy(value: str) -> bool:
    return value.strip().lower() not in {"0", "false", "no", "off", ""}


#: A tracer that does nothing, for tests and offline runs.
NULL_TRACER = Tracer(enabled=False, announce=False)
