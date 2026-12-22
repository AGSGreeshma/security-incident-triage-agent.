"""Enrichment orchestration: cache, breaker, failure conversion, aggregation.

This is where the resilience rules live, so that every source gets them
identically and no source can forget one:

* cache first, and a hit sets ``cached=True``;
* the circuit breaker short-circuits a source already known to be down;
* a 5s timeout with one backed-off retry, in the fetcher;
* a 429 falls back to a stale cache entry if there is one;
* **nothing raises to the caller** - every failure becomes an ``unknown``
  record carrying its reason, and the bundle reports which sources failed so
  triage can lower its confidence.

The last point is the one that matters most. An exception escaping here would
abort enrichment for a whole incident; an ``unknown`` with ``complete=False``
lets triage proceed honestly with a worse picture.
"""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any

from triage.intel.breaker import BreakerRegistry
from triage.intel.cache import (
    DEFAULT_TTL_SECONDS,
    Cache,
    InMemoryCache,
    NullCache,
    digest_from_raw_ref,
    load_raw,
    store_raw,
)
from triage.intel.models import (
    Enrichment,
    EnrichmentBundle,
    EnrichmentTarget,
    FailureKind,
    TargetType,
    parse_raw_ref,
)
from triage.intel.sources import (
    AbuseIPDBSource,
    AttackSource,
    IntelSource,
    MISPSource,
    VirusTotalSource,
)
from triage.intel.transport import (
    FailingFetcher,
    Fetcher,
    FetchError,
    FixtureFetcher,
    HttpFetcher,
    RateLimited,
    safe_request_summary,
)
from triage.logging import get_logger

log = get_logger(__name__)

DEFAULT_FIXTURE_ROOT = Path("fixtures/intel")


class IntelMode(StrEnum):
    LIVE = "live"
    FIXTURE = "fixture"


class IntelService:
    def __init__(
        self,
        sources: Sequence[IntelSource],
        *,
        cache: Cache | None = None,
        breakers: BreakerRegistry | None = None,
        http_fetcher: Fetcher | None = None,
        fixture_fetcher: Fetcher | None = None,
        mode: IntelMode = IntelMode.FIXTURE,
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
        stale_on_timeout: bool = False,
        fixture_root: str | Path = DEFAULT_FIXTURE_ROOT,
    ) -> None:
        self.sources = list(sources)
        self.cache = cache if cache is not None else InMemoryCache()
        self.breakers = breakers or BreakerRegistry()
        self.mode = mode
        self.ttl_seconds = ttl_seconds
        #: plan.md section 6.1 also wants a cache fallback on timeout. The
        #: milestone brief specifies it for 429 only, so that is the default
        #: and this flag opts into the broader behaviour. See DECISIONS D15.
        self.stale_on_timeout = stale_on_timeout
        self._http = http_fetcher
        self._fixtures = fixture_fetcher or FixtureFetcher(fixture_root)

    # -- construction -------------------------------------------------------

    @classmethod
    def from_settings(cls, settings: Any, **overrides: Any) -> IntelService:
        from triage.intel.cache import RedisCache

        mode = IntelMode(str(getattr(settings, "intel_mode", "fixture")).lower())
        sources: list[IntelSource] = [
            VirusTotalSource(getattr(settings, "virustotal_api_key", "")),
            AbuseIPDBSource(getattr(settings, "abuseipdb_api_key", "")),
            MISPSource(getattr(settings, "misp_url", ""), getattr(settings, "misp_api_key", "")),
            AttackSource(
                getattr(settings, "attack_stix_path", "data/attack/enterprise-attack.json")
            ),
        ]
        cache: Cache
        if getattr(settings, "intel_cache_enabled", True):
            cache = RedisCache(getattr(settings, "redis_url", "redis://localhost:6379/0"))
        else:
            cache = NullCache()

        kwargs: dict[str, Any] = {
            "cache": cache,
            "mode": mode,
            "ttl_seconds": int(getattr(settings, "intel_cache_ttl_seconds", DEFAULT_TTL_SECONDS)),
            "stale_on_timeout": bool(getattr(settings, "intel_stale_on_timeout", False)),
            "fixture_root": getattr(settings, "intel_fixture_root", DEFAULT_FIXTURE_ROOT),
            "breakers": BreakerRegistry(
                failure_threshold=int(getattr(settings, "intel_breaker_threshold", 3)),
                recovery_timeout=float(getattr(settings, "intel_breaker_recovery_s", 30.0)),
            ),
            "http_fetcher": HttpFetcher(
                timeout=float(getattr(settings, "intel_timeout_seconds", 5.0)),
                retries=int(getattr(settings, "intel_retries", 1)),
            ),
        }
        kwargs.update(overrides)
        return cls(sources, **kwargs)

    # -- fetcher selection --------------------------------------------------

    def _fetcher_for(self, source: IntelSource) -> Fetcher | None:
        """Which transport serves this source, or None if it is unusable."""
        if self.mode is IntelMode.FIXTURE:
            return self._fixtures
        # MISP runs from fixtures unless MISP_URL is configured.
        if source.name == "misp" and not source.configured():
            return self._fixtures
        if not source.configured():
            return None
        if self._http is None:
            self._http = HttpFetcher()
        return self._http

    # -- single source ------------------------------------------------------

    async def _lookup_one(self, source: IntelSource, target: EnrichmentTarget) -> Enrichment:
        key = target.cache_key(source.name)

        cached = await self.cache.get(key)
        if cached is not None:
            record = self._record_from_cache(cached)
            if record is not None:
                return record

        breaker = self.breakers.get(source.name)
        if not breaker.allow():
            return Enrichment.failed(
                source.name,
                target,
                FailureKind.CIRCUIT_OPEN,
                f"circuit open for {source.name}",
            )

        if not source.network:
            try:
                record = await source.lookup_local(target)
            except Exception as exc:  # noqa: BLE001 - a local source must not escape either
                breaker.record_failure()
                return Enrichment.failed(
                    source.name, target, FailureKind.TRANSPORT, f"{type(exc).__name__}: {exc}"
                )
            breaker.record_success()
            await self._store(key, record, payload=None)
            return record

        fetcher = self._fetcher_for(source)
        if fetcher is None:
            return Enrichment.failed(
                source.name,
                target,
                FailureKind.NOT_CONFIGURED,
                f"{source.name} has no API key configured",
            )

        try:
            request = source.build_request(target)
        except Exception as exc:  # noqa: BLE001
            return Enrichment.failed(
                source.name, target, FailureKind.TRANSPORT, f"bad request: {exc}"
            )

        try:
            outcome = await fetcher.fetch(source.name, target, request)
        except RateLimited as exc:
            breaker.record_failure()
            stale = await self._stale(key)
            if stale is not None:
                log.warning("intel_rate_limited_served_stale", source=source.name)
                return stale
            log.warning("intel_rate_limited", source=source.name, **safe_request_summary(request))
            return Enrichment.failed(source.name, target, FailureKind.RATE_LIMIT, str(exc))
        except FetchError as exc:
            breaker.record_failure()
            if self.stale_on_timeout and exc.kind is FailureKind.TIMEOUT:
                stale = await self._stale(key)
                if stale is not None:
                    log.warning("intel_timeout_served_stale", source=source.name)
                    return stale
            log.warning(
                "intel_source_failed",
                source=source.name,
                kind=exc.kind.value,
                detail=exc.detail,
                **safe_request_summary(request),
            )
            return Enrichment.failed(source.name, target, exc.kind, exc.detail)
        except Exception as exc:  # noqa: BLE001 - belt and braces; never escape
            breaker.record_failure()
            return Enrichment.failed(
                source.name, target, FailureKind.TRANSPORT, f"{type(exc).__name__}: {exc}"
            )

        try:
            record = source.parse(target, outcome)
        except Exception as exc:  # noqa: BLE001 - malformed payload, not our crash
            breaker.record_failure()
            log.warning("intel_parse_failed", source=source.name, error=str(exc))
            return Enrichment.failed(
                source.name, target, FailureKind.MALFORMED, f"parse failed: {type(exc).__name__}"
            )

        breaker.record_success()
        await self._store(key, record, payload=outcome.payload)
        return record

    # -- cache plumbing -----------------------------------------------------

    def _record_from_cache(self, entry: dict[str, Any]) -> Enrichment | None:
        raw = entry.get("enrichment")
        if not isinstance(raw, dict):
            return None
        try:
            record = Enrichment.model_validate(raw)
        except Exception:  # noqa: BLE001 - a stale schema is a miss, not a crash
            return None
        return record.model_copy(update={"cached": True})

    async def _stale(self, key: str) -> Enrichment | None:
        getter = getattr(self.cache, "get_stale", None)
        entry = await getter(key) if getter is not None else await self.cache.get(key)
        if entry is None:
            return None
        return self._record_from_cache(entry)

    async def _store(self, key: str, record: Enrichment, *, payload: Any) -> None:
        if record.error is not None:
            return  # never cache a failure
        await self.cache.set(
            key,
            {
                "enrichment": record.model_dump(mode="json"),
                "stored_at": datetime.now(tz=UTC).isoformat(),
            },
            self.ttl_seconds,
        )
        if payload is not None and record.raw_ref:
            # Key the payload by the digest inside the citation handle, so
            # resolve_citation() finds it by raw_ref alone.
            digest = digest_from_raw_ref(record.raw_ref)
            if digest:
                await store_raw(self.cache, digest, payload)

    async def resolve_citation(self, raw_ref: str) -> Any | None:
        """Fetch back the raw response a citation points at."""
        digest = digest_from_raw_ref(raw_ref)
        return None if digest is None else await load_raw(self.cache, digest)

    async def resolve_record(self, raw_ref: str) -> Enrichment | None:
        """The typed record behind a citation handle.

        The handle carries the source and the indicator, so the record is
        found without a database: it is the cache entry that enrichment wrote.
        A record whose own ``raw_ref`` disagrees with the handle is not
        returned - that means the source answered differently since, and
        showing the newer answer under an older citation would misrepresent
        what the verdict was based on.
        """
        parts = parse_raw_ref(raw_ref)
        if parts is None:
            return None
        key = f"intel:v1:{parts['source']}:{parts['target_type']}:{parts['target']}"
        entry = await self.cache.get(key)
        if entry is None:
            getter = getattr(self.cache, "get_stale", None)
            entry = await getter(key) if getter is not None else None
        if entry is None:
            return None
        record = self._record_from_cache(entry)
        if record is None or record.raw_ref != raw_ref:
            return None
        return record

    # -- public API ---------------------------------------------------------

    async def lookup(self, target: EnrichmentTarget) -> EnrichmentBundle:
        """Query every source that handles this indicator, concurrently."""
        applicable = [s for s in self.sources if s.handles(target)]
        if not applicable:
            bundle = EnrichmentBundle.assemble(target, [], fetched_at=datetime.now(tz=UTC))
            return bundle

        records = await asyncio.gather(
            *(self._lookup_one(source, target) for source in applicable),
            return_exceptions=True,
        )

        resolved: list[Enrichment] = []
        for source, record in zip(applicable, records, strict=True):
            if isinstance(record, BaseException):
                # Should be unreachable - _lookup_one catches everything - but
                # an escaped exception must still not break the bundle.
                log.error("intel_unexpected_error", source=source.name, error=str(record))
                resolved.append(
                    Enrichment.failed(
                        source.name,
                        target,
                        FailureKind.TRANSPORT,
                        f"unexpected: {type(record).__name__}",
                    )
                )
            else:
                resolved.append(record)

        bundle = EnrichmentBundle.assemble(target, resolved)
        log.info(
            "intel_lookup",
            indicator=target.value,
            type=target.type.value,
            verdict=bundle.verdict.value,
            score=bundle.score,
            complete=bundle.complete,
            sources_ok=bundle.sources_ok,
            sources_failed=[f.source for f in bundle.sources_failed],
        )
        return bundle

    async def lookup_ip(self, ip: str) -> EnrichmentBundle:
        return await self.lookup(EnrichmentTarget.parse(TargetType.IP, ip))

    async def lookup_domain(self, domain: str) -> EnrichmentBundle:
        return await self.lookup(EnrichmentTarget.parse(TargetType.DOMAIN, domain))

    async def lookup_hash(self, digest: str) -> EnrichmentBundle:
        return await self.lookup(EnrichmentTarget.from_hash(digest))

    async def attack_technique(self, technique_id: str) -> EnrichmentBundle:
        return await self.lookup(EnrichmentTarget.parse(TargetType.TECHNIQUE, technique_id))

    def health(self) -> dict[str, Any]:
        return {
            "mode": self.mode.value,
            "ttl_seconds": self.ttl_seconds,
            "sources": [
                {
                    "name": s.name,
                    "supports": sorted(t.value for t in s.supports),
                    "network": s.network,
                    "configured": s.configured(),
                }
                for s in self.sources
            ],
            "breakers": self.breakers.snapshot(),
            "cache": {
                "hits": getattr(self.cache, "hits", 0),
                "misses": getattr(self.cache, "misses", 0),
                "stale_hits": getattr(self.cache, "stale_hits", 0),
            },
        }

    async def close(self) -> None:
        for fetcher in (self._http, self._fixtures):
            if fetcher is not None:
                await fetcher.close()
        await self.cache.close()


def force_source_failure(
    service: IntelService, source_name: str, kind: FailureKind = FailureKind.TIMEOUT
) -> None:
    """Point one source at a fetcher that always fails.

    Used by the tests and by the live failure-path demo, so the degraded path
    can be shown without unplugging anything.
    """
    failing = FailingFetcher(kind=kind)
    original = service._fetcher_for

    def chooser(source: IntelSource) -> Fetcher | None:
        if source.name == source_name:
            return failing
        return original(source)

    service._fetcher_for = chooser  # type: ignore[method-assign]


def build_default_sources(
    *,
    virustotal_key: str = "",
    abuseipdb_key: str = "",
    misp_url: str = "",
    misp_key: str = "",
    attack_stix_path: str | Path = "data/attack/enterprise-attack.json",
) -> list[IntelSource]:
    return [
        VirusTotalSource(virustotal_key),
        AbuseIPDBSource(abuseipdb_key),
        MISPSource(misp_url, misp_key),
        AttackSource(attack_stix_path),
    ]
