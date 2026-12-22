"""Which indicators an incident is enriched on, and how.

Two concerns, kept apart on purpose.

**Selection.** An incident with eighteen alerts can carry thirty indicators,
most of them internal and uninteresting. ``indicators_for`` picks the ones
worth spending an intel call on, in a deterministic order, capped. It reuses
the correlation denylist so an indicator the correlator dismissed as noise
does not come back as evidence, and it skips private addresses - no public
feed knows anything about 10.4.2.17, and asking wastes a call and a cache
entry.

**Fetching.** ``Enricher`` is a protocol, so the graph does not care whether
the answers come from the MCP tools, the service object, or a fixture. The
default is ``MCPToolEnricher``, which calls the intel MCP server's own tool
functions - the brief asks for enrichment "via the intel MCP tools", and
calling them directly rather than reimplementing the lookups means triage and
an analyst's MCP client see exactly the same projection.

No lookup raises. A dead source returns a bundle with ``sources_failed``
populated, which is what feeds the confidence penalty. Silence must cost
confidence, not crash the run.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from triage.correlate.entities import DEFAULT_DENY, EntityKind, extract_entities
from triage.correlate.models import Incident
from triage.intel.models import EnrichmentBundle, EnrichmentTarget, InvalidTarget, TargetType
from triage.logging import get_logger
from triage.schemas.alert import Alert

log = get_logger(__name__)

#: Cap on intel calls per incident. Enough for the real clusters in the
#: dataset (the largest needs 7) with headroom, low enough that a correlation
#: bug cannot turn into a few hundred API calls.
MAX_INDICATORS = 12

#: Entity kinds that map onto an intel lookup at all. Hosts and users are
#: internal; no external feed has an opinion on them.
ENRICHABLE_KINDS: dict[EntityKind, TargetType] = {
    EntityKind.IP: TargetType.IP,
    EntityKind.DOMAIN: TargetType.DOMAIN,
    EntityKind.HASH: TargetType.SHA256,
}


@runtime_checkable
class Enricher(Protocol):
    """Anything that can answer "what is known about this indicator?"."""

    async def lookup(self, target: EnrichmentTarget) -> EnrichmentBundle: ...


@dataclass(frozen=True)
class EnrichmentOutcome:
    """What enrichment produced for one incident."""

    bundles: tuple[EnrichmentBundle, ...] = ()
    #: Indicators that were selected but whose lookup blew up entirely. Should
    #: stay empty - the intel layer is built not to raise - but if it ever
    #: happens, triage must degrade rather than die.
    errored: tuple[str, ...] = ()

    @property
    def complete(self) -> bool:
        return not self.errored and all(b.complete for b in self.bundles)

    @property
    def citations(self) -> list[str]:
        refs: list[str] = []
        for bundle in self.bundles:
            refs.extend(bundle.citations)
        return list(dict.fromkeys(refs))


def _is_public_ip(value: str) -> bool:
    import ipaddress

    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    return addr.is_global


def indicators_for(
    incident: Incident,
    alerts: Sequence[Alert],
    *,
    limit: int = MAX_INDICATORS,
    deny: Iterable[str] = DEFAULT_DENY,
) -> list[EnrichmentTarget]:
    """Pick this incident's enrichable indicators, deterministically.

    Ordered by kind (domains, then public IPs, then hashes) and then
    lexically, so the same incident always produces the same call sequence and
    the same cache keys. Domains first because they are the cheapest strong
    signal in this dataset; hashes last because a hash lookup that misses
    tells you very little.
    """
    denied = {d.lower() for d in deny}
    member_ids = set(incident.alert_ids)
    by_kind: dict[EntityKind, set[str]] = {kind: set() for kind in ENRICHABLE_KINDS}

    for alert in alerts:
        if alert.id not in member_ids:
            continue
        for entity in extract_entities(alert):
            if entity.kind not in ENRICHABLE_KINDS:
                continue
            if entity.key.lower() in denied or entity.value.lower() in denied:
                continue
            if entity.kind is EntityKind.IP and not _is_public_ip(entity.value):
                continue
            by_kind[entity.kind].add(entity.value)

    ordered: list[EnrichmentTarget] = []
    for kind in (EntityKind.DOMAIN, EntityKind.IP, EntityKind.HASH):
        for value in sorted(by_kind.get(kind, ())):
            try:
                if kind is EntityKind.HASH:
                    # Length decides md5/sha1/sha256; the normalizer accepts
                    # all three and the entity graph does not record which.
                    ordered.append(EnrichmentTarget.from_hash(value))
                else:
                    ordered.append(EnrichmentTarget.parse(ENRICHABLE_KINDS[kind], value))
            except InvalidTarget as exc:
                # An indicator the intel layer will not accept is a normalizer
                # problem, not a triage problem. Log it and carry on.
                log.warning("indicator_rejected", value=value, kind=kind.value, error=str(exc))
    return ordered[:limit]


class MCPToolEnricher:
    """Enrichment through the intel MCP server's own tool functions."""

    def __init__(self) -> None:
        # Imported here so importing the graph does not pull in the MCP SDK
        # for callers that inject their own enricher.
        from triage.intel import server as intel_server

        self._server = intel_server

    async def lookup(self, target: EnrichmentTarget) -> EnrichmentBundle:
        service = self._server.get_service()
        return await service.lookup(target)


class ServiceEnricher:
    """Enrichment straight off an ``IntelService``."""

    def __init__(self, service: Any) -> None:
        self._service = service

    async def lookup(self, target: EnrichmentTarget) -> EnrichmentBundle:
        return await self._service.lookup(target)


class NullEnricher:
    """No intel at all.

    Not the same as "everything came back clean": every bundle it returns is
    marked incomplete, so confidence is penalised and nothing auto-closes on
    the strength of intel that was never fetched.
    """

    async def lookup(self, target: EnrichmentTarget) -> EnrichmentBundle:
        from datetime import UTC, datetime

        from triage.intel.models import FailureKind, SourceFailure

        return EnrichmentBundle(
            indicator=target.value,
            indicator_type=target.type,
            fetched_at=datetime.now(tz=UTC),
            records=[],
            sources_ok=[],
            sources_failed=[
                SourceFailure(
                    source="disabled",
                    kind=FailureKind.NOT_CONFIGURED,
                    detail="enrichment disabled",
                )
            ],
        )


async def enrich_incident(
    enricher: Enricher,
    targets: Sequence[EnrichmentTarget],
    *,
    concurrency: int = 4,
) -> EnrichmentOutcome:
    """Look up every target. Never raises, whatever the sources do."""
    if not targets:
        return EnrichmentOutcome()

    semaphore = asyncio.Semaphore(max(1, concurrency))

    async def one(target: EnrichmentTarget) -> EnrichmentBundle | BaseException:
        async with semaphore:
            try:
                return await enricher.lookup(target)
            except Exception as exc:  # noqa: BLE001 - enrichment must not kill triage
                log.error(
                    "enrichment_failed",
                    indicator=target.value,
                    error=f"{type(exc).__name__}: {exc}",
                )
                return exc

    results = await asyncio.gather(*(one(t) for t in targets))

    bundles: list[EnrichmentBundle] = []
    errored: list[str] = []
    for target, result in zip(targets, results, strict=True):
        if isinstance(result, EnrichmentBundle):
            bundles.append(result)
        else:
            errored.append(target.value)
    return EnrichmentOutcome(bundles=tuple(bundles), errored=tuple(errored))
