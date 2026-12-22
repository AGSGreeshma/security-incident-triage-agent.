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
import json
import os
import sys
from collections.abc import Iterable, Mapping, Sequence
from contextlib import AsyncExitStack
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol, runtime_checkable

from triage.correlate.entities import DEFAULT_DENY, EntityKind, extract_entities
from triage.correlate.models import Incident
from triage.intel.models import (
    Enrichment,
    EnrichmentBundle,
    EnrichmentTarget,
    FailureKind,
    InvalidTarget,
    SourceFailure,
    TargetType,
    Verdict,
)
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


#: Which MCP tool answers for which indicator type, and the argument name it
#: expects. Kept as data so a drift between this and the server's signatures
#: is one table to check rather than a chain of if-statements.
MCP_TOOL_FOR: dict[TargetType, tuple[str, str]] = {
    TargetType.IP: ("lookup_ip", "ip"),
    TargetType.DOMAIN: ("lookup_domain", "domain"),
    TargetType.SHA256: ("lookup_hash", "sha256"),
    TargetType.TECHNIQUE: ("attack_technique", "technique_id"),
}


class MCPToolEnricher:
    """Enrichment over a real MCP session, the way an analyst's client sees it.

    Spawns ``python -m triage.intel.server`` on stdio and calls its tools
    through the protocol, rather than reaching past it into the service
    object. That costs a subprocess and a round trip, and buys the thing worth
    buying: triage and an analyst's MCP client exercise the same tool
    signatures, the same validation and the same projection. A bug that only
    shows up over the wire - a tool renamed, an argument spelled differently,
    a result that does not serialise - is a bug this path finds.

    The session is opened on first use and kept for the life of the enricher,
    because an incident's indicators are looked up together and a process
    launch per indicator would dominate the latency.
    """

    def __init__(
        self,
        *,
        command: str | None = None,
        args: Sequence[str] | None = None,
        env: dict[str, str] | None = None,
        cwd: str | None = None,
    ) -> None:
        self._command = command or sys.executable
        self._args = list(args) if args is not None else ["-m", "triage.intel.server"]
        self._env = env
        self._cwd = cwd
        self._client: Any = None
        self._stack: AsyncExitStack | None = None
        self._lock = asyncio.Lock()

    async def _session(self) -> Any:
        if self._client is not None:
            return self._client
        async with self._lock:
            if self._client is not None:  # pragma: no cover - raced to it
                return self._client
            from mcp import Client, StdioServerParameters

            params = StdioServerParameters(
                command=self._command,
                args=self._args,
                env=self._env if self._env is not None else dict(os.environ),
                cwd=self._cwd or os.getcwd(),
            )
            stack = AsyncExitStack()
            client = await stack.enter_async_context(Client(params, raise_exceptions=True))
            self._stack = stack
            self._client = client
            log.info("mcp_session_opened", server="intel", command=self._command)
            return client

    async def lookup(self, target: EnrichmentTarget) -> EnrichmentBundle:
        mapping = MCP_TOOL_FOR.get(target.type)
        if mapping is None:
            raise InvalidTarget(f"no MCP tool answers for {target.type.value}")
        tool, argument = mapping

        client = await self._session()
        result = await client.call_tool(tool, {argument: target.value})
        payload = getattr(result, "structured_content", None)
        if payload is None:
            # Older servers, or a tool that only returned text. Parse the one
            # text block rather than guessing.
            blocks = [b for b in (getattr(result, "content", None) or []) if hasattr(b, "text")]
            if not blocks:
                raise InvalidTarget(f"{tool} returned no readable result")
            payload = json.loads(blocks[0].text)

        return bundle_from_prompt_safe(payload, target)

    async def aclose(self) -> None:
        stack, self._stack, self._client = self._stack, None, None
        if stack is not None:
            await stack.aclose()
            log.info("mcp_session_closed", server="intel")

    # The session sits on an anyio task group, which must be entered and left
    # in the same task. `async with` is the way to guarantee that; the lazy
    # path in `_session()` exists for callers who hand the enricher to the
    # graph and let it live for the process.
    async def __aenter__(self) -> MCPToolEnricher:
        await self._session()
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()


def bundle_from_prompt_safe(
    payload: Mapping[str, Any],
    target: EnrichmentTarget,
) -> EnrichmentBundle:
    """Rebuild a bundle from what an MCP tool returned.

    The tool answers with ``prompt_safe()``, which is a *projection*: it drops
    vendor prose and error detail on purpose. Reconstructing from it therefore
    gives a bundle that carries less than the in-process one, and that is the
    point - it carries exactly what is allowed to reach a prompt. The fields
    triage actually reads (verdict, score, completeness, failed sources,
    citations) all survive the round trip.
    """
    if not payload.get("ok", True):
        kind = FailureKind.UNSUPPORTED
        return EnrichmentBundle(
            indicator=target.value,
            indicator_type=target.type,
            fetched_at=datetime.now(tz=UTC),
            sources_failed=[
                SourceFailure(source="intel-mcp", kind=kind, detail="tool rejected the argument")
            ],
        )

    records: list[Enrichment] = []
    now = datetime.now(tz=UTC)
    for raw in payload.get("records", []) or []:
        records.append(
            Enrichment(
                indicator=str(raw.get("indicator", target.value)),
                indicator_type=TargetType(str(raw.get("indicator_type", target.type.value))),
                verdict=Verdict(str(raw.get("verdict", "unknown"))),
                score=float(raw.get("score", 0.0) or 0.0),
                source=str(raw.get("source", "unknown")),
                fetched_at=now,
                cached=bool(raw.get("cached", False)),
                raw_ref=raw.get("raw_ref"),
                labels=list(raw.get("labels", []) or []),
                stats=dict(raw.get("stats", {}) or {}),
                attack_techniques=list(raw.get("attack_techniques", []) or []),
                technique_name=raw.get("technique_name"),
                technique_tactics=list(raw.get("technique_tactics", []) or []),
                # The projection carries the failure *kind*, never the prose.
                error=raw.get("error"),
                failure_kind=FailureKind(raw["error"]) if raw.get("error") else None,
            )
        )

    return EnrichmentBundle(
        indicator=str(payload.get("indicator", target.value)),
        indicator_type=TargetType(str(payload.get("indicator_type", target.type.value))),
        verdict=Verdict(str(payload.get("verdict", "unknown"))),
        score=float(payload.get("score", 0.0) or 0.0),
        fetched_at=now,
        records=records,
        sources_ok=list(payload.get("sources_ok", []) or []),
        sources_failed=[
            SourceFailure(
                source=str(f.get("source", "unknown")),
                kind=FailureKind(str(f.get("kind", "http_error"))),
                detail=str(f.get("kind", "http_error")),
            )
            for f in (payload.get("sources_failed", []) or [])
        ],
    )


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
