"""The `intel` MCP server.

Exposes four typed tools over stdio:

    lookup_ip(ip)                 lookup_hash(sha256)
    lookup_domain(domain)         attack_technique(technique_id)

Three properties the rest of the system depends on:

**No tool raises.** A bad argument, a dead API, an open circuit - all come back
as a structured result. An exception here would abort enrichment for a whole
incident; a typed `unknown` lets triage carry on with a worse picture and say
so.

**Arguments are validated before use.** Tool arguments originate in alert text
by way of a model, so they are untrusted. `EnrichmentTarget` parses and
normalizes every one before a source sees it; nothing reaches an HTTP path
unchecked.

**Results are prompt-safe.** Tools return `bundle.prompt_safe()`, never the
vendor payload. Verdicts, bounded labels, integer counters and citation
handles - no free text from any API.

Run it:
    python -m triage.intel.server
"""

from __future__ import annotations

import asyncio
from typing import Any

from mcp.server.mcpserver import MCPServer
from pydantic import ValidationError

from triage.config import get_settings
from triage.intel.models import InvalidTarget
from triage.intel.service import IntelService
from triage.logging import configure_logging, get_logger

log = get_logger(__name__)

INSTRUCTIONS = """\
Threat-intelligence lookups for security triage.

Every tool returns one record per source, each with a verdict
(malicious/suspicious/benign/unknown), a 0-1 score and a `raw_ref` citation
handle. Cite `raw_ref` values as evidence.

Check `complete`. When it is false at least one source failed, the picture is
partial, and confidence must be reduced by `confidence_penalty`. Treat a
missing source as missing information, never as "nothing found".

`attack_technique` is descriptive: it returns a technique's name and tactics,
and always reports verdict "unknown" because ATT&CK does not judge indicators.
"""

_service: IntelService | None = None


def get_service() -> IntelService:
    global _service
    if _service is None:
        _service = IntelService.from_settings(get_settings())
    return _service


def set_service(service: IntelService) -> None:
    """Inject a service. Used by the tests and the demo script."""
    global _service
    _service = service


def _invalid(detail: str, indicator: str) -> dict[str, Any]:
    return {
        "ok": False,
        "error": "invalid_indicator",
        "detail": detail,
        "indicator": indicator[:120],
        "complete": False,
        "records": [],
        "citations": [],
    }


async def _lookup(kind: str, value: str) -> dict[str, Any]:
    """Shared body for the three indicator tools. Never raises."""
    service = get_service()
    try:
        if kind == "hash":
            bundle = await service.lookup_hash(value)
        elif kind == "ip":
            bundle = await service.lookup_ip(value)
        elif kind == "domain":
            bundle = await service.lookup_domain(value)
        else:
            bundle = await service.attack_technique(value)
    except (InvalidTarget, ValidationError) as exc:
        return _invalid(str(exc), value)
    except Exception as exc:  # noqa: BLE001 - a tool must always answer
        log.error("intel_tool_failed", kind=kind, error=f"{type(exc).__name__}: {exc}")
        return {
            "ok": False,
            "error": "lookup_failed",
            "detail": type(exc).__name__,
            "indicator": str(value)[:120],
            "complete": False,
            "records": [],
            "citations": [],
        }
    return {"ok": True, **bundle.prompt_safe()}


server = MCPServer(
    name="intel",
    instructions=INSTRUCTIONS,
    version="0.1.0",
)


@server.tool(
    name="lookup_ip",
    description=(
        "Look up an IPv4/IPv6 address in VirusTotal, AbuseIPDB and MISP. "
        "Returns a verdict and score per source with citation handles. "
        "Check `complete` before trusting the absence of a detection."
    ),
)
async def lookup_ip(ip: str) -> dict[str, Any]:
    return await _lookup("ip", ip)


@server.tool(
    name="lookup_domain",
    description=(
        "Look up a domain name in VirusTotal and MISP. Returns a verdict and "
        "score per source with citation handles."
    ),
)
async def lookup_domain(domain: str) -> dict[str, Any]:
    return await _lookup("domain", domain)


@server.tool(
    name="lookup_hash",
    description=(
        "Look up a file hash (md5, sha1 or sha256; the type is inferred from "
        "the digest length) in VirusTotal and MISP."
    ),
)
async def lookup_hash(sha256: str) -> dict[str, Any]:
    return await _lookup("hash", sha256)


@server.tool(
    name="attack_technique",
    description=(
        "Describe a MITRE ATT&CK technique (e.g. T1003.001) from the local "
        "STIX bundle: name, tactics and platforms. Descriptive only - the "
        "verdict is always 'unknown' because ATT&CK does not judge indicators."
    ),
)
async def attack_technique(technique_id: str) -> dict[str, Any]:
    return await _lookup("technique", technique_id)


@server.tool(
    name="intel_health",
    description=(
        "Report intel subsystem state: mode, which sources are configured, "
        "circuit-breaker status and cache counters. Use it to explain a "
        "degraded or incomplete enrichment."
    ),
)
async def intel_health() -> dict[str, Any]:
    return get_service().health()


def main() -> None:
    settings = get_settings()
    configure_logging(settings.log_level)
    service = get_service()
    log.info(
        "intel_mcp_starting",
        mode=service.mode.value,
        sources=[s.name for s in service.sources],
    )
    try:
        server.run(transport="stdio")
    finally:
        asyncio.run(service.close())


if __name__ == "__main__":
    main()
