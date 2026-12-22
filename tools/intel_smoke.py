#!/usr/bin/env python
"""One real lookup against each configured threat-intel API.

    python tools/intel_smoke.py                 whatever keys are configured
    python tools/intel_smoke.py --ip 8.8.8.8     a different indicator
    python tools/intel_smoke.py --save           write the result under docs/

Every fixture in this repo was hand-written against the published response
shapes, not recorded from a real API. That is a real gap, and the only honest
way to close it is to call the APIs once and check the parsers against what
actually comes back. This script does that, reports field by field whether the
parser got what it expected, and - when no key is configured - says so plainly
and exits 0, because "not verified" is a result and not a failure.

What it does **not** do: print any part of a key, send anything but one public
indicator, or write a fixture. Recording fixtures is `tools/record_fixtures.py`
and is a separate, deliberate step.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT / "src") not in sys.path:  # pragma: no cover - script bootstrap
    sys.path.insert(0, str(REPO_ROOT / "src"))

#: A famously benign public address: Google's resolver. Looking it up tells us
#: the parser works without implying anything about anyone's infrastructure.
DEFAULT_IP = "8.8.8.8"

RULE = "-" * 72


def say(text: str = "") -> None:
    print(text, flush=True)


def describe(record) -> list[tuple[str, str, bool]]:  # noqa: ANN001 - Enrichment
    """Which typed fields the parser filled, and whether each looks sane.

    Deliberately checks types and ranges rather than values: the point is that
    the parser mapped the response onto the contract, not that a particular IP
    has a particular score today.
    """
    checks: list[tuple[str, str, bool]] = [
        ("verdict", record.verdict.value, record.verdict is not None),
        ("score in 0..1", f"{record.score:.3f}", 0.0 <= record.score <= 1.0),
        ("source", record.source, bool(record.source)),
        ("fetched_at is UTC", str(record.fetched_at), record.fetched_at.tzinfo is not None),
        (
            "raw_ref is a digest reference",
            str(record.raw_ref),
            bool(record.raw_ref) and "sha256:" in str(record.raw_ref),
        ),
        (
            "labels are strings",
            f"{len(record.labels)} labels",
            all(isinstance(label, str) for label in record.labels),
        ),
        (
            "stats are integers",
            f"{len(record.stats)} counters",
            all(isinstance(v, int) for v in record.stats.values()),
        ),
    ]
    return checks


async def smoke(args: argparse.Namespace) -> int:
    from triage.config import get_settings
    from triage.intel.models import EnrichmentTarget, TargetType
    from triage.intel.service import IntelMode, IntelService

    settings = get_settings()
    configured = {
        "virustotal": bool(settings.virustotal_api_key),
        "abuseipdb": bool(settings.abuseipdb_api_key),
        "misp": bool(settings.misp_url and settings.misp_api_key),
    }

    say(RULE)
    say("  THREAT-INTEL SMOKE TEST (real APIs)")
    say(RULE)
    say(f"  indicator: {args.ip}  (a public resolver, chosen for being dull)")
    say()
    for name, present in configured.items():
        say(f"    {name:<12} {'key configured' if present else 'NO KEY'}")
    say()

    if not any(configured.values()):
        say("  RESULT: NOT VERIFIED.")
        say()
        say("  No threat-intel key is configured, so no real API was called and")
        say("  the parsers have not been checked against a real response. The")
        say("  fixtures in this repo were written by hand from the published")
        say("  response shapes; they are plausible, not recorded. Treat every")
        say("  enrichment result in the demo as coming from those fixtures.")
        say()
        say("  To verify: set VIRUSTOTAL_API_KEY and/or ABUSEIPDB_API_KEY in")
        say("  .env and run `make intel-smoke` again.")
        return 0

    # Live mode and no cache: a cache hit would prove nothing about a parser.
    service = IntelService.from_settings(
        settings, mode=IntelMode.LIVE, cache=None, ttl_seconds=0
    )
    target = EnrichmentTarget(type=TargetType.IP, value=args.ip)
    try:
        bundle = await service.enrich([target])
    finally:
        await service.aclose()

    say(RULE)
    outcome: dict[str, object] = {
        "checked_at": datetime.now(tz=UTC).isoformat(),
        "indicator": args.ip,
        "sources": {},
    }
    failures = 0
    for record in bundle.records:
        if record.source not in configured:
            continue  # ATT&CK is local, not an API
        say(f"  {record.source}")
        if record.error:
            say(f"    FAILED: {record.failure_kind.value if record.failure_kind else '?'} "
                f"- {record.error}")
            outcome["sources"][record.source] = {
                "ok": False,
                "failure": record.failure_kind.value if record.failure_kind else None,
                "error": record.error,
            }
            failures += 1
            say()
            continue
        checks = describe(record)
        for label, value, ok in checks:
            say(f"    [{'ok' if ok else 'XX'}] {label:<28} {value}")
        parsed_ok = all(ok for _, _, ok in checks)
        failures += 0 if parsed_ok else 1
        outcome["sources"][record.source] = {
            "ok": parsed_ok,
            "verdict": record.verdict.value,
            "score": record.score,
            "labels": len(record.labels),
            "stats": len(record.stats),
        }
        say()

    say(RULE)
    if failures:
        say(f"  RESULT: {failures} source(s) did not parse cleanly. See above.")
    else:
        say("  RESULT: VERIFIED. Every configured source answered and its")
        say("  response mapped onto the typed contract.")
    say()
    say("  Note: the response body itself is UNTRUSTED. Only typed fields are")
    say("  kept; no free text from these APIs reaches a prompt.")
    say()
    outcome["result"] = "verified" if not failures else "parser_mismatch"

    if args.save:
        path = REPO_ROOT / "docs" / "intel-smoke.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(outcome, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        say(f"  saved: {path}")
        say()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--ip", default=DEFAULT_IP, help="indicator to look up")
    parser.add_argument("--save", action="store_true", help="write docs/intel-smoke.json")
    return parser


def main(argv: list[str] | None = None) -> int:
    return asyncio.run(smoke(build_parser().parse_args(argv)))


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
