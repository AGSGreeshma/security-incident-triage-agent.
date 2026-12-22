#!/usr/bin/env python3
"""Exercise the intel MCP tools from the command line.

    python tools/intel_demo.py 185.220.101.47
    python tools/intel_demo.py 185.220.101.47 --fail virustotal
    python tools/intel_demo.py --technique T1003.001

Runs in fixture mode by default: no keys, no network. `--fail <source>` points
one source at a fetcher that always times out, which is the degraded path the
demo shows live.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from triage.intel import InMemoryCache, IntelService, build_default_sources  # noqa: E402
from triage.intel.models import EnrichmentTarget, FailureKind  # noqa: E402
from triage.intel.service import IntelMode, force_source_failure  # noqa: E402
from triage.logging import configure_logging  # noqa: E402

BAR = "-" * 72


def render(bundle) -> None:
    print(f"\nindicator : {bundle.indicator}  ({bundle.indicator_type.value})")
    print(f"verdict   : {bundle.verdict.value.upper()}   score {bundle.score:.2f}")
    print(f"complete  : {bundle.complete}", end="")
    if not bundle.complete:
        print(f"   <-- ENRICHMENT INCOMPLETE, lower confidence by {bundle.confidence_penalty}")
    else:
        print()
    print(BAR)
    print(f"{'source':<12} {'verdict':<11} {'score':>5}  {'cached':<6} detail")
    print(BAR)
    for record in bundle.records:
        if record.error:
            detail = f"FAILED ({record.failure_kind.value}): {record.error}"
        else:
            bits = []
            if record.technique_name:
                bits.append(f"{record.technique_name} [{', '.join(record.technique_tactics)}]")
            if record.stats:
                bits.append(" ".join(f"{k}={v}" for k, v in list(record.stats.items())[:4]))
            if record.labels:
                bits.append(f"labels={','.join(record.labels[:4])}")
            detail = "  ".join(bits) or "-"
        print(
            f"{record.source:<12} {record.verdict.value:<11} {record.score:>5.2f}  "
            f"{str(record.cached):<6} {detail}"
        )
    print(BAR)
    if bundle.sources_failed:
        print("failed sources:")
        for failure in bundle.sources_failed:
            print(f"  {failure.source}: {failure.kind.value} - {failure.detail}")
    print("citations:")
    for citation in bundle.citations:
        print(f"  {citation}")


async def run(args: argparse.Namespace) -> int:
    service = IntelService(
        build_default_sources(
            attack_stix_path=REPO_ROOT / "data" / "attack" / "enterprise-attack.json"
        ),
        cache=InMemoryCache(),
        mode=IntelMode.FIXTURE if args.fixture else IntelMode.LIVE,
        fixture_root=REPO_ROOT / "fixtures" / "intel",
    )
    for source in args.fail or []:
        force_source_failure(service, source, FailureKind(args.fail_kind))
        print(f"!! forcing {source} to fail with {args.fail_kind}")

    try:
        if args.technique:
            bundle = await service.attack_technique(args.technique)
        else:
            target = (
                EnrichmentTarget.from_hash(args.indicator)
                if args.kind == "auto" and len(args.indicator) in (32, 40, 64)
                else EnrichmentTarget.parse(
                    args.kind if args.kind != "auto" else _guess(args.indicator), args.indicator
                )
            )
            bundle = await service.lookup(target)

        render(bundle)
        if args.json:
            print("\nprompt-safe payload sent to the model:")
            print(json.dumps(bundle.prompt_safe(), indent=2))
        if args.twice:
            print("\n== second call (expect cached=True) ==")
            render(
                await service.lookup(
                    EnrichmentTarget.parse(bundle.indicator_type, bundle.indicator)
                )
            )
    finally:
        await service.close()
    return 0


def _guess(value: str) -> str:
    if len(value) in (32, 40, 64) and all(c in "0123456789abcdefABCDEF" for c in value):
        return {32: "md5", 40: "sha1", 64: "sha256"}[len(value)]
    if value.replace(".", "").isdigit() or ":" in value:
        return "ip"
    return "domain"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Intel lookup demo.")
    parser.add_argument("indicator", nargs="?", default="185.220.101.47")
    parser.add_argument("--kind", default="auto", help="ip|domain|md5|sha1|sha256|auto")
    parser.add_argument("--technique", default=None, help="look up an ATT&CK technique instead")
    parser.add_argument("--fail", action="append", help="force a source to fail (repeatable)")
    parser.add_argument("--fail-kind", default="timeout", help="timeout|rate_limit|http_error")
    parser.add_argument("--live", dest="fixture", action="store_false", default=True)
    parser.add_argument("--json", action="store_true", help="also print the prompt-safe payload")
    parser.add_argument("--twice", action="store_true", help="call twice to show the cache")
    parser.add_argument("--log-level", default="WARNING")
    args = parser.parse_args(argv)

    configure_logging(args.log_level, force_json=False)
    return asyncio.run(run(args))


if __name__ == "__main__":
    raise SystemExit(main())
