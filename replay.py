#!/usr/bin/env python3
"""Stream a dataset of alerts into Redpanda at an adjustable speed.

    python replay.py --file data/alerts.ndjson --speed 60
    python replay.py --file data/alerts.ndjson --dry-run

``--dry-run`` needs no infrastructure at all: it runs the real normalizer and
the real ingest worker against an in-memory store and prints the stats. Use it
as a pre-flight before the demo - it proves the dataset, the normalizer and the
worker agree before Redpanda is in the picture.

``--rebase`` (on by default) moves the historical window onto the present so
the console shows a live-looking queue. Alert ids come from the source-native
id field, so rebasing does not change them and the ground-truth labels still
match.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from triage.config import get_settings  # noqa: E402
from triage.ingest.worker import IngestWorker  # noqa: E402
from triage.logging import configure_logging, get_logger  # noqa: E402
from triage.normalize import (  # noqa: E402
    NormalizationError,
    normalize_envelope,
    rebase_envelope,
)
from triage.store.memory import InMemoryAlertStore  # noqa: E402
from triage.stream.producer import AlertProducer  # noqa: E402

log = get_logger("replay")

DEFAULT_MAX_GAP_SECONDS = 5.0

#: Coarsest timestamp resolution across the supported sources (firewall, EDR).
RENDER_TICK = timedelta(seconds=1)
MAX_NUDGES = 8


class ReplayError(RuntimeError):
    pass


def load_envelopes(path: Path, limit: int | None = None) -> list[dict[str, Any]]:
    """Read NDJSON envelopes, sorted by event time.

    A malformed line is a dataset bug, not something to stream at the worker,
    so this raises rather than quarantining.
    """
    envelopes: list[tuple[datetime, dict[str, Any]]] = []
    with path.open("r", encoding="utf-8") as handle:
        for lineno, line in enumerate(handle, start=1):
            text = line.strip()
            if not text:
                continue
            try:
                envelope = json.loads(text)
            except json.JSONDecodeError as exc:
                raise ReplayError(f"{path}:{lineno}: invalid JSON: {exc}") from exc
            try:
                alert = normalize_envelope(envelope)
            except NormalizationError as exc:
                raise ReplayError(f"{path}:{lineno}: {exc}") from exc
            envelopes.append((alert.ts, envelope))

    envelopes.sort(key=lambda item: item[0])
    ordered = [envelope for _ts, envelope in envelopes]
    return ordered[:limit] if limit else ordered


def plan_schedule(
    envelopes: list[dict[str, Any]],
    *,
    speed: float,
    rebase: bool,
    max_gap: float,
    start: datetime | None = None,
) -> list[tuple[float, dict[str, Any]]]:
    """Compute (delay_before_send, envelope) pairs.

    Gaps come from the dataset's own timestamps divided by ``speed`` and capped
    at ``max_gap`` so a quiet hour does not stall a five-minute demo.
    """
    if speed <= 0:
        raise ReplayError("--speed must be greater than 0")
    if not envelopes:
        return []

    times = [normalize_envelope(e).ts for e in envelopes]
    first = times[0]
    wall_start = start or datetime.now(tz=UTC)

    schedule: list[tuple[float, dict[str, Any]]] = []
    previous = first
    last_rendered: datetime | None = None
    for original_ts, envelope in zip(times, envelopes, strict=True):
        gap = max(0.0, (original_ts - previous).total_seconds() / speed)
        delay = min(gap, max_gap)
        previous = original_ts
        if rebase:
            offset = (original_ts - first).total_seconds() / speed
            target = wall_start + timedelta(seconds=offset)
            envelope = rebase_envelope(envelope, target)
            # firewall and EDR write whole-second timestamps. Compressing the
            # window truncates them, which can order two close alerts the wrong
            # way round - a queue showing the C2 callback before the payload
            # drop. Nudge forward a tick at a time until the rendered time is
            # not behind its predecessor. Ties are fine; going backwards is not.
            rendered = normalize_envelope(envelope).ts
            nudges = 0
            while last_rendered is not None and rendered < last_rendered and nudges < MAX_NUDGES:
                target = target + RENDER_TICK
                envelope = rebase_envelope(envelope, target)
                rendered = normalize_envelope(envelope).ts
                nudges += 1
            last_rendered = rendered
        schedule.append((delay, envelope))
    return schedule


async def replay_to_redpanda(
    schedule: list[tuple[float, dict[str, Any]]],
    *,
    bootstrap: str,
    topic: str,
    progress_every: int = 10,
) -> Counter:
    counts: Counter = Counter()
    async with AlertProducer(bootstrap, topic) as producer:
        for index, (delay, envelope) in enumerate(schedule, start=1):
            if delay:
                await asyncio.sleep(delay)
            alert = normalize_envelope(envelope)
            await producer.send(envelope, key=alert.id)
            counts[envelope["source"]] += 1
            if index % progress_every == 0 or index == len(schedule):
                log.info(
                    "replay_progress",
                    sent=index,
                    total=len(schedule),
                    last_alert=alert.id,
                )
    return counts


async def replay_dry_run(schedule: list[tuple[float, dict[str, Any]]]) -> None:
    """Full local pipeline: normalize -> ingest worker -> in-memory store."""
    store = InMemoryAlertStore()
    worker = IngestWorker(store)
    payloads = [json.dumps(envelope, separators=(",", ":")) for _delay, envelope in schedule]

    stats = await worker.handle_payloads(payloads)
    replay_again = await worker.handle_payloads(payloads)

    by_source = Counter(envelope["source"] for _d, envelope in schedule)
    by_severity: Counter = Counter()
    entities: set[str] = set()
    indicators: set[str] = set()
    for _delay, envelope in schedule:
        alert = normalize_envelope(envelope)
        by_severity[alert.severity.value] += 1
        entities |= alert.entity_keys()
        indicators |= {f"{i.type.value}:{i.value}" for i in alert.indicators()}

    total_gap = sum(delay for delay, _e in schedule)
    print("DRY RUN - nothing was sent to Redpanda\n")
    print(f"alerts in file        : {stats.received}")
    print(f"normalized            : {stats.normalized}")
    print(f"quarantined           : {stats.quarantined}")
    print(f"indexed (first pass)  : {stats.indexed}")
    print(f"store count           : {await store.count()}")
    print(f"replayed again        : indexed={replay_again.indexed} "
          f"duplicates={replay_again.duplicates}  <- idempotency")
    print(f"wall time if streamed : {total_gap:.1f}s")
    print(f"\nby source   : {dict(sorted(by_source.items()))}")
    print(f"by severity : {dict(sorted(by_severity.items()))}")
    print(f"distinct correlation entities : {len(entities)}")
    print(f"distinct enrichable indicators: {len(indicators)}")
    if stats.errors:
        print("\nerrors:")
        for error in stats.errors[:10]:
            print(f"  {error}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Replay security alerts into Redpanda.")
    parser.add_argument(
        "--file",
        default="data/alerts.ndjson",
        help="NDJSON dataset of {source, event} envelopes",
    )
    parser.add_argument(
        "--speed",
        type=float,
        default=60.0,
        help="speed multiplier vs the dataset's own timing (default: 60x)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="run the local pipeline and print stats; send nothing",
    )
    parser.add_argument("--limit", type=int, default=None, help="replay at most N alerts")
    parser.add_argument(
        "--max-gap",
        type=float,
        default=DEFAULT_MAX_GAP_SECONDS,
        help=f"cap any single inter-alert pause, seconds (default: {DEFAULT_MAX_GAP_SECONDS})",
    )
    rebase = parser.add_mutually_exclusive_group()
    rebase.add_argument(
        "--rebase",
        dest="rebase",
        action="store_true",
        default=True,
        help="shift the window onto now, so the queue looks live (default)",
    )
    rebase.add_argument(
        "--no-rebase",
        dest="rebase",
        action="store_false",
        help="keep the dataset's original timestamps",
    )
    parser.add_argument("--bootstrap", default=None, help="Redpanda bootstrap servers")
    parser.add_argument("--topic", default=None, help="topic to publish to")
    parser.add_argument("--log-level", default=None)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    settings = get_settings()
    configure_logging(args.log_level or settings.log_level)

    path = Path(args.file)
    if not path.exists():
        print(
            f"dataset not found: {path}\n"
            "generate it first:  python tools/generate_dataset.py --out-dir data",
            file=sys.stderr,
        )
        return 2

    try:
        envelopes = load_envelopes(path, args.limit)
        schedule = plan_schedule(
            envelopes,
            speed=args.speed,
            rebase=args.rebase,
            max_gap=args.max_gap,
        )
    except ReplayError as exc:
        print(f"replay failed: {exc}", file=sys.stderr)
        return 1

    if not schedule:
        print(f"no alerts in {path}", file=sys.stderr)
        return 1

    if args.dry_run:
        asyncio.run(replay_dry_run(schedule))
        return 0

    bootstrap = args.bootstrap or settings.redpanda_bootstrap
    topic = args.topic or settings.alerts_topic
    log.info(
        "replay_starting",
        file=str(path),
        alerts=len(schedule),
        speed=args.speed,
        rebase=args.rebase,
        bootstrap=bootstrap,
        topic=topic,
    )
    try:
        counts = asyncio.run(replay_to_redpanda(schedule, bootstrap=bootstrap, topic=topic))
    except Exception as exc:  # noqa: BLE001 - surface broker problems plainly
        print(f"replay failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    log.info("replay_complete", total=sum(counts.values()), by_source=dict(counts))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
