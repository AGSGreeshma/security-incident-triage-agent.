"""Correlation CLI.

    python -m triage.correlate migrate              apply pending migrations
    python -m triage.correlate rebuild              rebuild from OpenSearch
    python -m triage.correlate rebuild --file F     rebuild from an NDJSON file
    python -m triage.correlate list                 list incidents
    python -m triage.correlate show INC-...         one incident and its timeline
    python -m triage.correlate worker               follow the alert stream

``rebuild`` is the authority: it reads every stored alert and recomputes the
partition in one pass. The worker keeps up with the stream between rebuilds.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from triage.config import Settings, get_settings
from triage.correlate.engine import CorrelationEngine, assemble_incidents
from triage.correlate.entities import CorrelationPolicy
from triage.correlate.models import Incident
from triage.correlate.partition import partition
from triage.correlate.repository import (
    IncidentRepository,
    InMemoryIncidentRepository,
    PostgresIncidentRepository,
)
from triage.correlate.techniques import AttackTechniqueResolver
from triage.correlate.timeline import render_timeline
from triage.correlate.worker import CorrelationWorker
from triage.db.migrate import migrate as run_migrations
from triage.db.migrate import pending as pending_migrations
from triage.db.pool import DatabaseUnavailable, connect
from triage.db.pool import run as run_async
from triage.logging import configure_logging, get_logger
from triage.normalize import NormalizationError, normalize_line
from triage.schemas.alert import Alert

log = get_logger(__name__)


# --------------------------------------------------------------------------
# Loading alerts
# --------------------------------------------------------------------------


def load_file(path: str | Path) -> list[Alert]:
    alerts: list[Alert] = []
    rejected = 0
    with Path(path).open("r", encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            try:
                alerts.append(normalize_line(line))
            except NormalizationError as exc:
                rejected += 1
                log.warning("rebuild_line_rejected", error=str(exc))
    if rejected:
        print(f"warning: {rejected} line(s) could not be normalized", file=sys.stderr)
    return alerts


async def load_opensearch(settings: Settings) -> list[Alert]:
    from triage.store.opensearch import OpenSearchAlertStore

    store = OpenSearchAlertStore(settings.opensearch_url, settings.opensearch_alerts_index)
    try:
        return [alert async for alert in store.iter_alerts()]
    finally:
        await store.close()


def repository(settings: Settings, *, in_memory: bool) -> IncidentRepository:
    if in_memory:
        return InMemoryIncidentRepository()
    return PostgresIncidentRepository(settings.database_url)


# --------------------------------------------------------------------------
# Rendering
# --------------------------------------------------------------------------


def print_incident(incident: Incident, *, technique_names: dict[str, str] | None = None) -> None:
    print(f"{incident.id}   status={incident.status.value}")
    print(f"  alerts      : {incident.alert_count}")
    print(f"  seed        : {incident.seed_alert_id}")
    print(f"  window      : {incident.first_seen} -> {incident.last_seen}")
    print(f"  max severity: {incident.max_severity.value}")
    if incident.merged_ids:
        print(f"  merged ids  : {', '.join(incident.merged_ids)}")
    print(f"  entities    : {', '.join(incident.entities) or '(none)'}")
    if incident.ignored_entities:
        print("  ignored     :")
        for item in incident.ignored_entities:
            print(f"      {item.key}  ({item.reason.value}, degree={item.degree})")
    if incident.techniques:
        print("  techniques  :")
        for technique in incident.techniques:
            name = technique.name or "(not in bundle)"
            tactics = ", ".join(technique.tactics) or "-"
            print(f"      {technique.technique_id:<12} {name:<38} [{tactics}]")
    print()
    print("  timeline:")
    names = technique_names or {t.technique_id: t.name for t in incident.techniques if t.name}
    body = render_timeline(incident.timeline, technique_names=names)
    for line in body.splitlines():
        print(f"    {line}")


def print_summary(incidents: list[Incident]) -> None:
    print(f"{'incident':<20} {'alerts':>6} {'severity':<9} {'first seen':<20} techniques")
    print("-" * 94)
    for incident in sorted(incidents, key=lambda i: (-i.alert_count, i.id)):
        first = incident.first_seen.strftime("%Y-%m-%d %H:%M:%S") if incident.first_seen else "-"
        techniques = ", ".join(t.technique_id for t in incident.techniques[:4])
        if len(incident.techniques) > 4:
            techniques += f" (+{len(incident.techniques) - 4})"
        print(
            f"{incident.id:<20} {incident.alert_count:>6} "
            f"{incident.max_severity.value:<9} {first:<20} {techniques}"
        )
    multi = [i for i in incidents if i.alert_count > 1]
    print("-" * 94)
    print(
        f"{len(incidents)} incident(s), {len(multi)} with more than one alert, "
        f"{sum(i.alert_count for i in incidents)} alerts total"
    )


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------


async def cmd_migrate(args: argparse.Namespace, settings: Settings) -> int:
    try:
        async with connect(settings.database_url) as conn:
            if args.check:
                outstanding = await pending_migrations(conn)
                if outstanding:
                    print("pending migrations: " + ", ".join(outstanding))
                    return 1
                print("migrations up to date")
                return 0
            applied = await run_migrations(conn)
    except DatabaseUnavailable as exc:
        print(f"database unavailable: {exc}", file=sys.stderr)
        return 2
    if applied:
        for label in applied:
            print(f"applied {label}")
    else:
        print("migrations up to date")
    return 0


async def cmd_rebuild(args: argparse.Namespace, settings: Settings) -> int:
    policy = CorrelationPolicy.from_settings(settings)
    resolver = AttackTechniqueResolver(settings.attack_stix_path)

    if args.file:
        alerts = load_file(args.file)
    else:
        alerts = await load_opensearch(settings)
    if not alerts:
        print("no alerts found", file=sys.stderr)
        return 1

    result = partition(alerts, policy)

    if args.dry_run:
        incidents = assemble_incidents(alerts, result, resolver=resolver)
        removed: list[str] = []
    else:
        # Go through the engine, seeded with what is already stored, so an
        # incident that still corresponds to a component keeps its id. The pure
        # assembler would mint canonical ids and orphan anything citing the old
        # ones - which is a real defect, not a cosmetic one, once the audit log
        # in milestone 5 references incidents by id.
        repo_for_ids = repository(settings, in_memory=args.in_memory)
        engine = CorrelationEngine(policy=policy, resolver=resolver)
        try:
            if args.fresh:
                await repo_for_ids.clear()
            else:
                engine.load(await repo_for_ids.list_incidents(limit=100_000))
        except DatabaseUnavailable as exc:
            print(f"database unavailable: {exc}", file=sys.stderr)
            await repo_for_ids.close()
            return 2
        incidents = engine.rebuild(alerts)
        removed = list(dict.fromkeys(engine.removed_ids))
        await repo_for_ids.close()

    print(f"{len(alerts)} alerts -> {len(incidents)} incidents")
    if result.suppressed:
        print("\nentities not used for linking:")
        for key, reason in sorted(result.suppressed.items()):
            print(f"  {key:<55} {reason.value} (degree {result.degrees.get(key, 0)})")
    print()
    print_summary(incidents)

    if args.dry_run:
        print("\n(dry run: nothing written)")
        return 0

    repo = repository(settings, in_memory=args.in_memory)
    try:
        saved = await repo.save_many(incidents)
        deleted = await repo.delete_many([i for i in removed if i not in {x.id for x in incidents}])
    except DatabaseUnavailable as exc:
        print(f"\ndatabase unavailable: {exc}", file=sys.stderr)
        return 2
    finally:
        await repo.close()
    print(f"\nsaved {saved} incident(s)" + (f", removed {deleted}" if deleted else ""))
    return 0


async def cmd_list(args: argparse.Namespace, settings: Settings) -> int:
    repo = repository(settings, in_memory=args.in_memory)
    try:
        incidents = await repo.list_incidents(limit=args.limit)
    except DatabaseUnavailable as exc:
        print(f"database unavailable: {exc}", file=sys.stderr)
        return 2
    finally:
        await repo.close()
    if not incidents:
        print("no incidents stored; run `rebuild` first")
        return 1
    print_summary(incidents)
    return 0


async def cmd_show(args: argparse.Namespace, settings: Settings) -> int:
    if args.file:
        # Render without touching the database, for a demo or a dry run.
        alerts = load_file(args.file)
        policy = CorrelationPolicy.from_settings(settings)
        resolver = AttackTechniqueResolver(settings.attack_stix_path)
        incidents = assemble_incidents(alerts, partition(alerts, policy), resolver=resolver)
        found = _pick(incidents, args.incident, args.largest)
    else:
        repo = repository(settings, in_memory=args.in_memory)
        try:
            if args.largest or not args.incident:
                found = _pick(await repo.list_incidents(limit=500), args.incident, args.largest)
            else:
                found = await repo.get(args.incident)
        except DatabaseUnavailable as exc:
            print(f"database unavailable: {exc}", file=sys.stderr)
            return 2
        finally:
            await repo.close()

    if found is None:
        print(f"incident not found: {args.incident or '(largest)'}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(json.loads(found.model_dump_json()), indent=2))
    else:
        print_incident(found)
    return 0


def _pick(incidents: list[Incident], incident_id: str | None, largest: bool) -> Incident | None:
    """An id if given (following merges), otherwise the biggest incident."""
    if incident_id and not largest:
        for incident in incidents:
            if incident_id in incident.all_ids():
                return incident
        return None
    return max(incidents, key=lambda i: (i.alert_count, i.id), default=None)


async def cmd_worker(args: argparse.Namespace, settings: Settings) -> int:
    from triage.stream.consumer import AlertConsumer

    repo = repository(settings, in_memory=args.in_memory)
    worker = CorrelationWorker(
        repo,
        policy=CorrelationPolicy.from_settings(settings),
        resolver=AttackTechniqueResolver(settings.attack_stix_path),
    )

    if args.warm:
        from triage.store.opensearch import OpenSearchAlertStore

        store = OpenSearchAlertStore(settings.opensearch_url, settings.opensearch_alerts_index)
        try:
            warmed = await worker.warm_from_store(store)
            print(f"warmed from {warmed} stored alert(s)")
        finally:
            await store.close()

    consumer = AlertConsumer(
        settings.redpanda_bootstrap,
        topic=settings.alerts_topic,
        group_id=settings.correlate_consumer_group,
        batch_size=settings.ingest_batch_size,
        batch_timeout_ms=settings.ingest_batch_timeout_ms,
    )
    try:
        async with consumer:
            await worker.run(consumer)
    except (KeyboardInterrupt, asyncio.CancelledError):
        log.info("correlation_worker_stopping", stats=worker.stats)
    finally:
        await repo.close()
    return 0


# --------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m triage.correlate", description=__doc__)
    parser.add_argument(
        "--in-memory",
        action="store_true",
        help="use the in-memory incident store instead of Postgres",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    migrate_cmd = sub.add_parser("migrate", help="apply pending database migrations")
    migrate_cmd.add_argument("--check", action="store_true", help="report pending, change nothing")

    rebuild = sub.add_parser("rebuild", help="recompute every incident")
    rebuild.add_argument("--file", help="read alerts from an NDJSON file instead of OpenSearch")
    rebuild.add_argument("--dry-run", action="store_true", help="compute and print, write nothing")
    rebuild.add_argument("--fresh", action="store_true", help="clear stored incidents first")

    listing = sub.add_parser("list", help="list stored incidents")
    listing.add_argument("--limit", type=int, default=100)

    show = sub.add_parser("show", help="print one incident and its timeline")
    show.add_argument("incident", nargs="?", help="incident id (default: the largest)")
    show.add_argument("--largest", action="store_true", help="show the incident with most alerts")
    show.add_argument("--file", help="correlate this NDJSON file instead of reading the database")
    show.add_argument("--json", action="store_true", help="machine-readable output")

    worker = sub.add_parser("worker", help="follow the alert stream")
    worker.add_argument(
        "--warm",
        action="store_true",
        help="load existing alerts from OpenSearch before consuming",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    settings = get_settings()
    configure_logging(settings.log_level)

    handlers = {
        "migrate": cmd_migrate,
        "rebuild": cmd_rebuild,
        "list": cmd_list,
        "show": cmd_show,
        "worker": cmd_worker,
    }
    return run_async(handlers[args.command](args, settings))


if __name__ == "__main__":
    raise SystemExit(main())
