"""Triage CLI.

    python -m triage.assess migrate                 apply pending migrations
    python -m triage.assess run                     triage every stored incident
    python -m triage.assess run --incident INC-...  triage one
    python -m triage.assess run --file F            correlate an NDJSON file, then triage
    python -m triage.assess show INC-...            the stored verdict and its citations
    python -m triage.assess list                    recent verdicts

``--fake`` is the default everywhere, so the CLI runs with no API key and no
network. ``--live`` is the opt-in that reaches the gateway; it is a flag
rather than an environment default because a command that spends money should
say so on the command line.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from triage.assess.audit import record_triage
from triage.assess.enrich import Enricher, NullEnricher, ServiceEnricher
from triage.assess.graph import TriageConfig, render_result, run_triage
from triage.assess.models import Decision, TriageResult
from triage.assess.repository import (
    InMemoryTriageRepository,
    PostgresTriageRepository,
    TriageRepository,
)
from triage.audit.repository import AuditLog, InMemoryAuditLog, audit_log_for
from triage.config import Settings, get_settings
from triage.correlate.engine import assemble_incidents
from triage.correlate.entities import CorrelationPolicy
from triage.correlate.models import Incident
from triage.correlate.partition import partition
from triage.correlate.repository import PostgresIncidentRepository
from triage.db.migrate import migrate as run_migrations
from triage.db.migrate import pending as pending_migrations
from triage.db.pool import DatabaseUnavailable, connect
from triage.db.pool import run as run_async
from triage.llm.fake import HeuristicLLM
from triage.llm.gateway import LLMClient, gateway_from_settings
from triage.logging import configure_logging, get_logger
from triage.normalize import NormalizationError, normalize_line
from triage.schemas.alert import Alert
from triage.tracing import NULL_TRACER, Tracer

log = get_logger(__name__)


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
                log.warning("alert_rejected", error=str(exc))
    if rejected:
        log.warning("alerts_rejected", count=rejected)
    return alerts


async def load_opensearch(settings: Settings) -> list[Alert]:
    from triage.store.opensearch import OpenSearchAlertStore

    store = OpenSearchAlertStore(settings.opensearch_url, settings.opensearch_alerts_index)
    try:
        return [alert async for alert in store.iter_alerts()]
    finally:
        await store.close()


def client_for(args: argparse.Namespace, settings: Settings) -> LLMClient:
    """The gateway when ``--live``, the deterministic fake otherwise."""
    if getattr(args, "live", False):
        return gateway_from_settings(settings)
    return HeuristicLLM()


def enricher_for(args: argparse.Namespace, settings: Settings) -> Enricher:
    """The enricher this run should use.

    ``--fail-source`` is fault injection, and deliberately lives on the
    command line rather than in configuration: the failure-path demo has to be
    scripted and repeatable, and the alternative - unplugging something and
    hoping - is neither. It points the named source at a fetcher that always
    times out, so the degraded path runs through exactly the production code:
    the breaker trips, the record comes back ``unknown`` with its reason,
    ``enrichment_complete`` goes false and triage takes the confidence penalty.
    """
    if getattr(args, "no_enrich", False):
        return NullEnricher()
    from triage.intel.models import FailureKind
    from triage.intel.service import IntelService, force_source_failure

    service = IntelService.from_settings(settings)
    for source in getattr(args, "fail_source", None) or []:
        force_source_failure(
            service, source, FailureKind(getattr(args, "fail_kind", "timeout"))
        )
        log.warning("intel_source_forced_down", source=source)
    return ServiceEnricher(service)


def tracer_for(args: argparse.Namespace, settings: Settings) -> Tracer:
    if getattr(args, "no_trace", False):
        return NULL_TRACER
    return Tracer.from_settings(settings)


def repository_for(args: argparse.Namespace, settings: Settings) -> TriageRepository:
    if getattr(args, "dry_run", False):
        return InMemoryTriageRepository()
    return PostgresTriageRepository(settings.database_url)


def audit_for(args: argparse.Namespace, settings: Settings) -> AuditLog:
    """The chain to record verdicts in.

    ``--dry-run`` gets an in-memory chain rather than ``None``: the append path
    is then exercised on every run, so a payload that the audit log would
    refuse is found by the cheap command, not the one that writes.
    """
    if getattr(args, "dry_run", False) or getattr(args, "no_audit", False):
        return InMemoryAuditLog()
    return audit_log_for(settings.database_url)


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------


def cmd_migrate(args: argparse.Namespace, settings: Settings) -> int:
    async def go() -> int:
        async with connect(settings.database_url) as conn:
            if args.check:
                waiting = await pending_migrations(conn)
                if waiting:
                    print(f"pending: {', '.join(m.name for m in waiting)}")
                    return 1
                print("up to date")
                return 0
            applied = await run_migrations(conn)
            for name in applied:
                print(f"applied {name}")
            if not applied:
                print("up to date")
            return 0

    try:
        return run_async(go())
    except DatabaseUnavailable as exc:
        print(f"database unavailable: {exc}", file=sys.stderr)
        return 2


async def _incidents_for(args: argparse.Namespace, settings: Settings) -> list[Incident]:
    """Where the incidents come from: a file, or the incident store."""
    if args.file:
        alerts = load_file(args.file)
        return assemble_incidents(alerts, partition(alerts, CorrelationPolicy()))

    repo = PostgresIncidentRepository(settings.database_url)
    try:
        if args.incident:
            found = await repo.get(args.incident)
            return [found] if found else []
        return await repo.list_incidents(limit=args.limit)
    finally:
        await repo.close()


async def _alerts_for(
    args: argparse.Namespace,
    settings: Settings,
    incidents: list[Incident],
) -> list[Alert]:
    if args.file:
        return load_file(args.file)
    wanted = {aid for inc in incidents for aid in inc.alert_ids}
    alerts = await load_opensearch(settings)
    return [a for a in alerts if a.id in wanted]


def cmd_run(args: argparse.Namespace, settings: Settings) -> int:
    async def go() -> int:
        incidents = await _incidents_for(args, settings)
        if not incidents:
            print("no incidents to triage", file=sys.stderr)
            return 1
        if args.multi_only:
            incidents = [i for i in incidents if len(i.alert_ids) > 1]

        alerts = await _alerts_for(args, settings, incidents)
        client = client_for(args, settings)
        enricher = enricher_for(args, settings)
        tracer = tracer_for(args, settings)
        repo = repository_for(args, settings)
        audit = audit_for(args, settings)
        config = TriageConfig(model=args.model or settings.triage_model)

        results: list[TriageResult] = []
        audited: list[int] = []
        try:
            for incident in incidents:
                result = await run_triage(
                    incident,
                    alerts,
                    client=client,
                    enricher=enricher,
                    config=config,
                    tracer=tracer,
                )
                results.append(result)
                try:
                    await repo.save(result)
                except Exception as exc:  # noqa: BLE001 - reporting beats dying
                    log.error(
                        "triage_save_failed",
                        incident_id=incident.id,
                        error=f"{type(exc).__name__}: {exc}",
                    )
                else:
                    # Only a stored verdict is an audited verdict: the chain
                    # says what the system decided and kept, and a verdict that
                    # failed to save was not kept.
                    seq = await record_triage(audit, result)
                    if seq is not None:
                        audited.append(seq)
                print(render_result(result))
                print()
        finally:
            tracer.flush()
            await client.aclose()
            await repo.close()
            await audit.close()

        closed = sum(1 for r in results if r.decision is Decision.AUTO_CLOSE)
        human = sum(1 for r in results if r.decision is Decision.NEEDS_HUMAN)
        action = sum(1 for r in results if r.decision is Decision.NEEDS_ACTION)
        cost = sum(r.cost_usd for r in results)
        print(
            f"triaged {len(results)}: auto_close={closed} needs_action={action} "
            f"needs_human={human}  cost=${cost:.4f}"
        )
        if audited:
            span = f"{audited[0]}" if len(audited) == 1 else f"{audited[0]}-{audited[-1]}"
            print(f"audit: {len(audited)} triage_completed entries at seq {span}")
        elif results:
            print("audit: nothing recorded (see the log for why)", file=sys.stderr)
        return 0

    try:
        return run_async(go())
    except DatabaseUnavailable as exc:
        print(f"database unavailable: {exc}", file=sys.stderr)
        return 2


def cmd_show(args: argparse.Namespace, settings: Settings) -> int:
    async def go() -> int:
        repo = PostgresTriageRepository(settings.database_url)
        try:
            history = await repo.history(args.incident_id, limit=args.history)
        finally:
            await repo.close()
        if not history:
            print(f"no triage result for {args.incident_id}", file=sys.stderr)
            return 1
        for index, result in enumerate(history):
            if index:
                print()
                print(f"--- earlier verdict (input {result.input_digest[:12]}) ---")
            print(render_result(result))
        return 0

    try:
        return run_async(go())
    except DatabaseUnavailable as exc:
        print(f"database unavailable: {exc}", file=sys.stderr)
        return 2


def cmd_list(args: argparse.Namespace, settings: Settings) -> int:
    async def go() -> int:
        repo = PostgresTriageRepository(settings.database_url)
        try:
            results = await repo.list_results(limit=args.limit)
        finally:
            await repo.close()
        if not results:
            print("no triage results", file=sys.stderr)
            return 1
        for result in results:
            print(result.summary_line())
        return 0

    try:
        return run_async(go())
    except DatabaseUnavailable as exc:
        print(f"database unavailable: {exc}", file=sys.stderr)
        return 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m triage.assess", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    migrate = sub.add_parser("migrate", help="apply pending migrations")
    migrate.add_argument("--check", action="store_true", help="report, do not apply")
    migrate.set_defaults(func=cmd_migrate)

    run = sub.add_parser("run", help="triage incidents")
    run.add_argument("--incident", help="one incident id")
    run.add_argument("--file", help="correlate this NDJSON file instead of reading the store")
    run.add_argument("--limit", type=int, default=100)
    run.add_argument("--model", help="logical model name (default: settings.triage_model)")
    run.add_argument(
        "--live",
        action="store_true",
        help="use the LiteLLM gateway (needs keys and costs money)",
    )
    run.add_argument("--no-enrich", action="store_true", help="skip intel lookups")
    run.add_argument(
        "--fail-source",
        action="append",
        metavar="SOURCE",
        help=(
            "force an intel source to fail (repeatable): virustotal, abuseipdb, "
            "misp, attack. For the failure-path demo."
        ),
    )
    run.add_argument(
        "--fail-kind",
        default="timeout",
        choices=["timeout", "rate_limit", "http_error", "malformed"],
        help="how --fail-source should fail (default: timeout)",
    )
    run.add_argument("--no-trace", action="store_true", help="skip Langfuse")
    run.add_argument("--dry-run", action="store_true", help="do not write to Postgres")
    run.add_argument(
        "--no-audit",
        action="store_true",
        help="keep the verdict out of the audit chain (for replaying a verdict)",
    )
    run.add_argument(
        "--multi-only",
        action="store_true",
        help="skip single-alert incidents",
    )
    run.set_defaults(func=cmd_run)

    show = sub.add_parser("show", help="the stored verdict for one incident")
    show.add_argument("incident_id")
    show.add_argument("--history", type=int, default=1, help="how many verdicts back")
    show.set_defaults(func=cmd_show)

    listing = sub.add_parser("list", help="recent verdicts")
    listing.add_argument("--limit", type=int, default=50)
    listing.set_defaults(func=cmd_list)

    return parser


def main(argv: list[str] | None = None) -> int:
    configure_logging()
    args = build_parser().parse_args(argv)
    settings = get_settings()
    return int(args.func(args, settings))


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
