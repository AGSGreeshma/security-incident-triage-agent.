"""Containment CLI: propose, show, approve, reject, execute, sandbox.

    python -m triage.respond plan INC-...        [--live] [--all] [--force]
    python -m triage.respond worker              [--once] [--interval S] [--batch N]
    python -m triage.respond show INC-...
    python -m triage.respond approve INC-...     --approver analyst:you@... [--senior]
    python -m triage.respond reject INC-...      --approver analyst:you@...
    python -m triage.respond execute INC-...
    python -m triage.respond sandbox             [--reset]
    python -m triage.respond tools

``approve`` goes through the same ``new_approval`` the API uses and refuses
the same identities, so there is no weaker path here than over HTTP. It does
require ``--approver`` to be typed out: there is no default analyst, because a
default would be an identity nobody chose, recorded as if they had.

``worker`` is the loop the console relies on: it plans every needs_action
incident that has no current plan, so an analyst never has to ask for a CLI
run before there is something to approve. It proposes and dry-runs only; the
approval gate is exactly as it is everywhere else.

``execute`` needs ``CAPABILITY_SECRET`` set. Without it no capability token can
be minted, and every tool stays a dry run - which is the correct behaviour for
a misconfigured deployment, not a bug to work around.
"""

from __future__ import annotations

import argparse
import asyncio
import sys

from triage.assess.repository import triage_repository_for
from triage.audit.models import EventKind
from triage.audit.repository import audit_log_for
from triage.config import get_settings
from triage.correlate.repository import repository_for
from triage.db.pool import configure_event_loop
from triage.llm.gateway import gateway_from_settings
from triage.logging import configure_logging, get_logger
from triage.respond.capability import CapabilityIssuer
from triage.respond.executor import Executor
from triage.respond.models import (
    ApprovalDecision,
    ApprovalError,
    PlanStatus,
    new_approval,
)
from triage.respond.protected import ProtectedAssets
from triage.respond.repository import RepositoryError, plan_repository_for
from triage.respond.sandbox import get_sandbox
from triage.respond.tools import registry
from triage.respond.worker import (
    DEFAULT_BATCH,
    DEFAULT_INTERVAL_SECONDS,
    PLANNER_ACTOR,
    PlanningService,
    run_worker,
)
from triage.store import OpenSearchAlertStore
from triage.tracing import Tracer

log = get_logger(__name__)


def _stores():  # noqa: ANN202 - a tuple of four repositories
    settings = get_settings()
    return (
        repository_for(settings.database_url),
        triage_repository_for(settings.database_url),
        plan_repository_for(settings.database_url),
        audit_log_for(settings.database_url),
    )


def _planning_service(*, trace: bool, alerts: bool = True):  # noqa: ANN202
    """A planning service plus the handles the caller has to close."""
    settings = get_settings()
    incidents_repo, triage_repo, plans, audit = _stores()
    client = gateway_from_settings(settings)
    store = (
        OpenSearchAlertStore(settings.opensearch_url, settings.opensearch_alerts_index)
        if alerts
        else None
    )
    service = PlanningService(
        incidents=incidents_repo,
        triage=triage_repo,
        plans=plans,
        audit=audit,
        client=client,
        settings=settings,
        alerts=store,
        assets=ProtectedAssets.from_settings(settings),
        sandbox=get_sandbox(),
        tracer=Tracer.from_settings(settings) if trace else None,
        actor=PLANNER_ACTOR,
    )
    return service, (incidents_repo, triage_repo, plans, audit, client, store)


async def _close(*repos: object) -> None:
    for repo in repos:
        close = getattr(repo, "close", None)
        if close is not None:
            await close()


async def cmd_plan(
    incident_ids: list[str],
    every: bool,
    live: bool,
    trace: bool,
    force: bool = False,
) -> int:
    service, handles = _planning_service(trace=trace)
    try:
        if every:
            incidents = list(await service.incidents.list_incidents(limit=200))
        else:
            incidents = []
            for incident_id in incident_ids:
                found = await service.incidents.get(incident_id)
                if found is None:
                    print(f"no such incident: {incident_id}", file=sys.stderr)
                    return 2
                incidents.append(found)

        if not live:
            print(
                "note: --live was not passed, so this calls the gateway anyway; "
                "there is no offline planner mode. Use the tests for that.",
                file=sys.stderr,
            )

        planned = 0
        for incident in incidents:
            outcome = await service.plan_incident(incident, force=force)
            if outcome.skipped or outcome.error:
                print(outcome.summary_line())
                continue
            plan = outcome.plan
            assert plan is not None  # noqa: S101 - planned implies a plan
            print(plan.render())
            if plan.dry_run:
                print()
                print("  dry run:")
                for result in plan.dry_run:
                    print(f"    {result.summary_line()}")
                    if result.blast_radius:
                        print(f"      blast radius: {result.blast_radius}")
            print()
            planned += 1

        if service.tracer is not None:
            service.tracer.flush()
        print(f"{planned} plan(s) proposed")
        return 0
    finally:
        await _close(*handles)


async def cmd_worker(
    once: bool,
    interval: float,
    batch: int,
    trace: bool,
) -> int:
    """Plan every incident that needs one, now and then every ``interval``."""
    service, handles = _planning_service(trace=trace)
    try:
        if once:
            sweep = await run_worker(service, batch=batch, once=True)
            for outcome in sweep.outcomes:
                print(outcome.summary_line())
            print(sweep.summary_line())
            return 0

        print(
            f"planning worker: every {interval:g}s, at most {batch} plan(s) a pass. "
            "Ctrl-C to stop.",
            file=sys.stderr,
        )
        stop = asyncio.Event()
        try:
            await run_worker(service, interval=interval, batch=batch, stop=stop)
        except KeyboardInterrupt:  # pragma: no cover - interactive
            stop.set()
        return 0
    finally:
        if service.tracer is not None:
            service.tracer.flush()
        await _close(*handles)


async def cmd_show(incident_id: str) -> int:
    incidents_repo, triage_repo, plans, audit = _stores()
    try:
        plan = await plans.latest_plan(incident_id)
        if plan is None:
            print(f"{incident_id}: no plan")
            return 1
        print(plan.render())
        approvals = await plans.approvals_for_plan(plan.id)
        if approvals:
            print()
            print("  approvals:")
            for approval in approvals:
                state = (
                    "consumed"
                    if approval.consumed
                    else ("expired" if approval.expired_at() else "live")
                )
                print(
                    f"    {approval.id}  {approval.decision.value:8} by {approval.approver} "
                    f"({state}, expires {approval.expires_at:%H:%M:%S})"
                )
        executions = await plans.executions_for(plan.id)
        if executions:
            print()
            print("  executions:")
            for execution in executions:
                print(f"    {execution.render()}")
        return 0
    finally:
        await _close(incidents_repo, triage_repo, plans, audit)


async def cmd_decide(
    incident_id: str, approver: str, senior: bool, note: str, approve: bool
) -> int:
    settings = get_settings()
    incidents_repo, triage_repo, plans, audit = _stores()
    try:
        plan = await plans.latest_plan(incident_id)
        if plan is None:
            print(f"{incident_id}: no plan to decide on", file=sys.stderr)
            return 2
        if plan.status is PlanStatus.INVALID:
            print(
                f"plan {plan.id} is invalid and cannot be approved: {plan.invalid_reason}",
                file=sys.stderr,
            )
            return 2
        if approve and plan.needs_senior_approval and not senior:
            print(
                "this plan acts on a protected asset and needs senior approval; "
                "pass --senior with a senior credential",
                file=sys.stderr,
            )
            await audit.append(
                EventKind.APPROVAL_DENIED,
                approver,
                {
                    "plan_id": plan.id,
                    "incident_id": incident_id,
                    "reason": "senior approval required for a protected asset",
                },
                incident_id=incident_id,
                plan_hash=plan.plan_hash,
            )
            return 3

        try:
            record = new_approval(
                plan=plan,
                approver=approver,
                decision=ApprovalDecision.APPROVE if approve else ApprovalDecision.REJECT,
                senior=senior,
                note=note,
                ttl_minutes=settings.approval_ttl_minutes,
            )
            await plans.save_approval(record)
        except ApprovalError as exc:
            print(f"refused: {exc}", file=sys.stderr)
            await audit.append(
                EventKind.APPROVAL_DENIED,
                approver,
                {"plan_id": plan.id, "incident_id": incident_id, "reason": str(exc)[:400]},
                incident_id=incident_id,
                plan_hash=plan.plan_hash,
            )
            return 3
        except RepositoryError as exc:
            print(f"refused: {exc}", file=sys.stderr)
            return 3

        await plans.set_plan_status(
            plan.id, PlanStatus.APPROVED if approve else PlanStatus.REJECTED
        )
        await audit.append(
            EventKind.APPROVAL_GRANTED if approve else EventKind.APPROVAL_DENIED,
            approver,
            record.audit_payload(),
            incident_id=incident_id,
            plan_hash=plan.plan_hash,
        )
        verb = "approved" if approve else "rejected"
        print(f"{verb} {plan.id}  ({record.id})")
        print(f"  plan hash  : {plan.plan_hash}")
        print(f"  approver   : {record.approver}{' [SENIOR]' if record.senior else ''}")
        if approve:
            print(f"  expires at : {record.expires_at.isoformat()}  (single use)")
        return 0
    finally:
        await _close(incidents_repo, triage_repo, plans, audit)


async def cmd_execute(incident_id: str, requested_by: str) -> int:
    settings = get_settings()
    incidents_repo, triage_repo, plans, audit = _stores()
    try:
        plan = await plans.latest_plan(incident_id)
        if plan is None:
            print(f"{incident_id}: no plan to execute", file=sys.stderr)
            return 2
        if not settings.capability_secret:
            print(
                "CAPABILITY_SECRET is not set. No capability token can be minted, "
                "so nothing would execute. Set it in .env.",
                file=sys.stderr,
            )
            return 2

        executor = Executor(
            plans,
            audit,
            issuer=CapabilityIssuer(secret=settings.capability_secret),
            sandbox=get_sandbox(),
        )
        execution = await executor.execute(plan, requested_by=requested_by)
        print(execution.render())
        if execution.refused:
            print()
            print(f"REFUSED: {execution.refusal_reason}")
            return 3
        print()
        for line in get_sandbox().report():
            print(f"  {line}")
        return 0
    finally:
        await _close(incidents_repo, triage_repo, plans, audit)


def cmd_sandbox(reset: bool) -> int:
    box = get_sandbox()
    if reset:
        box.reset()
        print("sandbox reset")
        return 0
    for line in box.report():
        print(line)
    return 0


def cmd_tools() -> int:
    print("Containment tools. Every one is a DRY RUN unless the executor")
    print("supplies a capability token, and only the executor can mint one.")
    print()
    for spec in registry():
        print(f"  {spec.name.value}")
        print(f"    {spec.summary}")
        print(f"    target     : {spec.target_kind.value}")
        print(f"    reversible : {spec.reversibility.value}")
        required = spec.argument_schema.get("required", [])
        props = spec.argument_schema.get("properties", {})
        for key, schema in props.items():
            mark = "*" if key in required else " "
            print(f"    {mark} {key}: {schema.get('type', 'any')}")
        print()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m triage.respond",
        description="Propose, approve and execute containment. Dry run by default.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    plan = sub.add_parser("plan", help="propose containment for needs_action incidents")
    plan.add_argument("incident_ids", nargs="*", metavar="INCIDENT_ID")
    plan.add_argument("--all", action="store_true", dest="every", help="every incident")
    plan.add_argument("--live", action="store_true", help="acknowledge this calls the gateway")
    plan.add_argument("--no-trace", action="store_true", help="skip Langfuse")
    plan.add_argument(
        "--force",
        action="store_true",
        help="re-plan an incident that already has a current plan",
    )

    worker = sub.add_parser("worker", help="plan every needs_action incident, on a loop")
    worker.add_argument("--once", action="store_true", help="one pass, then exit")
    worker.add_argument("--interval", type=float, default=DEFAULT_INTERVAL_SECONDS)
    worker.add_argument("--batch", type=int, default=DEFAULT_BATCH, help="plans per pass")
    worker.add_argument("--no-trace", action="store_true", help="skip Langfuse")

    show = sub.add_parser("show", help="print a plan, its approvals and executions")
    show.add_argument("incident_id")

    for name, helptext in (("approve", "approve a plan"), ("reject", "reject a plan")):
        decide = sub.add_parser(name, help=helptext)
        decide.add_argument("incident_id")
        decide.add_argument(
            "--approver",
            required=True,
            help="the analyst identity, e.g. analyst:you@gamma.local",
        )
        decide.add_argument("--senior", action="store_true", help="a senior credential")
        decide.add_argument("--note", default="")

    execute = sub.add_parser("execute", help="run an approved plan against the sandbox")
    execute.add_argument("incident_id")
    execute.add_argument("--requested-by", default="", help="who asked for the run")

    sandbox = sub.add_parser("sandbox", help="show or reset the simulated environment")
    sandbox.add_argument("--reset", action="store_true")

    sub.add_parser("tools", help="list the containment tools")
    return parser


def main(argv: list[str] | None = None) -> int:
    configure_event_loop()
    args = build_parser().parse_args(argv)
    configure_logging(get_settings().log_level)

    if args.command == "plan":
        if not args.every and not args.incident_ids:
            print("give an incident id or --all", file=sys.stderr)
            return 2
        return asyncio.run(
            cmd_plan(
                args.incident_ids,
                args.every,
                args.live,
                not args.no_trace,
                args.force,
            )
        )
    if args.command == "worker":
        return asyncio.run(
            cmd_worker(args.once, args.interval, args.batch, not args.no_trace)
        )
    if args.command == "show":
        return asyncio.run(cmd_show(args.incident_id))
    if args.command in ("approve", "reject"):
        return asyncio.run(
            cmd_decide(
                args.incident_id,
                args.approver,
                args.senior,
                args.note,
                approve=args.command == "approve",
            )
        )
    if args.command == "execute":
        return asyncio.run(cmd_execute(args.incident_id, args.requested_by))
    if args.command == "sandbox":
        return cmd_sandbox(args.reset)
    if args.command == "tools":
        return cmd_tools()
    return 2  # pragma: no cover - argparse requires a command


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
