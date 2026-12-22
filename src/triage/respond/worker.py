"""Planning as a service, so the console needs no CLI step.

Milestone 5 left planning to ``python -m triage.respond plan``. An analyst
opening the console should not have to ask an engineer to run a command before
there is anything to approve, so the same work lives here, behind one
function, and three callers drive it:

* ``PlanningService.plan_incident`` - one incident, used by the API when a
  screen asks for a plan that does not exist yet;
* ``PlanningService.plan_pending`` - every ``needs_action`` incident without a
  current plan, used by the worker loop and by ``plan --every``;
* ``python -m triage.respond worker`` - the loop itself.

Three rules hold wherever it is called from:

1. **Planning proposes, never executes.** Everything this module writes is a
   dry run. The approval gate is untouched: a plan still needs an analyst
   credential, and the executor still refuses without a live approval bound to
   the exact plan hash.
2. **A plan is built once per verdict.** ``needs_plan`` compares the stored
   plan's ``triage_digest`` against the verdict's ``input_digest``, so a loop
   that wakes every thirty seconds does not spend money re-planning an
   incident nothing has changed about.
3. **The planner is a service identity.** It writes as ``agent:planner``,
   which :func:`triage.respond.models.is_agent_actor` refuses to let approve
   anything, here or anywhere.
"""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from dataclasses import dataclass, field

from triage.assess.models import TriageResult
from triage.assess.repository import TriageRepository
from triage.audit.models import EventKind
from triage.audit.repository import AuditLog
from triage.config import Settings
from triage.correlate.models import Incident
from triage.llm.gateway import LLMClient
from triage.logging import get_logger
from triage.respond.capability import CapabilityIssuer
from triage.respond.executor import Executor
from triage.respond.models import Plan, PlanStatus
from triage.respond.planner import (
    PlannerConfig,
    propose_plan,
    reason_not_to_plan,
    should_plan,
)
from triage.respond.protected import ProtectedAssets
from triage.respond.repository import PlanRepository
from triage.respond.sandbox import Sandbox, get_sandbox
from triage.schemas.alert import Alert
from triage.store.base import AlertStore
from triage.tracing import Tracer

log = get_logger(__name__)

#: Who the chain records as the author of a proposed plan.
PLANNER_ACTOR = "agent:planner"

#: How often the loop looks for work, and how many incidents it will plan in
#: one pass. The cap is a spend guard: a bad correlation run that produces
#: fifty needs_action incidents should wake someone up, not quietly bill for
#: fifty planning calls.
DEFAULT_INTERVAL_SECONDS = 30.0
DEFAULT_BATCH = 5

#: The statuses that mean "this plan is still the incident's plan". A rejected
#: or failed plan is history; the next pass may propose a new one.
LIVE_PLAN_STATUSES: frozenset[PlanStatus] = frozenset(
    {
        PlanStatus.PROPOSED,
        PlanStatus.AWAITING_APPROVAL,
        PlanStatus.APPROVED,
        PlanStatus.EXECUTED,
        PlanStatus.INVALID,
    }
)


class PlanningError(RuntimeError):
    """Planning could not run at all (as against producing an invalid plan)."""


@dataclass(slots=True)
class PlanOutcome:
    """What one incident's planning pass did, in terms a screen can show."""

    incident_id: str
    plan: Plan | None = None
    skipped: str = ""
    error: str = ""

    @property
    def planned(self) -> bool:
        return self.plan is not None and not self.skipped and not self.error

    def summary_line(self) -> str:
        if self.error:
            return f"{self.incident_id}: planning failed - {self.error}"
        if self.skipped:
            return f"{self.incident_id}: no plan - {self.skipped}"
        if self.plan is None:  # pragma: no cover - defensive
            return f"{self.incident_id}: nothing happened"
        return (
            f"{self.incident_id}: {self.plan.status.value} "
            f"{len(self.plan.actions)} action(s) plan={self.plan.plan_hash[:16]}..."
        )


@dataclass(slots=True)
class PlanSweep:
    """What a whole pass did."""

    outcomes: list[PlanOutcome] = field(default_factory=list)

    @property
    def planned(self) -> int:
        return sum(1 for o in self.outcomes if o.planned)

    @property
    def skipped(self) -> int:
        return sum(1 for o in self.outcomes if o.skipped)

    @property
    def failed(self) -> int:
        return sum(1 for o in self.outcomes if o.error)

    @property
    def cost_usd(self) -> float:
        return sum(o.plan.cost_usd for o in self.outcomes if o.plan is not None)

    def summary_line(self) -> str:
        return (
            f"planned={self.planned} skipped={self.skipped} failed={self.failed} "
            f"cost=${self.cost_usd:.4f}"
        )


def needs_plan(triage: TriageResult, plan: Plan | None) -> tuple[bool, str]:
    """Should this incident be planned now? Returns (yes/no, why not).

    A plan built against an older verdict is not refreshed in place: the
    pass proposes a new plan, with its own hash, and the stale one stays in
    the record. An approval is bound to a plan hash, so a superseded plan
    cannot be executed by accident.
    """
    if not should_plan(triage):
        return False, reason_not_to_plan(triage)
    if plan is None:
        return True, ""
    if plan.status not in LIVE_PLAN_STATUSES:
        return True, ""
    if plan.triage_digest and triage.input_digest and plan.triage_digest != triage.input_digest:
        return True, ""
    return False, f"already planned ({plan.status.value}, {plan.plan_hash[:16]}...)"


class PlanningService:
    """Propose, record and dry-run containment plans.

    Holds no credentials beyond the capability secret the dry run needs, and
    mints no token that would let anything execute: ``Executor.dry_run`` runs
    the tools in their default mode, which is the only mode they have without
    a verified token.
    """

    def __init__(
        self,
        *,
        incidents: object,
        triage: TriageRepository,
        plans: PlanRepository,
        audit: AuditLog,
        client: LLMClient,
        settings: Settings,
        alerts: AlertStore | None = None,
        assets: ProtectedAssets | None = None,
        sandbox: Sandbox | None = None,
        tracer: Tracer | None = None,
        actor: str = PLANNER_ACTOR,
    ) -> None:
        self.incidents = incidents
        self.triage = triage
        self.plans = plans
        self.audit = audit
        self.client = client
        self.settings = settings
        self.alerts = alerts
        self.assets = assets or ProtectedAssets.from_settings(settings)
        self.sandbox = sandbox if sandbox is not None else get_sandbox()
        self.tracer = tracer
        self.actor = actor

    # ---------------------------------------------------------------- alerts

    async def alerts_for(self, incident: Incident) -> list[Alert]:
        """The incident's alerts, for the planner's entity allow-list.

        An empty list is not a disaster: ``IncidentTargets.from_incident``
        falls back to the incident's stored entities, so the allow-list is
        still built from the incident and never from the model.
        """
        if self.alerts is None:
            return []
        found: list[Alert] = []
        for alert_id in incident.alert_ids:
            try:
                doc = await self.alerts.get(alert_id)
            except Exception as exc:  # noqa: BLE001 - a missing alert is not fatal
                log.warning(
                    "planner_alert_lookup_failed",
                    alert_id=alert_id,
                    error=f"{type(exc).__name__}: {exc}",
                )
                continue
            if not doc:
                continue
            try:
                found.append(Alert.model_validate(doc))
            except Exception as exc:  # noqa: BLE001 - a stored doc off-contract
                log.warning(
                    "planner_alert_rejected",
                    alert_id=alert_id,
                    error=f"{type(exc).__name__}: {exc}",
                )
        return found

    # ------------------------------------------------------------- one plan

    async def plan_incident(
        self,
        incident: Incident,
        *,
        triage: TriageResult | None = None,
        force: bool = False,
    ) -> PlanOutcome:
        """Plan one incident, unless it does not need planning."""
        verdict = triage or await self.triage.latest_for(incident.id)
        if verdict is None:
            return PlanOutcome(
                incident.id,
                skipped="not triaged yet; triage decides whether containment is even needed",
            )

        existing = await self.plans.latest_plan(incident.id)
        wanted, why_not = needs_plan(verdict, existing)
        if not wanted and not force:
            return PlanOutcome(incident.id, plan=existing, skipped=why_not)
        if not wanted and force and not should_plan(verdict):
            # --force overrides "already planned", never "this incident must
            # not be planned". Containment for an auto-closed or unjudged
            # incident stays off the table.
            return PlanOutcome(incident.id, plan=existing, skipped=why_not)

        alerts = await self.alerts_for(incident)
        try:
            plan = await propose_plan(
                incident,
                alerts,
                verdict,
                client=self.client,
                config=PlannerConfig(model=self.settings.triage_model, assets=self.assets),
                tracer=self.tracer,
            )
        except Exception as exc:  # noqa: BLE001 - the loop outlives one failure
            log.error(
                "planning_failed",
                incident_id=incident.id,
                error=f"{type(exc).__name__}: {exc}",
            )
            return PlanOutcome(incident.id, error=f"{type(exc).__name__}: {exc}")

        await self.plans.save_plan(plan)
        await self.audit.append(
            EventKind.PLAN_PROPOSED
            if plan.status is PlanStatus.PROPOSED
            else EventKind.PLAN_REJECTED_INVALID,
            self.actor,
            plan.audit_payload(),
            incident_id=incident.id,
            plan_hash=plan.plan_hash,
        )

        if plan.actions:
            plan = await self.dry_run(plan)

        log.info(
            "plan_proposed",
            incident_id=incident.id,
            plan_hash=plan.plan_hash,
            status=plan.status.value,
            actions=len(plan.actions),
            cost_usd=round(plan.cost_usd, 6),
        )
        return PlanOutcome(incident.id, plan=plan)

    async def dry_run(self, plan: Plan) -> Plan:
        """Fill in the plan's dry-run results. Executes nothing."""
        secret = self.settings.capability_secret or "dry-run-only-no-execution"
        executor = Executor(
            self.plans,
            self.audit,
            issuer=CapabilityIssuer(secret=secret),
            sandbox=self.sandbox,
        )
        results = await executor.dry_run(plan)
        updated = plan.model_copy(update={"dry_run": results})
        await self.plans.save_plan(updated)
        return updated

    # ------------------------------------------------------------- the sweep

    async def plan_pending(self, *, limit: int = DEFAULT_BATCH) -> PlanSweep:
        """Plan every needs_action incident that has no current plan."""
        sweep = PlanSweep()
        incidents = await self._candidates()
        for incident in incidents:
            if sweep.planned >= limit:
                log.info("planning_batch_full", limit=limit)
                break
            outcome = await self.plan_incident(incident)
            # A skip is the common case on a quiet pass; recording every one
            # would make the sweep summary useless.
            if outcome.planned or outcome.error:
                sweep.outcomes.append(outcome)
        return sweep

    async def _candidates(self) -> Sequence[Incident]:
        lister = getattr(self.incidents, "list_incidents", None)
        if lister is None:  # pragma: no cover - defensive
            raise PlanningError("the incident store cannot list incidents")
        return await lister(limit=200)


async def run_worker(
    service: PlanningService,
    *,
    interval: float = DEFAULT_INTERVAL_SECONDS,
    batch: int = DEFAULT_BATCH,
    once: bool = False,
    stop: asyncio.Event | None = None,
) -> PlanSweep:
    """The loop. Returns the last sweep, which is what ``--once`` wants."""
    sweep = PlanSweep()
    while True:
        sweep = await service.plan_pending(limit=batch)
        if sweep.outcomes:
            log.info(
                "planning_sweep",
                planned=sweep.planned,
                failed=sweep.failed,
                cost_usd=round(sweep.cost_usd, 6),
            )
        if once:
            return sweep
        if stop is not None:
            try:
                await asyncio.wait_for(stop.wait(), timeout=interval)
            except TimeoutError:
                continue
            return sweep
        await asyncio.sleep(interval)
