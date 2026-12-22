"""The executor: the only thing in the system that can make a tool act.

What makes the gate hold is not this module's checks - checks can be forgotten
- but where the signing secret lives. ``tools.run`` performs a dry run unless
it is handed a capability token that verifies against an issuer, and the
``CapabilityIssuer`` with the secret exists only here. A caller that imports
``tools.run`` and calls it directly gets a dry run, because it has nothing to
mint a token with. There is no ``execute=True`` to find.

The order of operations, which is itself a control:

1. Recompute the plan hash from the plan in front of us. Never trust a stored
   hash; the whole point is to notice when the plan changed.
2. Consume an approval for that exact hash, inside one transaction. If the
   plan was edited after approval, the hash moved and no approval exists for
   the new one - which is the "modified after approval" case arriving as the
   ordinary "no approval" refusal, by construction rather than by a special
   check that could be omitted.
3. Only then mint tokens, one per action, each bound to that action's tool,
   arguments, index and the plan hash. A token for action 0 cannot run
   action 1, and no token outlives its short TTL.
4. Audit every outcome, including - especially - the refusals.

A refused execution is still recorded as an ``Execution``. "Nothing happened"
is a fact worth being able to prove.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from datetime import UTC, datetime

from triage.audit.models import EventKind
from triage.audit.repository import AuditLog
from triage.logging import get_logger
from triage.respond.capability import CapabilityIssuer
from triage.respond.models import (
    Approval,
    Execution,
    ExecutionOutcome,
    Plan,
    PlanStatus,
)
from triage.respond.repository import PlanRepository
from triage.respond.sandbox import Sandbox, get_sandbox
from triage.respond.tools import (
    Reversibility,
    ToolArgumentError,
    ToolName,
    ToolResult,
    canonical_arguments,
    describe,
    run,
)

log = get_logger(__name__)

#: The identity the executor acts as. Deliberately matches an
#: ``AGENT_ACTOR_PREFIXES`` entry, so the same string can never appear in an
#: approvals row: the thing that runs a plan cannot authorise one.
EXECUTOR_ACTOR = "service:executor"


class ExecutionRefused(PermissionError):
    """Raised only by ``execute_or_raise``. The ordinary path returns."""

    def __init__(self, reason: str, execution: Execution) -> None:
        super().__init__(reason)
        self.reason = reason
        self.execution = execution


def execution_id_for(plan_hash: str) -> str:
    return f"EXEC-{plan_hash[:8]}-{uuid.uuid4().hex[:8]}"


class Executor:
    """Runs approved plans against the sandbox, and nothing else."""

    def __init__(
        self,
        repository: PlanRepository,
        audit: AuditLog,
        *,
        issuer: CapabilityIssuer,
        sandbox: Sandbox | None = None,
        actor: str = EXECUTOR_ACTOR,
    ) -> None:
        self.repository = repository
        self.audit = audit
        self.issuer = issuer
        self.sandbox = sandbox if sandbox is not None else get_sandbox()
        self.actor = actor

    # -- dry run ----------------------------------------------------------

    async def dry_run(self, plan: Plan) -> list[ToolResult]:
        """Describe every action without touching anything.

        No token is passed, which is the whole mechanism. This is what an
        approver is shown, and it is audited so that what they were shown is
        recoverable later.
        """
        results = [
            run(action.tool, action.arguments, sandbox=self.sandbox) for action in plan.actions
        ]
        await self.audit.append(
            EventKind.DRY_RUN,
            self.actor,
            {
                "plan_id": plan.id,
                "incident_id": plan.incident_id,
                "actions": len(results),
                "executed": sum(1 for r in results if r.executed),
                "summary": [r.summary_line() for r in results],
            },
            incident_id=plan.incident_id,
            plan_hash=plan.plan_hash,
        )
        if any(r.executed for r in results):  # pragma: no cover - would be a defect
            log.error(
                "dry_run_executed",
                plan_id=plan.id,
                detail="a dry run reported an executed action; this is a bug in tools.run",
            )
        return results

    # -- execution --------------------------------------------------------

    async def execute(self, plan: Plan, *, requested_by: str = "") -> Execution:
        """Run a plan if, and only if, it is currently approved.

        Returns an ``Execution`` on every path. A refusal is an outcome, not
        an exception: the caller records it and shows the analyst why, and a
        response pipeline does not abort half-way because a gate said no.
        """
        started = datetime.now(tz=UTC)
        # Recomputed, never read from storage. See the module docstring.
        plan_hash = plan.plan_hash
        needs_senior = plan.needs_senior_approval

        if plan.status is PlanStatus.INVALID:
            return await self._refuse(
                plan,
                plan_hash,
                started,
                f"the plan was rejected by the plan validator and may not run: "
                f"{plan.invalid_reason[:200]}",
                requested_by,
            )

        if not plan.actions:
            return await self._refuse(
                plan, plan_hash, started, "the plan proposes no actions", requested_by
            )

        approval, reason = await self.repository.consume_approval(
            plan_hash, by=self.actor, needs_senior=needs_senior
        )
        if approval is None:
            detail = await self._explain_missing_approval(plan, plan_hash, reason)
            return await self._refuse(plan, plan_hash, started, detail, requested_by)

        await self.audit.append(
            EventKind.EXECUTION_STARTED,
            self.actor,
            {
                "plan_id": plan.id,
                "incident_id": plan.incident_id,
                "approval_id": approval.id,
                "approver": approval.approver,
                "senior": approval.senior,
                "actions": len(plan.actions),
                "requested_by": requested_by or self.actor,
            },
            incident_id=plan.incident_id,
            plan_hash=plan_hash,
        )

        results = self._run_actions(plan, plan_hash, approval)
        outcome = _outcome_for(results)
        execution = Execution(
            id=execution_id_for(plan_hash),
            plan_id=plan.id,
            plan_hash=plan_hash,
            incident_id=plan.incident_id,
            approval_id=approval.id,
            outcome=outcome,
            results=results,
            started_at=started,
            finished_at=datetime.now(tz=UTC),
            executed_by=self.actor,
        )
        await self.repository.save_execution(execution)
        await self.repository.set_plan_status(
            plan.id,
            PlanStatus.EXECUTED if outcome is ExecutionOutcome.COMPLETED else PlanStatus.FAILED,
        )
        await self.audit.append(
            EventKind.EXECUTION_COMPLETED
            if outcome is ExecutionOutcome.COMPLETED
            else EventKind.EXECUTION_FAILED,
            self.actor,
            execution.audit_payload(),
            incident_id=plan.incident_id,
            plan_hash=plan_hash,
        )
        log.info(
            "plan_executed",
            plan_id=plan.id,
            outcome=outcome.value,
            executed=execution.executed_count,
            total=len(results),
        )
        return execution

    async def execute_or_raise(self, plan: Plan, *, requested_by: str = "") -> Execution:
        """``execute``, but a refusal raises. For callers that want it loud."""
        execution = await self.execute(plan, requested_by=requested_by)
        if execution.refused:
            raise ExecutionRefused(execution.refusal_reason, execution)
        return execution

    # -- internals --------------------------------------------------------

    def _run_actions(
        self, plan: Plan, plan_hash: str, approval: Approval
    ) -> list[ToolResult]:
        results: list[ToolResult] = []
        for action in plan.actions:
            try:
                # The same canonical form ``run`` verifies against. Computing
                # it any other way mints a token the tool will refuse.
                arguments = canonical_arguments(action.tool, action.arguments)
            except ToolArgumentError as exc:
                results.append(
                    _argument_failure(action.tool, action.target, str(exc))
                )
                log.warning(
                    "action_arguments_rejected",
                    plan_id=plan.id,
                    index=action.index,
                    error=str(exc),
                )
                break
            token = self.issuer.mint(
                plan_hash=plan_hash,
                action_index=action.index,
                tool=action.tool.value,
                arguments=arguments,
                approval_id=approval.id,
            )
            result = run(
                action.tool,
                arguments,
                token=token,
                issuer=self.issuer,
                plan_hash=plan_hash,
                action_index=action.index,
                sandbox=self.sandbox,
            )
            results.append(result)
            if not result.ok:
                # Stop at the first failure. A containment plan is ordered -
                # the planner is told the first action is the one that stops
                # ongoing harm - so carrying on past a failed step would run
                # later actions in a state the planner did not propose them
                # for.
                log.warning(
                    "action_failed",
                    plan_id=plan.id,
                    index=action.index,
                    tool=action.tool.value,
                    error=result.error,
                )
                break
        return results

    async def _explain_missing_approval(
        self, plan: Plan, plan_hash: str, reason: str
    ) -> str:
        """Say whether the plan changed, rather than only that nothing matched.

        An approval for a *different* hash of this same plan id is the
        "modified after approval" case, and an analyst reading the refusal
        deserves to be told that rather than left to compare hashes.
        """
        if not reason.startswith("no approval exists"):
            return reason
        stale = [
            a
            for a in await self.repository.approvals_for_plan(plan.id)
            if a.plan_hash != plan_hash and a.approved
        ]
        if not stale:
            return reason
        newest = max(stale, key=lambda a: a.granted_at)
        return (
            f"plan {plan.id} was approved by {newest.approver} at "
            f"{newest.granted_at.isoformat()}, but for plan hash "
            f"{newest.plan_hash[:16]}...; it now hashes to {plan_hash[:16]}.... "
            "The plan changed after it was approved, so that approval does not "
            "authorise it. Re-propose and have the new plan approved."
        )

    async def _refuse(
        self,
        plan: Plan,
        plan_hash: str,
        started: datetime,
        reason: str,
        requested_by: str,
    ) -> Execution:
        execution = Execution(
            id=execution_id_for(plan_hash),
            plan_id=plan.id,
            plan_hash=plan_hash,
            incident_id=plan.incident_id,
            approval_id=None,
            outcome=ExecutionOutcome.REFUSED,
            refusal_reason=reason,
            results=[],
            started_at=started,
            finished_at=datetime.now(tz=UTC),
            executed_by=self.actor,
        )
        await self.repository.save_execution(execution)
        await self.audit.append(
            EventKind.EXECUTION_REFUSED,
            self.actor,
            {
                **execution.audit_payload(),
                "requested_by": requested_by or self.actor,
                # Recorded so a reader can see the sandbox was untouched
                # without having to trust the outcome field alone.
                "sandbox_touched": False,
            },
            incident_id=plan.incident_id,
            plan_hash=plan_hash,
        )
        log.warning(
            "execution_refused",
            plan_id=plan.id,
            plan_hash=plan_hash[:12],
            reason=reason,
        )
        return execution


def _argument_failure(tool: ToolName, target: str, error: str) -> ToolResult:
    """A stored plan whose arguments no longer validate. Recorded, not raised."""
    spec = describe(tool)
    return ToolResult(
        tool=spec.name,
        target=target,
        target_kind=spec.target_kind,
        executed=False,
        would_change="nothing: the stored arguments no longer validate",
        reversibility=spec.reversibility if spec else Reversibility.REVERSIBLE,
        error=error,
    )


def _outcome_for(results: Sequence[ToolResult]) -> ExecutionOutcome:
    if not results:
        return ExecutionOutcome.FAILED
    if all(r.executed and r.ok for r in results):
        return ExecutionOutcome.COMPLETED
    if any(r.executed for r in results):
        return ExecutionOutcome.PARTIAL
    return ExecutionOutcome.FAILED


__all__ = [
    "EXECUTOR_ACTOR",
    "ExecutionRefused",
    "Executor",
    "execution_id_for",
]
