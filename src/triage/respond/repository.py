"""Plans, approvals and executions in Postgres, with an in-memory twin.

The one method that carries real weight is ``consume_approval``. Everything
else is storage; that one is the gate.

It runs the whole read-check-consume in a single transaction and takes a
transaction-level advisory lock on the plan hash first, so two executors
racing the same plan serialise. The first marks ``consumed_at``; the second
re-reads and finds the approval spent, and refuses. The partial UNIQUE index
in migration 0004 is the belt to this braces: even if the lock were lost, a
second live approval for one hash cannot exist, so there is never a second one
to spend.

Returning the approval only when it is usable - rather than returning it and
letting the caller judge - is deliberate. A caller that receives an
``Approval`` object from this layer has, by construction, received permission;
there is no shape of this API in which forgetting a check grants one.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any, Protocol, runtime_checkable

from triage.db.pool import connect
from triage.logging import get_logger
from triage.respond.models import (
    EXPIRY_SWEEPER,
    Approval,
    ApprovalDecision,
    Execution,
    ExecutionOutcome,
    Plan,
    PlannedAction,
    PlanStatus,
)
from triage.respond.tools import ToolResult

log = get_logger(__name__)

#: Namespace for the advisory lock, so it cannot collide with the audit log's.
CONSUME_LOCK_NAMESPACE = 0x504C_414E  # "PLAN"


class RepositoryError(RuntimeError):
    """Storage refused. Distinct from a refusal by the gate."""


@runtime_checkable
class PlanRepository(Protocol):
    """What the executor and the API need. No update-arbitrary-row method."""

    async def save_plan(self, plan: Plan) -> str: ...

    async def get_plan(self, plan_id: str) -> Plan | None: ...

    async def plan_by_hash(self, plan_hash: str) -> Plan | None: ...

    async def latest_plan(self, incident_id: str) -> Plan | None: ...

    async def set_plan_status(self, plan_id: str, status: PlanStatus) -> None: ...

    async def save_approval(self, approval: Approval) -> str: ...

    async def get_approval(self, approval_id: str) -> Approval | None: ...

    async def approvals_for(self, plan_hash: str) -> list[Approval]: ...

    async def approvals_for_plan(self, plan_id: str) -> list[Approval]: ...

    async def approvals_for_incident(
        self, incident_id: str, *, limit: int = 20
    ) -> list[Approval]: ...

    async def consume_approval(
        self, plan_hash: str, *, by: str, needs_senior: bool = False
    ) -> tuple[Approval | None, str]: ...

    async def save_execution(self, execution: Execution) -> str: ...

    async def executions_for(self, plan_id: str) -> list[Execution]: ...

    async def close(self) -> None: ...


# --------------------------------------------------------------------------
# In memory
# --------------------------------------------------------------------------


class InMemoryPlanRepository:
    """The same semantics without a database. Used by most tests.

    Including the gate's semantics: ``consume_approval`` here performs the
    same checks in the same order and marks the approval spent, so a test that
    passes against this twin is testing the rule and not the SQL.
    """

    def __init__(self) -> None:
        self.plans: dict[str, Plan] = {}
        self.approvals: dict[str, Approval] = {}
        self.executions: dict[str, Execution] = {}

    async def save_plan(self, plan: Plan) -> str:
        existing = next(
            (
                p
                for p in self.plans.values()
                if p.incident_id == plan.incident_id and p.plan_hash == plan.plan_hash
            ),
            None,
        )
        if existing is not None and existing.id != plan.id:
            return existing.id
        self.plans[plan.id] = plan
        return plan.id

    async def get_plan(self, plan_id: str) -> Plan | None:
        return self.plans.get(plan_id)

    async def plan_by_hash(self, plan_hash: str) -> Plan | None:
        for plan in self.plans.values():
            if plan.plan_hash == plan_hash:
                return plan
        return None

    async def latest_plan(self, incident_id: str) -> Plan | None:
        candidates = [p for p in self.plans.values() if p.incident_id == incident_id]
        if not candidates:
            return None
        return max(candidates, key=lambda p: (p.created_at or datetime.min.replace(tzinfo=UTC)))

    async def set_plan_status(self, plan_id: str, status: PlanStatus) -> None:
        plan = self.plans.get(plan_id)
        if plan is None:
            raise RepositoryError(f"no such plan: {plan_id}")
        self.plans[plan_id] = plan.model_copy(update={"status": status})

    async def save_approval(self, approval: Approval) -> str:
        if approval.decision is ApprovalDecision.APPROVE:
            await self._sweep_expired(approval.plan_hash)
            live = [
                a
                for a in self.approvals.values()
                if a.plan_hash == approval.plan_hash
                and a.decision is ApprovalDecision.APPROVE
                and a.consumed_at is None
                and a.id != approval.id
            ]
            if live:
                # Mirrors approvals_one_live_per_plan. Without this, two
                # approvals could be stacked and the single-use rule would
                # only slow an attacker down.
                raise RepositoryError(
                    f"plan hash {approval.plan_hash[:16]}... already has a live approval "
                    f"({live[0].id}); approvals are single-use and do not stack"
                )
        self.approvals[approval.id] = approval
        return approval.id

    async def _sweep_expired(self, plan_hash: str) -> int:
        """Retire approvals for this hash that ran out of time. See EXPIRY_SWEEPER."""
        now = datetime.now(tz=UTC)
        swept = 0
        for key, existing in list(self.approvals.items()):
            if (
                existing.plan_hash == plan_hash
                and existing.decision is ApprovalDecision.APPROVE
                and existing.consumed_at is None
                and existing.expired_at(now)
            ):
                self.approvals[key] = existing.model_copy(
                    update={"consumed_at": now, "consumed_by": EXPIRY_SWEEPER}
                )
                swept += 1
        return swept

    async def get_approval(self, approval_id: str) -> Approval | None:
        return self.approvals.get(approval_id)

    async def approvals_for(self, plan_hash: str) -> list[Approval]:
        return sorted(
            (a for a in self.approvals.values() if a.plan_hash == plan_hash),
            key=lambda a: a.granted_at,
        )

    async def approvals_for_plan(self, plan_id: str) -> list[Approval]:
        return sorted(
            (a for a in self.approvals.values() if a.plan_id == plan_id),
            key=lambda a: a.granted_at,
        )

    async def approvals_for_incident(
        self, incident_id: str, *, limit: int = 20
    ) -> list[Approval]:
        """Every approval on any of this incident's plans, newest last.

        Scoped to the incident rather than to one plan so that a console can
        see an approval bound to a plan that has since been superseded. That
        is the state worth showing loudly: the approval is real, and it will
        not run the plan now on screen.
        """
        plan_ids = {p.id for p in self.plans.values() if p.incident_id == incident_id}
        found = sorted(
            (a for a in self.approvals.values() if a.plan_id in plan_ids),
            key=lambda a: a.granted_at,
        )
        return found[-limit:]

    async def consume_approval(
        self, plan_hash: str, *, by: str, needs_senior: bool = False
    ) -> tuple[Approval | None, str]:
        now = datetime.now(tz=UTC)
        candidates = await self.approvals_for(plan_hash)
        if not candidates:
            return None, (
                f"no approval exists for plan hash {plan_hash[:16]}...; "
                "an analyst must approve this exact plan before it can run"
            )
        # Newest first: a fresh approval after an expired one is the one meant.
        last_reason = ""
        for approval in reversed(candidates):
            usable, reason = approval.usable_for(
                plan_hash, now=now, needs_senior=needs_senior
            )
            if usable:
                spent = approval.model_copy(update={"consumed_at": now, "consumed_by": by})
                self.approvals[approval.id] = spent
                return spent, "valid"
            last_reason = reason
        return None, last_reason

    async def save_execution(self, execution: Execution) -> str:
        self.executions[execution.id] = execution
        return execution.id

    async def executions_for(self, plan_id: str) -> list[Execution]:
        return sorted(
            (e for e in self.executions.values() if e.plan_id == plan_id),
            key=lambda e: e.started_at,
        )

    async def close(self) -> None:
        return None


# --------------------------------------------------------------------------
# Postgres
# --------------------------------------------------------------------------


_PLAN_COLUMNS = """
    id, incident_id, plan_hash, status, rationale, invalid_reason,
    model_requested, model_used, used_fallback, attempts,
    prompt_tokens, completion_tokens, cost_usd, latency_ms, trace_id,
    triage_digest, dry_run, created_at
"""

_APPROVAL_COLUMNS = """
    id, plan_hash, plan_id, incident_id, decision, approver, senior, note,
    granted_at, expires_at, consumed_at, consumed_by
"""

_EXECUTION_COLUMNS = """
    id, plan_id, plan_hash, incident_id, approval_id, outcome, executed_by,
    refusal_reason, results, started_at, finished_at
"""


class PostgresPlanRepository:
    """One connection, opened on first use. Mirrors the triage repository."""

    def __init__(self, url: str) -> None:
        self.url = url
        self._ctx: Any | None = None
        self._conn: Any | None = None

    async def _connection(self) -> Any:
        if self._conn is None:
            self._ctx = connect(self.url, autocommit=True)
            self._conn = await self._ctx.__aenter__()
        return self._conn

    async def close(self) -> None:
        if self._ctx is not None:
            await self._ctx.__aexit__(None, None, None)
            self._ctx = None
            self._conn = None

    # -- plans ------------------------------------------------------------

    async def save_plan(self, plan: Plan) -> str:
        conn = await self._connection()
        async with conn.transaction(), conn.cursor() as cur:
            await cur.execute(
                """
                INSERT INTO plans (
                    id, incident_id, plan_hash, status, rationale, invalid_reason,
                    model_requested, model_used, used_fallback, attempts,
                    prompt_tokens, completion_tokens, cost_usd, latency_ms, trace_id,
                    triage_digest, dry_run, created_at
                ) VALUES (
                    %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s
                )
                ON CONFLICT (incident_id, plan_hash) DO UPDATE SET
                    status = EXCLUDED.status,
                    rationale = EXCLUDED.rationale,
                    invalid_reason = EXCLUDED.invalid_reason,
                    dry_run = EXCLUDED.dry_run,
                    updated_at = now()
                RETURNING id
                """,
                (
                    plan.id,
                    plan.incident_id,
                    plan.plan_hash,
                    plan.status.value,
                    plan.rationale,
                    plan.invalid_reason,
                    plan.model_requested,
                    plan.model_used,
                    plan.used_fallback,
                    plan.attempts,
                    plan.prompt_tokens,
                    plan.completion_tokens,
                    plan.cost_usd,
                    plan.latency_ms,
                    plan.trace_id,
                    plan.triage_digest,
                    json.dumps([r.model_dump(mode="json") for r in plan.dry_run]),
                    plan.created_at or datetime.now(tz=UTC),
                ),
            )
            row = await cur.fetchone()
            stored_id = str(row[0])

            # Actions are rewritten wholesale. They are derived from the hash,
            # so a differing set would mean a differing hash and a different
            # row entirely; rewriting is the cheap way to stay consistent.
            await cur.execute("DELETE FROM plan_actions WHERE plan_id = %s", (stored_id,))
            for action in plan.actions:
                await cur.execute(
                    """
                    INSERT INTO plan_actions (
                        plan_id, idx, tool, arguments, target, target_kind,
                        rationale, reversibility, needs_senior_approval,
                        protection, entity_key
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        stored_id,
                        action.index,
                        action.tool.value,
                        json.dumps(action.arguments),
                        action.target,
                        action.target_kind.value,
                        action.rationale,
                        action.reversibility.value,
                        action.needs_senior_approval,
                        json.dumps(action.protection),
                        action.entity_key,
                    ),
                )
        return stored_id

    async def _plan_from(self, conn: Any, row: tuple[Any, ...]) -> Plan:
        async with conn.cursor() as cur:
            await cur.execute(
                """
                SELECT idx, tool, arguments, target, target_kind, rationale,
                       reversibility, needs_senior_approval, protection, entity_key
                  FROM plan_actions WHERE plan_id = %s ORDER BY idx
                """,
                (row[0],),
            )
            action_rows = await cur.fetchall()
        actions = [
            PlannedAction(
                index=a[0],
                tool=a[1],
                arguments=a[2] or {},
                target=a[3],
                target_kind=a[4],
                rationale=a[5],
                reversibility=a[6],
                needs_senior_approval=a[7],
                protection=a[8] or {},
                entity_key=a[9],
            )
            for a in action_rows
        ]
        return Plan(
            id=row[0],
            incident_id=row[1],
            status=row[3],
            actions=actions,
            rationale=row[4],
            invalid_reason=row[5],
            model_requested=row[6],
            model_used=row[7],
            used_fallback=row[8],
            attempts=row[9],
            prompt_tokens=row[10],
            completion_tokens=row[11],
            cost_usd=float(row[12]),
            latency_ms=float(row[13]),
            trace_id=row[14],
            triage_digest=row[15],
            dry_run=[ToolResult.model_validate(r) for r in (row[16] or [])],
            created_at=row[17],
        )

    async def get_plan(self, plan_id: str) -> Plan | None:
        conn = await self._connection()
        async with conn.cursor() as cur:
            await cur.execute(
                f"SELECT {_PLAN_COLUMNS} FROM plans WHERE id = %s", (plan_id,)  # noqa: S608
            )
            row = await cur.fetchone()
        return await self._plan_from(conn, row) if row else None

    async def plan_by_hash(self, plan_hash: str) -> Plan | None:
        conn = await self._connection()
        async with conn.cursor() as cur:
            await cur.execute(
                f"SELECT {_PLAN_COLUMNS} FROM plans WHERE plan_hash = %s "  # noqa: S608
                "ORDER BY created_at DESC LIMIT 1",
                (plan_hash,),
            )
            row = await cur.fetchone()
        return await self._plan_from(conn, row) if row else None

    async def latest_plan(self, incident_id: str) -> Plan | None:
        conn = await self._connection()
        async with conn.cursor() as cur:
            await cur.execute(
                f"SELECT {_PLAN_COLUMNS} FROM plans WHERE incident_id = %s "  # noqa: S608
                "ORDER BY created_at DESC LIMIT 1",
                (incident_id,),
            )
            row = await cur.fetchone()
        return await self._plan_from(conn, row) if row else None

    async def set_plan_status(self, plan_id: str, status: PlanStatus) -> None:
        conn = await self._connection()
        async with conn.cursor() as cur:
            await cur.execute(
                "UPDATE plans SET status = %s, updated_at = now() WHERE id = %s",
                (status.value, plan_id),
            )
            if cur.rowcount == 0:
                raise RepositoryError(f"no such plan: {plan_id}")

    # -- approvals --------------------------------------------------------

    async def save_approval(self, approval: Approval) -> str:
        conn = await self._connection()
        async with conn.transaction(), conn.cursor() as cur:
            if approval.decision is ApprovalDecision.APPROVE:
                # Retire any approval for this hash that ran out of time, so
                # the partial UNIQUE index does not treat a dead approval as
                # the live one. See EXPIRY_SWEEPER.
                await cur.execute(
                    """
                    UPDATE approvals
                       SET consumed_at = expires_at, consumed_by = %s
                     WHERE plan_hash = %s
                       AND decision = 'approve'
                       AND consumed_at IS NULL
                       AND expires_at <= now()
                    """,
                    (EXPIRY_SWEEPER, approval.plan_hash),
                )
            await cur.execute(
                f"""
                INSERT INTO approvals ({_APPROVAL_COLUMNS})
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING id
                """,  # noqa: S608
                (
                    approval.id,
                    approval.plan_hash,
                    approval.plan_id,
                    approval.incident_id,
                    approval.decision.value,
                    approval.approver,
                    approval.senior,
                    approval.note,
                    approval.granted_at,
                    approval.expires_at,
                    approval.consumed_at,
                    approval.consumed_by,
                ),
            )
            row = await cur.fetchone()
        return str(row[0])

    @staticmethod
    def _approval_from(row: tuple[Any, ...]) -> Approval:
        return Approval(
            id=row[0],
            plan_hash=row[1],
            plan_id=row[2],
            incident_id=row[3],
            decision=row[4],
            approver=row[5],
            senior=row[6],
            note=row[7],
            granted_at=row[8],
            expires_at=row[9],
            consumed_at=row[10],
            consumed_by=row[11],
        )

    async def get_approval(self, approval_id: str) -> Approval | None:
        conn = await self._connection()
        async with conn.cursor() as cur:
            await cur.execute(
                f"SELECT {_APPROVAL_COLUMNS} FROM approvals WHERE id = %s",  # noqa: S608
                (approval_id,),
            )
            row = await cur.fetchone()
        return self._approval_from(row) if row else None

    async def approvals_for(self, plan_hash: str) -> list[Approval]:
        conn = await self._connection()
        async with conn.cursor() as cur:
            await cur.execute(
                f"SELECT {_APPROVAL_COLUMNS} FROM approvals WHERE plan_hash = %s "  # noqa: S608
                "ORDER BY granted_at",
                (plan_hash,),
            )
            rows = await cur.fetchall()
        return [self._approval_from(row) for row in rows]

    async def approvals_for_plan(self, plan_id: str) -> list[Approval]:
        conn = await self._connection()
        async with conn.cursor() as cur:
            await cur.execute(
                f"SELECT {_APPROVAL_COLUMNS} FROM approvals WHERE plan_id = %s "  # noqa: S608
                "ORDER BY granted_at",
                (plan_id,),
            )
            rows = await cur.fetchall()
        return [self._approval_from(row) for row in rows]

    async def approvals_for_incident(
        self, incident_id: str, *, limit: int = 20
    ) -> list[Approval]:
        conn = await self._connection()
        async with conn.cursor() as cur:
            await cur.execute(
                f"SELECT {_APPROVAL_COLUMNS} FROM approvals a "  # noqa: S608
                "WHERE a.plan_id IN (SELECT id FROM plans WHERE incident_id = %s) "
                "ORDER BY a.granted_at DESC LIMIT %s",
                (incident_id, limit),
            )
            rows = await cur.fetchall()
        return [self._approval_from(row) for row in reversed(rows)]

    async def consume_approval(
        self, plan_hash: str, *, by: str, needs_senior: bool = False
    ) -> tuple[Approval | None, str]:
        """Check and spend in one transaction. The gate's storage half.

        The advisory lock is taken before the read, so a second executor
        waits rather than reading the same unconsumed row. ``RETURNING`` on a
        conditional UPDATE is what actually makes the spend atomic: if the row
        was consumed between the read and the write, the UPDATE matches
        nothing and we report it spent rather than running on a stale read.
        """
        conn = await self._connection()
        now = datetime.now(tz=UTC)
        async with conn.transaction(), conn.cursor() as cur:
            await cur.execute(
                "SELECT pg_advisory_xact_lock(%s, hashtext(%s))",
                (CONSUME_LOCK_NAMESPACE, plan_hash),
            )
            await cur.execute(
                f"SELECT {_APPROVAL_COLUMNS} FROM approvals WHERE plan_hash = %s "  # noqa: S608
                "ORDER BY granted_at",
                (plan_hash,),
            )
            rows = await cur.fetchall()
            if not rows:
                return None, (
                    f"no approval exists for plan hash {plan_hash[:16]}...; "
                    "an analyst must approve this exact plan before it can run"
                )

            last_reason = ""
            for row in reversed(rows):
                approval = self._approval_from(row)
                usable, reason = approval.usable_for(
                    plan_hash, now=now, needs_senior=needs_senior
                )
                if not usable:
                    last_reason = reason
                    continue
                await cur.execute(
                    f"""
                    UPDATE approvals
                       SET consumed_at = %s, consumed_by = %s
                     WHERE id = %s AND consumed_at IS NULL
                 RETURNING {_APPROVAL_COLUMNS}
                    """,  # noqa: S608
                    (now, by, approval.id),
                )
                spent = await cur.fetchone()
                if spent is None:  # pragma: no cover - lost race, lock makes it rare
                    last_reason = (
                        f"approval {approval.id} was consumed by another executor "
                        "between the check and the write"
                    )
                    continue
                return self._approval_from(spent), "valid"
            return None, last_reason

    # -- executions -------------------------------------------------------

    async def save_execution(self, execution: Execution) -> str:
        conn = await self._connection()
        async with conn.cursor() as cur:
            await cur.execute(
                f"""
                INSERT INTO executions ({_EXECUTION_COLUMNS})
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (id) DO NOTHING
                RETURNING id
                """,  # noqa: S608
                (
                    execution.id,
                    execution.plan_id,
                    execution.plan_hash,
                    execution.incident_id,
                    execution.approval_id,
                    execution.outcome.value,
                    execution.executed_by,
                    execution.refusal_reason,
                    json.dumps([r.model_dump(mode="json") for r in execution.results]),
                    execution.started_at,
                    execution.finished_at,
                ),
            )
            row = await cur.fetchone()
        return str(row[0]) if row else execution.id

    async def executions_for(self, plan_id: str) -> list[Execution]:
        conn = await self._connection()
        async with conn.cursor() as cur:
            await cur.execute(
                f"SELECT {_EXECUTION_COLUMNS} FROM executions WHERE plan_id = %s "  # noqa: S608
                "ORDER BY started_at",
                (plan_id,),
            )
            rows = await cur.fetchall()
        return [
            Execution(
                id=row[0],
                plan_id=row[1],
                plan_hash=row[2],
                incident_id=row[3],
                approval_id=row[4],
                outcome=ExecutionOutcome(row[5]),
                executed_by=row[6],
                refusal_reason=row[7],
                results=[ToolResult.model_validate(r) for r in (row[8] or [])],
                started_at=row[9],
                finished_at=row[10],
            )
            for row in rows
        ]


def plan_repository_for(url: str | None) -> PlanRepository:
    """Postgres when a URL is configured, memory otherwise."""
    if url:
        return PostgresPlanRepository(url)
    log.info("plan_repository_in_memory", reason="no database url configured")
    return InMemoryPlanRepository()


__all__ = [
    "CONSUME_LOCK_NAMESPACE",
    "InMemoryPlanRepository",
    "PlanRepository",
    "PostgresPlanRepository",
    "RepositoryError",
    "plan_repository_for",
]
