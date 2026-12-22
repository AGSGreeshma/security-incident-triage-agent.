"""The analyst console API.

    GET  /healthz                     no auth; liveness only
    GET  /incidents                   list, with triage and plan status
    GET  /incidents/{id}              detail: timeline, triage, plan, dry run
    POST /incidents/{id}/plan/approve approve the current plan  (approve scope)
    POST /incidents/{id}/plan/reject  reject it                 (approve scope)
    POST /incidents/{id}/plan/execute run it, if approved        (approve scope)
    GET  /audit                       entries, newest last
    GET  /audit/verify                walk the chain, report the first break
    POST /audit/checkpoint            export the head hash      (approve scope)
    GET  /metrics                     counts, costs and refusal tallies

Two things this layer deliberately does not do.

It does not decide whether containment may run. It calls the executor, which
asks the repository for an approval bound to the exact current plan hash. An
HTTP handler that checked permission itself would be a second place for the
rule to live, and the second place is always the one that drifts.

It does not accept a plan hash from the client. ``/plan/approve`` approves
*the incident's current plan*, read from storage, and the hash is computed
from it here. A client-supplied hash would let a caller approve a plan nobody
had seen by sending its digest.

Every state-changing call is audited, including the ones that are refused.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import Body, FastAPI, HTTPException, Query, Request, status
from fastapi.middleware.cors import CORSMiddleware

from triage.api.security import ApproveCaller, ReadCaller, cors_origins
from triage.assess.repository import TriageRepository, triage_repository_for
from triage.audit.models import Checkpoint, EventKind
from triage.audit.repository import AuditLog, audit_log_for
from triage.config import Settings, get_settings
from triage.correlate.models import Incident
from triage.correlate.repository import IncidentRepository, repository_for
from triage.logging import configure_logging, get_logger
from triage.respond.capability import CapabilityIssuer
from triage.respond.executor import Executor
from triage.respond.models import (
    Approval,
    ApprovalDecision,
    ApprovalError,
    Plan,
    PlanStatus,
    new_approval,
)
from triage.respond.repository import PlanRepository, RepositoryError, plan_repository_for
from triage.respond.sandbox import Sandbox

log = get_logger(__name__)

API_ACTOR = "service:api"


@asynccontextmanager
async def lifespan(app: FastAPI):  # noqa: ANN201 - FastAPI lifespan
    settings: Settings = app.state.settings
    app.state.incidents = app.state.incidents or repository_for(settings.database_url)
    app.state.triage = app.state.triage or triage_repository_for(settings.database_url)
    app.state.plans = app.state.plans or plan_repository_for(settings.database_url)
    app.state.audit = app.state.audit or audit_log_for(settings.database_url)
    yield
    for name in ("incidents", "triage", "plans", "audit"):
        repo = getattr(app.state, name, None)
        if repo is not None:
            await repo.close()


def create_app(
    settings: Settings | None = None,
    *,
    incidents: IncidentRepository | None = None,
    triage: TriageRepository | None = None,
    plans: PlanRepository | None = None,
    audit: AuditLog | None = None,
    executor: Executor | None = None,
    sandbox: Sandbox | None = None,
) -> FastAPI:
    """Build the app. Every dependency is injectable, for the tests."""
    resolved = settings or get_settings()
    configure_logging(resolved.log_level)

    app = FastAPI(
        title="Security Incident Triage - analyst console API",
        version="0.1.0",
        lifespan=lifespan,
        description=(
            "Containment is proposed as a dry run and runs only against an "
            "approval bound to the exact plan hash. Execution targets a "
            "simulated environment, never a real network."
        ),
    )
    app.state.settings = resolved
    app.state.incidents = incidents
    app.state.triage = triage
    app.state.plans = plans
    app.state.audit = audit
    app.state.executor = executor
    app.state.sandbox = sandbox or Sandbox()

    app.add_middleware(
        CORSMiddleware,
        allow_origins=cors_origins(resolved),
        allow_credentials=True,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )
    _register(app)
    return app


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------


def _executor(request: Request) -> Executor:
    existing = request.app.state.executor
    if existing is not None:
        return existing
    settings: Settings = request.app.state.settings
    if not settings.capability_secret:
        # Fails closed: with no signing secret there is nothing to mint a
        # capability token with, so no tool could execute anyway. Saying so
        # here is clearer than letting every execution refuse mysteriously.
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                "no CAPABILITY_SECRET is configured, so no containment can be "
                "executed. Dry runs and approvals still work."
            ),
        )
    built = Executor(
        request.app.state.plans,
        request.app.state.audit,
        issuer=CapabilityIssuer(secret=settings.capability_secret),
        sandbox=request.app.state.sandbox,
    )
    request.app.state.executor = built
    return built


async def _incident_or_404(request: Request, incident_id: str) -> Incident:
    incident = await request.app.state.incidents.get(incident_id)
    if incident is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"no such incident: {incident_id}")
    return incident


async def _plan_or_404(request: Request, incident_id: str) -> Plan:
    plan = await request.app.state.plans.latest_plan(incident_id)
    if plan is None:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND,
            f"incident {incident_id} has no containment plan. Only incidents "
            "triaged as needs_action get one.",
        )
    return plan


def _plan_view(plan: Plan | None) -> dict[str, Any] | None:
    if plan is None:
        return None
    return {
        "id": plan.id,
        "plan_hash": plan.plan_hash,
        "status": plan.status.value,
        "rationale": plan.rationale,
        "invalid_reason": plan.invalid_reason or None,
        "needs_senior_approval": plan.needs_senior_approval,
        "actions": [
            {
                "index": a.index,
                "tool": a.tool.value,
                "target": a.target,
                "target_kind": a.target_kind.value,
                "arguments": a.arguments,
                "rationale": a.rationale,
                "reversibility": a.reversibility.value,
                "needs_senior_approval": a.needs_senior_approval,
                "protection": a.protection or None,
                "entity_key": a.entity_key,
            }
            for a in plan.actions
        ],
        "dry_run": [r.model_dump(mode="json") for r in plan.dry_run],
        "model_used": plan.model_used,
        "cost_usd": plan.cost_usd,
        "trace_id": plan.trace_id,
        "created_at": plan.created_at.isoformat() if plan.created_at else None,
    }


def _approval_view(approval: Approval) -> dict[str, Any]:
    return {
        "id": approval.id,
        "decision": approval.decision.value,
        "approver": approval.approver,
        "senior": approval.senior,
        "note": approval.note,
        "plan_hash": approval.plan_hash,
        "granted_at": approval.granted_at.isoformat(),
        "expires_at": approval.expires_at.isoformat(),
        "consumed_at": approval.consumed_at.isoformat() if approval.consumed_at else None,
        "consumed_by": approval.consumed_by,
        "expired": approval.expired_at(),
    }


# --------------------------------------------------------------------------
# Routes
# --------------------------------------------------------------------------


def _register(app: FastAPI) -> None:  # noqa: C901 - one function, one route each
    @app.get("/healthz", tags=["ops"])
    async def healthz() -> dict[str, Any]:
        """Liveness. No auth, and says nothing about the estate."""
        return {"ok": True, "service": "triage-api"}

    @app.get("/incidents", tags=["incidents"])
    async def list_incidents(
        request: Request,
        caller: ReadCaller,
        limit: Annotated[int, Query(ge=1, le=500)] = 50,
    ) -> dict[str, Any]:
        incidents = await request.app.state.incidents.list_incidents(limit=limit)
        rows = []
        for incident in incidents:
            verdict = await request.app.state.triage.latest_for(incident.id)
            plan = await request.app.state.plans.latest_plan(incident.id)
            rows.append(
                {
                    "id": incident.id,
                    "alerts": len(incident.alert_ids),
                    "first_seen": incident.first_seen.isoformat(),
                    "last_seen": incident.last_seen.isoformat(),
                    "severity": verdict.severity.value if verdict else None,
                    "decision": verdict.decision.value if verdict else None,
                    "confidence": verdict.confidence if verdict else None,
                    "plan_status": plan.status.value if plan else None,
                    "plan_hash": plan.plan_hash if plan else None,
                    "needs_senior_approval": plan.needs_senior_approval if plan else False,
                }
            )
        return {"count": len(rows), "incidents": rows}

    @app.get("/incidents/{incident_id}", tags=["incidents"])
    async def incident_detail(
        request: Request,
        incident_id: str,
        caller: ReadCaller,
    ) -> dict[str, Any]:
        incident = await _incident_or_404(request, incident_id)
        verdict = await request.app.state.triage.latest_for(incident_id)
        plan = await request.app.state.plans.latest_plan(incident_id)
        approvals = (
            await request.app.state.plans.approvals_for_plan(plan.id) if plan else []
        )
        executions = (
            await request.app.state.plans.executions_for(plan.id) if plan else []
        )
        return {
            "incident": {
                "id": incident.id,
                "alert_ids": list(incident.alert_ids),
                "first_seen": incident.first_seen.isoformat(),
                "last_seen": incident.last_seen.isoformat(),
                "entities": [e.key for e in incident.entities],
                "techniques": list(incident.techniques),
                "timeline": [e.model_dump(mode="json") for e in incident.timeline],
            },
            "triage": verdict.model_dump(mode="json") if verdict else None,
            "plan": _plan_view(plan),
            "approvals": [_approval_view(a) for a in approvals],
            "executions": [e.model_dump(mode="json") for e in executions],
        }

    @app.post("/incidents/{incident_id}/plan/approve", tags=["approval"])
    async def approve_plan(
        request: Request,
        incident_id: str,
        caller: ApproveCaller,
        note: Annotated[str, Body(embed=True)] = "",
    ) -> dict[str, Any]:
        """Approve the incident's CURRENT plan.

        The hash is read from the stored plan, never from the request. A
        client that could name the hash could approve a plan it had not been
        shown.
        """
        plan = await _plan_or_404(request, incident_id)
        audit: AuditLog = request.app.state.audit

        if plan.status is PlanStatus.INVALID:
            await audit.append(
                EventKind.APPROVAL_REJECTED,
                caller.identity,
                {
                    "plan_id": plan.id,
                    "incident_id": incident_id,
                    "reason": "the plan is invalid and cannot be approved",
                },
                incident_id=incident_id,
                plan_hash=plan.plan_hash,
            )
            raise HTTPException(
                status.HTTP_409_CONFLICT,
                f"plan {plan.id} was rejected by the plan validator and cannot be "
                f"approved: {plan.invalid_reason}",
            )

        if plan.needs_senior_approval and not caller.senior:
            await audit.append(
                EventKind.APPROVAL_DENIED,
                caller.identity,
                {
                    "plan_id": plan.id,
                    "incident_id": incident_id,
                    "reason": "senior approval required for a protected asset",
                    "targets": [a.target for a in plan.actions if a.needs_senior_approval],
                },
                incident_id=incident_id,
                plan_hash=plan.plan_hash,
            )
            raise HTTPException(
                status.HTTP_403_FORBIDDEN,
                "this plan acts on a protected asset and needs senior approval; "
                "this credential is an ordinary analyst credential",
            )

        try:
            approval = new_approval(
                plan=plan,
                approver=caller.identity,
                decision=ApprovalDecision.APPROVE,
                senior=caller.senior,
                note=note,
                ttl_minutes=request.app.state.settings.approval_ttl_minutes,
            )
            await request.app.state.plans.save_approval(approval)
        except ApprovalError as exc:
            await audit.append(
                EventKind.APPROVAL_DENIED,
                caller.identity,
                {"plan_id": plan.id, "incident_id": incident_id, "reason": str(exc)[:400]},
                incident_id=incident_id,
                plan_hash=plan.plan_hash,
            )
            raise HTTPException(status.HTTP_403_FORBIDDEN, str(exc)) from exc
        except RepositoryError as exc:
            raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc

        await request.app.state.plans.set_plan_status(plan.id, PlanStatus.APPROVED)
        await audit.append(
            EventKind.APPROVAL_GRANTED,
            caller.identity,
            approval.audit_payload(),
            incident_id=incident_id,
            plan_hash=plan.plan_hash,
        )
        log.info(
            "plan_approved",
            plan_id=plan.id,
            approver=caller.identity,
            senior=caller.senior,
            expires_at=approval.expires_at.isoformat(),
        )
        return {
            "ok": True,
            "approval": _approval_view(approval),
            "plan_hash": plan.plan_hash,
            "note": (
                "This approval is single-use and expires at "
                f"{approval.expires_at.isoformat()}. Editing the plan changes its "
                "hash and voids it."
            ),
        }

    @app.post("/incidents/{incident_id}/plan/reject", tags=["approval"])
    async def reject_plan(
        request: Request,
        incident_id: str,
        caller: ApproveCaller,
        note: Annotated[str, Body(embed=True)] = "",
    ) -> dict[str, Any]:
        plan = await _plan_or_404(request, incident_id)
        try:
            rejection = new_approval(
                plan=plan,
                approver=caller.identity,
                decision=ApprovalDecision.REJECT,
                senior=caller.senior,
                note=note,
                ttl_minutes=request.app.state.settings.approval_ttl_minutes,
            )
            await request.app.state.plans.save_approval(rejection)
        except ApprovalError as exc:
            raise HTTPException(status.HTTP_403_FORBIDDEN, str(exc)) from exc
        await request.app.state.plans.set_plan_status(plan.id, PlanStatus.REJECTED)
        await request.app.state.audit.append(
            EventKind.PLAN_REJECTED_INVALID
            if plan.status is PlanStatus.INVALID
            else EventKind.APPROVAL_DENIED,
            caller.identity,
            {**rejection.audit_payload(), "rejected_by_analyst": True},
            incident_id=incident_id,
            plan_hash=plan.plan_hash,
        )
        log.info("plan_rejected", plan_id=plan.id, approver=caller.identity)
        return {"ok": True, "approval": _approval_view(rejection), "plan_status": "rejected"}

    @app.post("/incidents/{incident_id}/plan/execute", tags=["approval"])
    async def execute_plan(
        request: Request,
        incident_id: str,
        caller: ApproveCaller,
    ) -> dict[str, Any]:
        """Run the plan if it is approved. Refusal is a 403, not an error.

        The decision is the executor's. This handler supplies no permission of
        its own beyond the scope check, and cannot override a refusal.
        """
        plan = await _plan_or_404(request, incident_id)
        execution = await _executor(request).execute(plan, requested_by=caller.identity)
        payload = {
            "ok": not execution.refused,
            "execution": execution.model_dump(mode="json"),
            "simulated": True,
            "sandbox": list(request.app.state.sandbox.report()),
        }
        if execution.refused:
            raise HTTPException(
                status.HTTP_403_FORBIDDEN,
                {"detail": execution.refusal_reason, **payload},
            )
        return payload

    @app.get("/audit", tags=["audit"])
    async def audit_entries(
        request: Request,
        caller: ReadCaller,
        limit: Annotated[int, Query(ge=1, le=1000)] = 100,
        offset: Annotated[int, Query(ge=0)] = 0,
        incident_id: Annotated[str | None, Query()] = None,
    ) -> dict[str, Any]:
        audit: AuditLog = request.app.state.audit
        entries = await audit.entries(limit=limit, offset=offset, incident_id=incident_id)
        return {
            "count": await audit.count(),
            "returned": len(entries),
            "entries": [e.model_dump(mode="json") for e in entries],
        }

    @app.get("/audit/verify", tags=["audit"])
    async def audit_verify(
        request: Request,
        caller: ReadCaller,
    ) -> dict[str, Any]:
        """Walk the chain and report the first broken entry.

        Compares against the newest stored checkpoint, which also catches a
        truncated tail. A checkpoint held only in the same database is the
        weaker form of that control - see the CLI's ``checkpoint --out``.
        """
        audit: AuditLog = request.app.state.audit
        checkpoint = await audit.latest_checkpoint()
        result = await audit.verify(checkpoint=checkpoint)
        if not result.ok:
            await audit.append(
                EventKind.VERIFY_FAILED,
                API_ACTOR,
                {"reason": result.reason, "detail": result.detail[:400]},
            )
            log.error("audit_verify_failed", reason=result.reason, detail=result.detail)
        return {
            **result.as_dict(),
            "checkpoint": checkpoint.as_dict() if checkpoint else None,
            "entry_count": await audit.count(),
        }

    @app.post("/audit/checkpoint", tags=["audit"])
    async def audit_checkpoint(
        request: Request,
        caller: ApproveCaller,
        note: Annotated[str, Body(embed=True)] = "",
    ) -> dict[str, Any]:
        audit: AuditLog = request.app.state.audit
        try:
            checkpoint: Checkpoint = await audit.save_checkpoint(note or caller.identity)
        except ValueError as exc:
            raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
        await audit.append(
            EventKind.CHECKPOINT_EXPORTED,
            caller.identity,
            checkpoint.as_dict(),
        )
        return {
            "ok": True,
            "checkpoint": checkpoint.as_dict(),
            "fingerprint": checkpoint.fingerprint,
            "note": (
                "Keep a copy outside this database. A checkpoint stored only "
                "here cannot prove the tail was not cut."
            ),
        }

    @app.get("/metrics", tags=["ops"])
    async def metrics(
        request: Request,
        caller: ReadCaller,
    ) -> dict[str, Any]:
        """Counts an analyst would want on a dashboard.

        Refusals are first, not last: a response system whose approval gate
        never refuses anything is one worth looking at.
        """
        triage_repo: TriageRepository = request.app.state.triage
        audit: AuditLog = request.app.state.audit
        results = await triage_repo.list_results(limit=500)
        incidents = await request.app.state.incidents.list_incidents(limit=500)

        refusals = 0
        approvals = 0
        executions = 0
        for entry in await audit.entries(limit=1000):
            if entry.kind is EventKind.EXECUTION_REFUSED:
                refusals += 1
            elif entry.kind is EventKind.APPROVAL_GRANTED:
                approvals += 1
            elif entry.kind in (
                EventKind.EXECUTION_COMPLETED,
                EventKind.EXECUTION_FAILED,
            ):
                executions += 1

        by_decision: dict[str, int] = {}
        by_severity: dict[str, int] = {}
        for result in results:
            by_decision[result.decision.value] = by_decision.get(result.decision.value, 0) + 1
            by_severity[result.severity.value] = by_severity.get(result.severity.value, 0) + 1

        verification = await audit.verify(checkpoint=await audit.latest_checkpoint())
        return {
            "generated_at": datetime.now(tz=UTC).isoformat(),
            "incidents": len(incidents),
            "triaged": len(results),
            "by_decision": by_decision,
            "by_severity": by_severity,
            "triage_cost_usd": round(sum(r.cost_usd for r in results), 6),
            "triage_tokens": sum(r.prompt_tokens + r.completion_tokens for r in results),
            "needs_human": by_decision.get("needs_human", 0),
            "approvals_granted": approvals,
            "executions_refused": refusals,
            "executions_run": executions,
            "audit_entries": await audit.count(),
            "audit_intact": verification.ok,
            "sandbox": request.app.state.sandbox.state.snapshot(),
        }


app_factory = create_app


__all__ = ["API_ACTOR", "create_app"]
