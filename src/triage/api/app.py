"""The analyst console API.

    GET  /healthz                     no auth; liveness only
    GET  /incidents                   list, with triage and plan status
    GET  /incidents/{id}              detail: timeline, triage, plan, dry run
    GET  /incidents/{id}/evidence      every citation, resolved to what it cites
    GET  /alerts/{id}                  one alert, typed fields only
    POST /incidents/{id}/plan          propose containment, if it needs it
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

It does not hand the console an alert's ``raw`` field. ``raw`` is the original
source event: the most untrusted data in the system, kept out of prompts since
milestone 1, and there is no reason to ship it to a browser either. The alert
endpoint returns the normalized, typed fields. The console renders even those
as plain text.

Every state-changing call is audited, including the ones that are refused.
"""

from __future__ import annotations

from collections.abc import Mapping
from contextlib import asynccontextmanager
from typing import Annotated, Any

from fastapi import Body, FastAPI, HTTPException, Query, Request, status
from fastapi.middleware.cors import CORSMiddleware

from triage.api.metrics import build_metrics, latest_eval
from triage.api.security import ApproveCaller, ReadCaller, cors_origins
from triage.assess.repository import TriageRepository, triage_repository_for
from triage.audit.models import Checkpoint, EventKind
from triage.audit.repository import AuditLog, audit_log_for
from triage.config import Settings, get_settings
from triage.correlate.models import Incident
from triage.correlate.repository import IncidentRepository, repository_for
from triage.intel.models import parse_raw_ref
from triage.intel.service import IntelService
from triage.llm.gateway import gateway_from_settings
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
from triage.respond.worker import PlanningService
from triage.schemas.alert import Alert
from triage.store.base import AlertStore, HourBucket
from triage.store.opensearch import OpenSearchAlertStore
from triage.tracing import Tracer

log = get_logger(__name__)

API_ACTOR = "service:api"


@asynccontextmanager
async def lifespan(app: FastAPI):  # noqa: ANN201 - FastAPI lifespan
    settings: Settings = app.state.settings
    app.state.incidents = app.state.incidents or repository_for(settings.database_url)
    app.state.triage = app.state.triage or triage_repository_for(settings.database_url)
    app.state.plans = app.state.plans or plan_repository_for(settings.database_url)
    app.state.audit = app.state.audit or audit_log_for(settings.database_url)
    if app.state.alerts is None:
        app.state.alerts = OpenSearchAlertStore(
            settings.opensearch_url, settings.opensearch_alerts_index
        )
    if app.state.intel is None:
        # Read-only here: the console resolves citations against what
        # enrichment already cached. It never triggers a fresh lookup, so an
        # analyst clicking a citation cannot spend an API quota.
        try:
            app.state.intel = IntelService.from_settings(settings)
        except Exception as exc:  # noqa: BLE001 - citations degrade, the API does not
            log.warning(
                "intel_unavailable",
                error=f"{type(exc).__name__}: {exc}",
            )
    yield
    for name in ("incidents", "triage", "plans", "audit", "alerts", "intel", "planner"):
        repo = getattr(app.state, name, None)
        close = getattr(repo, "close", None) if repo is not None else None
        if close is not None:
            await close()


def create_app(
    settings: Settings | None = None,
    *,
    incidents: IncidentRepository | None = None,
    triage: TriageRepository | None = None,
    plans: PlanRepository | None = None,
    audit: AuditLog | None = None,
    executor: Executor | None = None,
    sandbox: Sandbox | None = None,
    alerts: AlertStore | None = None,
    intel: IntelService | None = None,
    planner: PlanningService | None = None,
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
    app.state.alerts = alerts
    app.state.intel = intel
    app.state.planner = planner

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


def _planner(request: Request) -> PlanningService:
    """The planning service, built on first use.

    Planning calls the gateway, so this is the one place in the API that
    spends money. It proposes and dry-runs only: no capability token is minted
    here and nothing it writes can execute without an analyst approval bound
    to the plan's hash.
    """
    existing = request.app.state.planner
    if existing is not None:
        return existing
    settings: Settings = request.app.state.settings
    built = PlanningService(
        incidents=request.app.state.incidents,
        triage=request.app.state.triage,
        plans=request.app.state.plans,
        audit=request.app.state.audit,
        client=gateway_from_settings(settings),
        settings=settings,
        alerts=request.app.state.alerts,
        sandbox=request.app.state.sandbox,
        tracer=Tracer.from_settings(settings),
    )
    request.app.state.planner = built
    return built


#: Worst first. An untriaged incident sorts below every triaged one: it has no
#: severity yet, and guessing one here would be the console inventing a
#: judgement the system has not made.
_SEVERITY_ORDER = ("info", "low", "medium", "high", "critical")


def _severity_rank(severity: str | None) -> int:
    if severity is None:
        return -1
    try:
        return _SEVERITY_ORDER.index(severity)
    except ValueError:  # pragma: no cover - an unknown severity sorts last
        return -1


def _alert_view(doc: Mapping[str, Any]) -> dict[str, Any]:
    """One alert for the console: typed fields, no ``raw``.

    Parsed through ``Alert`` rather than passed along: a document that no
    longer fits the contract is a 502 here, not a surprise in a browser.
    """
    alert = Alert.model_validate(dict(doc))
    return {
        "id": alert.id,
        "ts": alert.ts.isoformat(),
        "source": alert.source,
        "rule": alert.rule,
        "rule_id": alert.rule_id,
        "severity": alert.severity.value,
        "message": alert.message,
        "host": alert.host,
        "user": alert.user,
        "src_ip": alert.src_ip,
        "dst_ip": alert.dst_ip,
        "domain": alert.domain,
        "hashes": alert.hashes,
        "mitre_techniques": alert.mitre_techniques,
        "untrusted": True,
    }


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
                    # The queue shows an "enrichment incomplete" badge: a
                    # verdict reached with a source down is still a verdict,
                    # and an analyst should know which kind they are reading.
                    "enrichment_complete": verdict.enrichment_complete if verdict else None,
                    "failed_sources": verdict.failed_sources if verdict else [],
                    "techniques": [t.technique_id for t in incident.techniques],
                }
            )
        # Worst first, then most recent first.
        rows.sort(key=lambda row: (_severity_rank(row["severity"]), row["last_seen"]), reverse=True)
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
        # Scoped to the incident, not to the current plan: an approval bound
        # to a plan that has since been superseded is exactly what the console
        # needs to show, and it would be invisible from the plan alone.
        approvals = await request.app.state.plans.approvals_for_incident(incident_id)
        executions = (
            await request.app.state.plans.executions_for(plan.id) if plan else []
        )
        return {
            "incident": {
                "id": incident.id,
                "alert_ids": list(incident.alert_ids),
                "first_seen": incident.first_seen.isoformat(),
                "last_seen": incident.last_seen.isoformat(),
                "status": incident.status.value,
                "max_severity": incident.max_severity.value,
                "merged_ids": list(incident.merged_ids),
                "entities": list(incident.entities),
                # The entities the correlator declined to link through, with
                # the reason. Without these an under-connected incident looks
                # the same as a quiet one.
                "ignored_entities": [e.model_dump(mode="json") for e in incident.ignored_entities],
                "techniques": [t.model_dump(mode="json") for t in incident.techniques],
                "timeline": [e.model_dump(mode="json") for e in incident.timeline],
            },
            "triage": verdict.model_dump(mode="json") if verdict else None,
            "plan": _plan_view(plan),
            "approvals": [_approval_view(a) for a in approvals],
            "executions": [e.model_dump(mode="json") for e in executions],
        }

    @app.get("/alerts/{alert_id}", tags=["incidents"])
    async def get_alert(
        request: Request,
        alert_id: str,
        caller: ReadCaller,
    ) -> dict[str, Any]:
        """One alert, so a timeline row and a citation can link to it.

        ``raw`` is not returned. It is the original source event and the most
        untrusted thing the system holds; the normalized fields say everything
        a triage decision was based on.
        """
        store: AlertStore | None = request.app.state.alerts
        if store is None:
            raise HTTPException(
                status.HTTP_503_SERVICE_UNAVAILABLE,
                "no alert store is configured, so alerts cannot be shown",
            )
        try:
            doc = await store.get(alert_id)
        except Exception as exc:  # noqa: BLE001 - the store is a dependency
            log.error("alert_lookup_failed", alert_id=alert_id, error=str(exc))
            raise HTTPException(
                status.HTTP_502_BAD_GATEWAY,
                f"the alert store could not be reached: {type(exc).__name__}",
            ) from exc
        if not doc:
            raise HTTPException(status.HTTP_404_NOT_FOUND, f"no such alert: {alert_id}")
        try:
            return {"alert": _alert_view(doc)}
        except Exception as exc:  # noqa: BLE001 - a stored doc off-contract
            raise HTTPException(
                status.HTTP_502_BAD_GATEWAY,
                f"alert {alert_id} is stored in a shape this version rejects: {exc}",
            ) from exc

    @app.get("/incidents/{incident_id}/evidence", tags=["incidents"])
    async def incident_evidence(
        request: Request,
        incident_id: str,
        caller: ReadCaller,
    ) -> dict[str, Any]:
        """Every citation on the verdict, resolved to what it cites.

        An alert citation resolves to the alert. An enrichment citation
        resolves to the typed record the intel service cached under that exact
        handle - and says so plainly when it cannot, which happens once the
        cache entry has aged out. A citation that resolves to nothing is shown
        as unresolved rather than dropped: the verdict did cite it.
        """
        await _incident_or_404(request, incident_id)
        verdict = await request.app.state.triage.latest_for(incident_id)
        if verdict is None:
            raise HTTPException(
                status.HTTP_404_NOT_FOUND,
                f"incident {incident_id} has not been triaged, so it has no evidence",
            )

        store: AlertStore | None = request.app.state.alerts
        intel: IntelService | None = request.app.state.intel
        resolved: list[dict[str, Any]] = []
        for ref in verdict.evidence:
            row: dict[str, Any] = {
                "kind": ref.kind.value,
                "ref": ref.ref,
                "note": ref.note,
                "resolved": False,
                "alert": None,
                "enrichment": None,
                "unresolved_reason": "",
            }
            if ref.kind.value == "alert":
                doc = None
                if store is not None:
                    try:
                        doc = await store.get(ref.ref)
                    except Exception as exc:  # noqa: BLE001 - degrade, do not fail
                        row["unresolved_reason"] = (
                            f"the alert store could not be reached: {type(exc).__name__}"
                        )
                if doc:
                    try:
                        row["alert"] = _alert_view(doc)
                        row["resolved"] = True
                    except Exception as exc:  # noqa: BLE001
                        row["unresolved_reason"] = f"the stored alert is off-contract: {exc}"
                elif not row["unresolved_reason"]:
                    row["unresolved_reason"] = (
                        "this alert is no longer in the alert store"
                        if store is not None
                        else "no alert store is configured"
                    )
            else:
                handle = parse_raw_ref(ref.ref)
                row["handle"] = handle
                if handle is None:
                    row["unresolved_reason"] = "not a citation handle this system issues"
                elif intel is None:
                    row["unresolved_reason"] = "no intel service is configured"
                else:
                    record = await intel.resolve_record(ref.ref)
                    if record is None:
                        row["unresolved_reason"] = (
                            "the cached enrichment behind this citation has expired. "
                            "The citation's digest is still recorded in the verdict."
                        )
                    else:
                        row["enrichment"] = record.model_dump(mode="json")
                        row["resolved"] = True
            resolved.append(row)

        return {
            "incident_id": incident_id,
            "input_digest": verdict.input_digest,
            "confidence": verdict.confidence,
            "model_confidence": verdict.model_confidence,
            "confidence_penalty": verdict.confidence_penalty,
            "enrichment_complete": verdict.enrichment_complete,
            "failed_sources": verdict.failed_sources,
            "count": len(resolved),
            "unresolved": sum(1 for r in resolved if not r["resolved"]),
            "evidence": resolved,
        }

    @app.post("/incidents/{incident_id}/plan", tags=["plan"])
    async def propose_containment(
        request: Request,
        incident_id: str,
        caller: ReadCaller,
        force: Annotated[bool, Query()] = False,
    ) -> dict[str, Any]:
        """Propose containment for this incident, if it needs it.

        Idempotent by default: an incident that already has a plan built
        against the current verdict gets that plan back, not a second one and
        not a second gateway bill. ``force=true`` re-plans an already-planned
        incident; it cannot make a plan for one triage declined to plan.

        Read scope, not approve scope. A proposal is a dry run with no
        authority: approving it needs a separate analyst credential, which is
        the credential the console does not hold until an analyst types it.
        """
        incident = await _incident_or_404(request, incident_id)
        outcome = await _planner(request).plan_incident(incident, force=force)
        if outcome.error:
            raise HTTPException(
                status.HTTP_502_BAD_GATEWAY,
                {
                    "detail": f"planning failed: {outcome.error}",
                    "incident_id": incident_id,
                    "needs_human": True,
                },
            )
        return {
            "planned": outcome.planned,
            "skipped": outcome.skipped or None,
            "plan": _plan_view(outcome.plan),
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
        """The dashboard's numbers, computed from stored records.

        Nothing here is a constant. Where a figure cannot be computed - no
        alert store reachable, no eval saved - the payload says so instead of
        showing a zero that reads like a measurement.
        """
        settings: Settings = request.app.state.settings
        triage_repo: TriageRepository = request.app.state.triage
        audit: AuditLog = request.app.state.audit
        results = await triage_repo.list_results(limit=500)
        incidents = await request.app.state.incidents.list_incidents(limit=500)

        severity_counts: dict[str, int] = {}
        for result in results:
            key = result.severity.value
            severity_counts[key] = severity_counts.get(key, 0) + 1

        buckets: list[HourBucket] | None = None
        unavailable: str | None = None
        store: AlertStore | None = request.app.state.alerts
        if store is None:
            unavailable = "no alert store is configured on this API"
        else:
            try:
                buckets = list(await store.hourly_counts())
            except Exception as exc:  # noqa: BLE001 - a dashboard must not 500
                unavailable = f"the alert store did not answer: {type(exc).__name__}"
                log.warning("metrics_alert_buckets_failed", error=str(exc))

        verification = await audit.verify(checkpoint=await audit.latest_checkpoint())
        return build_metrics(
            results=results,
            incident_count=len(incidents),
            severity_counts=severity_counts,
            buckets=buckets,
            buckets_unavailable=unavailable,
            audit_entries=await audit.entries(limit=1000),
            audit_count=await audit.count(),
            audit_intact=verification.ok,
            sandbox=request.app.state.sandbox.state.snapshot(),
            evaluation=latest_eval(settings.eval_report_dir),
            tracing={
                # The host only. Langfuse keys are secrets and never leave
                # the server, let alone reach a browser.
                "configured": bool(
                    settings.langfuse_public_key and settings.langfuse_secret_key
                ),
                # The browser-reachable URL, not the one the API dials.
                "host": settings.langfuse_public_url or settings.langfuse_host or None,
            },
        )


app_factory = create_app


__all__ = ["API_ACTOR", "create_app"]
