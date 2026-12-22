"""The planning worker: plans appear without anyone running a CLI.

Two things are being checked. The first is that the loop does not spend money
it does not need to: an incident whose plan was already built against the
current verdict is skipped, and an incident triage declined to plan is never
planned however hard the caller pushes.

The second is that automating the proposal does not weaken anything. The
worker writes as a service identity, proposes dry runs only, and leaves the
sandbox untouched - so the approval gate is exactly where it was when a human
typed the plan command.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest

from triage.assess.models import Decision, TriageResult
from triage.assess.repository import InMemoryTriageRepository
from triage.audit.models import EventKind
from triage.audit.repository import InMemoryAuditLog
from triage.config import Settings
from triage.correlate.models import Incident, TimelineEvent
from triage.correlate.repository import InMemoryIncidentRepository
from triage.llm.fake import DeadLLM, ScriptedLLM
from triage.respond.models import PlanStatus, is_agent_actor, plan_hash_for
from triage.respond.repository import InMemoryPlanRepository
from triage.respond.sandbox import Sandbox
from triage.respond.worker import (
    PLANNER_ACTOR,
    PlanningService,
    needs_plan,
    run_worker,
)
from triage.schemas.alert import Alert, Severity
from triage.store.memory import InMemoryAlertStore

INCIDENT_IP = "185.220.101.47"
INCIDENT_HOST = "ws-fin-07"
DIGEST = "a1b2c3d4" * 8


def plan_json(*actions: dict) -> str:
    return json.dumps(
        {
            "rationale": "cut the channel, then contain the host",
            "actions": list(actions),
        }
    )


BLOCK = {
    "tool": "block_ip",
    "arguments": {"ip": INCIDENT_IP, "reason": "active c2", "duration_minutes": 60},
    "rationale": "stops the beacon reaching its controller",
}
ISOLATE = {
    "tool": "isolate_host",
    "arguments": {"hostname": INCIDENT_HOST, "reason": "beaconing", "allow_management": True},
    "rationale": "keeps the host reachable for forensics but off the network",
}


def alert_of(alert_id: str, **extra) -> Alert:
    return Alert(
        id=alert_id,
        ts=datetime.now(tz=UTC),
        source="edr",
        rule="c2 beacon",
        severity=Severity.CRITICAL,
        host=extra.pop("host", INCIDENT_HOST),
        dst_ip=extra.pop("dst_ip", INCIDENT_IP),
        **extra,
    )


def incident_of(incident_id: str, alerts: list[Alert]) -> Incident:
    now = datetime.now(tz=UTC)
    return Incident(
        id=incident_id,
        seed_alert_id=alerts[0].id,
        alert_ids=[a.id for a in alerts],
        first_seen=now,
        last_seen=now,
        timeline=[
            TimelineEvent(
                ordinal=i,
                alert_id=a.id,
                ts=a.ts,
                source=a.source,
                rule=a.rule,
                severity=a.severity,
                host=a.host,
                dst_ip=a.dst_ip,
            )
            for i, a in enumerate(alerts)
        ],
    )


def verdict_of(
    incident_id: str,
    decision: Decision = Decision.NEEDS_ACTION,
    *,
    digest: str = DIGEST,
) -> TriageResult:
    severity = Severity.CRITICAL if decision is not Decision.AUTO_CLOSE else Severity.LOW
    extra: dict[str, object] = {}
    if decision is Decision.AUTO_CLOSE:
        extra["reason"] = "a scheduled scanner, matched three times before"
    return TriageResult(
        incident_id=incident_id,
        decision=decision,
        severity=severity,
        confidence=0.9,
        model_confidence=0.9,
        rationale="three hosts beaconed to one address",
        input_digest=digest,
        created_at=datetime.now(tz=UTC),
        **extra,  # type: ignore[arg-type]
    )


@pytest.fixture
def settings() -> Settings:
    return Settings(  # type: ignore[arg-type]
        database_url="",
        capability_secret="a-worker-test-signing-secret-long-enough",
        triage_model="triage-primary",
    )


@pytest.fixture
async def world(settings):  # noqa: ANN201 - a bundle of stores and the service
    incidents = InMemoryIncidentRepository()
    triage = InMemoryTriageRepository()
    plans = InMemoryPlanRepository()
    audit = InMemoryAuditLog()
    box = Sandbox()
    store = InMemoryAlertStore()

    alerts = [alert_of("w-a1"), alert_of("w-a2")]
    await store.index_alerts(alerts)
    incident = incident_of("INC-worker01", alerts)
    await incidents.save(incident)
    await triage.save(verdict_of("INC-worker01"))

    def service_with(*responses: str | BaseException) -> PlanningService:
        return PlanningService(
            incidents=incidents,
            triage=triage,
            plans=plans,
            audit=audit,
            client=ScriptedLLM(list(responses)),
            settings=settings,
            alerts=store,
            sandbox=box,
        )

    return {
        "incidents": incidents,
        "triage": triage,
        "plans": plans,
        "audit": audit,
        "sandbox": box,
        "store": store,
        "incident": incident,
        "service_with": service_with,
    }


class TestNeedsPlan:
    def test_an_unplanned_needs_action_incident_needs_one(self) -> None:
        wanted, why = needs_plan(verdict_of("INC-a"), None)
        assert wanted and why == ""

    def test_an_auto_closed_incident_does_not(self) -> None:
        wanted, why = needs_plan(verdict_of("INC-a", Decision.AUTO_CLOSE), None)
        assert not wanted
        assert "nothing to contain" in why

    def test_a_needs_human_incident_does_not(self) -> None:
        """The system could not judge it. Proposing containment for something
        it does not understand would be worse than saying nothing."""
        wanted, why = needs_plan(verdict_of("INC-a", Decision.NEEDS_HUMAN), None)
        assert not wanted
        assert "analyst decides" in why

    async def test_an_already_planned_incident_does_not(self, world) -> None:
        service = world["service_with"](plan_json(BLOCK))
        first = await service.plan_incident(world["incident"])
        assert first.planned
        wanted, why = needs_plan(verdict_of("INC-worker01"), first.plan)
        assert not wanted
        assert "already planned" in why

    async def test_a_plan_built_against_an_older_verdict_is_superseded(self, world) -> None:
        """New alerts mean a new verdict and a new plan. The old plan is not
        edited - an approval is bound to a plan hash, so a superseded plan
        cannot be executed by accident."""
        service = world["service_with"](plan_json(BLOCK))
        first = await service.plan_incident(world["incident"])
        wanted, _ = needs_plan(verdict_of("INC-worker01", digest="f" * 64), first.plan)
        assert wanted

    async def test_a_rejected_plan_is_history_and_may_be_replaced(self, world) -> None:
        service = world["service_with"](plan_json(BLOCK))
        first = await service.plan_incident(world["incident"])
        assert first.plan is not None
        rejected = first.plan.model_copy(update={"status": PlanStatus.REJECTED})
        wanted, _ = needs_plan(verdict_of("INC-worker01"), rejected)
        assert wanted

    async def test_an_invalid_plan_is_not_retried_in_a_loop(self, world) -> None:
        """A plan the validator refused stays refused until the verdict
        changes. Re-planning it every thirty seconds would bill for the same
        refusal all day."""
        service = world["service_with"](plan_json(BLOCK))
        first = await service.plan_incident(world["incident"])
        assert first.plan is not None
        invalid = first.plan.model_copy(
            update={"status": PlanStatus.INVALID, "invalid_reason": "off-incident target"}
        )
        wanted, why = needs_plan(verdict_of("INC-worker01"), invalid)
        assert not wanted
        assert "already planned" in why


class TestPlanIncident:
    async def test_a_plan_is_proposed_and_stored(self, world) -> None:
        service = world["service_with"](plan_json(BLOCK, ISOLATE))
        outcome = await service.plan_incident(world["incident"])
        assert outcome.planned
        assert outcome.plan is not None
        assert len(outcome.plan.actions) == 2
        stored = await world["plans"].latest_plan("INC-worker01")
        assert stored is not None
        assert stored.plan_hash == outcome.plan.plan_hash

    async def test_the_plan_is_dry_run_before_anyone_sees_it(self, world) -> None:
        service = world["service_with"](plan_json(BLOCK, ISOLATE))
        outcome = await service.plan_incident(world["incident"])
        assert outcome.plan is not None
        assert len(outcome.plan.dry_run) == 2
        assert all(not r.executed for r in outcome.plan.dry_run)

    async def test_the_sandbox_is_untouched(self, world) -> None:
        """Automating the proposal changes nothing about execution. Nothing
        ran, so nothing was recorded against the simulated estate."""
        service = world["service_with"](plan_json(BLOCK, ISOLATE))
        outcome = await service.plan_incident(world["incident"])
        assert outcome.plan is not None
        box = world["sandbox"]
        assert box.actions_for(outcome.plan.plan_hash) == []
        assert not box.was_touched(INCIDENT_IP)
        assert not box.was_touched(INCIDENT_HOST)
        assert box.state.snapshot() == {
            "blocked_ips": [],
            "isolated_hosts": [],
            "disabled_users": [],
            "revoked_sessions": {},
        }

    async def test_the_proposal_is_audited(self, world) -> None:
        service = world["service_with"](plan_json(BLOCK))
        outcome = await service.plan_incident(world["incident"])
        assert outcome.plan is not None
        kinds = [e.kind for e in await world["audit"].entries(incident_id="INC-worker01")]
        assert EventKind.PLAN_PROPOSED in kinds

    async def test_the_author_is_a_service_identity(self, world) -> None:
        service = world["service_with"](plan_json(BLOCK))
        await service.plan_incident(world["incident"])
        entries = await world["audit"].entries(incident_id="INC-worker01")
        proposals = [e for e in entries if e.kind is EventKind.PLAN_PROPOSED]
        assert proposals
        assert proposals[0].actor == PLANNER_ACTOR
        assert is_agent_actor(proposals[0].actor), "the planner must never approve"

    async def test_an_untriaged_incident_is_skipped_with_a_reason(self, world) -> None:
        alerts = [alert_of("w-b1")]
        incident = incident_of("INC-worker02", alerts)
        await world["incidents"].save(incident)
        service = world["service_with"](plan_json(BLOCK))
        outcome = await service.plan_incident(incident)
        assert not outcome.planned
        assert "not triaged yet" in outcome.skipped

    async def test_an_auto_closed_incident_is_skipped(self, world) -> None:
        alerts = [alert_of("w-c1")]
        incident = incident_of("INC-worker03", alerts)
        await world["incidents"].save(incident)
        await world["triage"].save(verdict_of("INC-worker03", Decision.AUTO_CLOSE))
        service = world["service_with"](plan_json(BLOCK))
        outcome = await service.plan_incident(incident)
        assert not outcome.planned
        assert "nothing to contain" in outcome.skipped

    async def test_force_does_not_override_the_decision_not_to_plan(self, world) -> None:
        """``force`` re-plans an already-planned incident. It does not make
        containment available for one triage auto-closed."""
        alerts = [alert_of("w-d1")]
        incident = incident_of("INC-worker04", alerts)
        await world["incidents"].save(incident)
        await world["triage"].save(verdict_of("INC-worker04", Decision.AUTO_CLOSE))
        service = world["service_with"](plan_json(BLOCK))
        outcome = await service.plan_incident(incident, force=True)
        assert not outcome.planned
        assert "nothing to contain" in outcome.skipped

    async def test_a_second_call_returns_the_same_plan_without_calling_the_model(
        self, world
    ) -> None:
        service = world["service_with"](plan_json(BLOCK))
        first = await service.plan_incident(world["incident"])
        calls_after_first = len(service.client.calls)
        second = await service.plan_incident(world["incident"])
        assert not second.planned
        assert second.plan is not None
        assert first.plan is not None
        assert second.plan.plan_hash == first.plan.plan_hash
        assert len(service.client.calls) == calls_after_first, "the gateway was called again"

    async def test_force_proposes_again(self, world) -> None:
        service = world["service_with"](plan_json(BLOCK))
        await service.plan_incident(world["incident"])
        before = len(service.client.calls)
        again = await service.plan_incident(world["incident"], force=True)
        assert again.planned
        assert len(service.client.calls) > before

    async def test_a_dead_gateway_is_reported_not_raised(self, world, settings) -> None:
        service = PlanningService(
            incidents=world["incidents"],
            triage=world["triage"],
            plans=world["plans"],
            audit=world["audit"],
            client=DeadLLM(),
            settings=settings,
            alerts=world["store"],
            sandbox=world["sandbox"],
        )
        outcome = await service.plan_incident(world["incident"])
        # propose_plan turns a gateway failure into an invalid plan rather
        # than an exception, so the loop records it and moves on.
        assert outcome.plan is None or outcome.plan.status is PlanStatus.INVALID
        assert not outcome.planned or outcome.plan is not None

    async def test_the_plan_hash_matches_the_actions(self, world) -> None:
        service = world["service_with"](plan_json(BLOCK))
        outcome = await service.plan_incident(world["incident"])
        assert outcome.plan is not None
        assert outcome.plan.plan_hash == plan_hash_for("INC-worker01", outcome.plan.actions)


class TestAlertLookup:
    async def test_alerts_come_from_the_store(self, world) -> None:
        service = world["service_with"](plan_json(BLOCK))
        found = await service.alerts_for(world["incident"])
        assert {a.id for a in found} == {"w-a1", "w-a2"}

    async def test_a_missing_alert_is_skipped_not_fatal(self, world) -> None:
        service = world["service_with"](plan_json(BLOCK))
        incident = world["incident"].model_copy(
            update={"alert_ids": [*world["incident"].alert_ids, "w-gone"]}
        )
        found = await service.alerts_for(incident)
        assert {a.id for a in found} == {"w-a1", "w-a2"}

    async def test_an_unreachable_store_leaves_the_allow_list_to_the_incident(
        self, world, settings
    ) -> None:
        """No alerts is not no allow-list: the planner falls back to the
        incident's own stored entities, which are still not model-supplied."""

        class Broken(InMemoryAlertStore):
            async def get(self, alert_id: str):  # type: ignore[override]
                raise RuntimeError("opensearch is down")

        service = PlanningService(
            incidents=world["incidents"],
            triage=world["triage"],
            plans=world["plans"],
            audit=world["audit"],
            client=ScriptedLLM([plan_json(BLOCK)]),
            settings=settings,
            alerts=Broken(),
            sandbox=world["sandbox"],
        )
        assert await service.alerts_for(world["incident"]) == []


class TestTheSweep:
    async def test_it_plans_what_needs_planning(self, world) -> None:
        service = world["service_with"](plan_json(BLOCK))
        sweep = await service.plan_pending()
        assert sweep.planned == 1
        assert "planned=1" in sweep.summary_line()

    async def test_a_second_pass_does_nothing(self, world) -> None:
        service = world["service_with"](plan_json(BLOCK))
        await service.plan_pending()
        second = await service.plan_pending()
        assert second.planned == 0
        assert second.outcomes == []

    async def test_the_batch_cap_limits_the_spend(self, world) -> None:
        """A correlation run that produced fifty needs_action incidents should
        wake someone up, not quietly bill for fifty planning calls."""
        for n in range(4):
            alerts = [alert_of(f"w-e{n}")]
            incident = incident_of(f"INC-batch{n:02d}", alerts)
            await world["incidents"].save(incident)
            await world["triage"].save(verdict_of(f"INC-batch{n:02d}"))
        service = world["service_with"](plan_json(BLOCK))
        sweep = await service.plan_pending(limit=2)
        assert sweep.planned == 2

    async def test_run_worker_once_returns_the_sweep(self, world) -> None:
        service = world["service_with"](plan_json(BLOCK))
        sweep = await run_worker(service, once=True)
        assert sweep.planned == 1

    async def test_run_worker_once_is_idempotent(self, world) -> None:
        service = world["service_with"](plan_json(BLOCK))
        await run_worker(service, once=True)
        assert (await run_worker(service, once=True)).planned == 0
