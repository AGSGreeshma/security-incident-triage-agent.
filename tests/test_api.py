"""The console API, driven through the real routes.

Every test builds the actual app with in-memory repositories rather than
mocking the handlers, so the dependency wiring, the scope checks and the
executor call are all exercised.

The separation of credentials is the thing being tested hardest. "The approval
API requires a separate analyst credential" is easy to satisfy on paper with
one bearer token checked everywhere; these tests assert that the read token
genuinely cannot approve, and that the approval token cannot authorise a
protected asset.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient

from triage.api.app import create_app
from triage.api.security import Scope, identify
from triage.assess.models import Decision, TriageResult
from triage.assess.repository import InMemoryTriageRepository
from triage.audit.models import EventKind
from triage.audit.repository import InMemoryAuditLog
from triage.config import Settings
from triage.correlate.models import Incident
from triage.correlate.repository import InMemoryIncidentRepository
from triage.respond.capability import CapabilityIssuer
from triage.respond.executor import Executor
from triage.respond.models import Plan, PlannedAction, PlanStatus, plan_hash_for, plan_id_for
from triage.respond.repository import InMemoryPlanRepository
from triage.respond.sandbox import Sandbox
from triage.respond.tools import Reversibility, TargetKind, ToolName
from triage.schemas.alert import Severity

READ_TOKEN = "read-token-aaaa"
APPROVE_TOKEN = "approve-token-bbbb"
SENIOR_TOKEN = "senior-token-cccc"
SECRET = "an-api-test-signing-secret-long-enough"

INCIDENT_ID = "INC-api0001"
PROTECTED_INCIDENT_ID = "INC-api0002"


def settings_for(**overrides: object) -> Settings:
    base = {
        "database_url": "",
        "api_analyst_token": READ_TOKEN,
        "api_approval_token": APPROVE_TOKEN,
        "api_senior_token": SENIOR_TOKEN,
        "api_analyst_identity": "analyst:console@gamma.local",
        "api_senior_identity": "analyst:senior@gamma.local",
        "capability_secret": SECRET,
        "approval_ttl_minutes": 15,
    }
    base.update(overrides)
    return Settings(**base)  # type: ignore[arg-type]


def action(
    index: int = 0,
    tool: ToolName = ToolName.BLOCK_IP,
    target: str = "185.220.101.47",
    **extra: object,
) -> PlannedAction:
    arguments = {
        ToolName.BLOCK_IP: {"ip": target, "reason": "c2", "duration_minutes": 60},
        ToolName.ISOLATE_HOST: {"hostname": target, "reason": "dc", "allow_management": True},
    }[tool]
    kind = TargetKind.IP if tool is ToolName.BLOCK_IP else TargetKind.HOST
    return PlannedAction(
        index=index,
        tool=tool,
        arguments=arguments,
        target=target,
        target_kind=kind,
        rationale="stops the active channel",
        reversibility=Reversibility.REVERSIBLE,
        entity_key=f"{kind.value}:{target}",
        **extra,  # type: ignore[arg-type]
    )


def plan_for(incident_id: str, actions: list[PlannedAction]) -> Plan:
    digest = plan_hash_for(incident_id, actions)
    return Plan(
        id=plan_id_for(incident_id, digest),
        incident_id=incident_id,
        status=PlanStatus.PROPOSED,
        actions=actions,
        rationale="contain the command-and-control channel",
        created_at=datetime.now(tz=UTC),
    )


@pytest.fixture
async def wired():  # noqa: ANN201 - a bundle of the app and its stores
    incidents = InMemoryIncidentRepository()
    triage = InMemoryTriageRepository()
    plans = InMemoryPlanRepository()
    audit = InMemoryAuditLog()
    box = Sandbox()

    now = datetime.now(tz=UTC)
    for incident_id in (INCIDENT_ID, PROTECTED_INCIDENT_ID):
        await incidents.save(
            Incident(
                id=incident_id,
                seed_alert_id=f"{incident_id}-a1",
                alert_ids=[f"{incident_id}-a1"],
                first_seen=now,
                last_seen=now,
            )
        )
        await triage.save(
            TriageResult(
                incident_id=incident_id,
                decision=Decision.NEEDS_ACTION,
                severity=Severity.CRITICAL,
                confidence=0.95,
                model_confidence=0.95,
                rationale="active c2",
                input_digest=f"digest-{incident_id}",
            )
        )

    await plans.save_plan(plan_for(INCIDENT_ID, [action()]))
    await plans.save_plan(
        plan_for(
            PROTECTED_INCIDENT_ID,
            [
                action(
                    0,
                    ToolName.ISOLATE_HOST,
                    "dc-01",
                    needs_senior_approval=True,
                    protection={"protected": True, "reason": "domain_controller"},
                )
            ],
        )
    )

    app = create_app(
        settings_for(),
        incidents=incidents,
        triage=triage,
        plans=plans,
        audit=audit,
        executor=Executor(plans, audit, issuer=CapabilityIssuer(secret=SECRET), sandbox=box),
        sandbox=box,
    )
    with TestClient(app) as client:
        yield client, plans, audit, box


def auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


class TestAuthentication:
    def test_healthz_needs_no_token(self, wired) -> None:
        client, *_ = wired
        assert client.get("/healthz").status_code == 200

    def test_healthz_says_nothing_about_the_estate(self, wired) -> None:
        """An unauthenticated endpoint must not be a reconnaissance tool."""
        client, *_ = wired
        body = client.get("/healthz").json()
        assert set(body) <= {"ok", "service"}

    @pytest.mark.parametrize(
        "path", ["/incidents", f"/incidents/{INCIDENT_ID}", "/audit", "/audit/verify", "/metrics"]
    )
    def test_a_read_endpoint_requires_a_token(self, wired, path: str) -> None:
        client, *_ = wired
        assert client.get(path).status_code == 401

    def test_an_unrecognised_token_is_refused(self, wired) -> None:
        client, *_ = wired
        assert client.get("/incidents", headers=auth("wrong")).status_code == 401

    def test_the_refusal_does_not_say_which_token_was_expected(self, wired) -> None:
        client, *_ = wired
        body = client.get("/incidents", headers=auth("wrong")).json()
        detail = str(body.get("detail", ""))
        assert READ_TOKEN not in detail
        assert APPROVE_TOKEN not in detail

    def test_a_read_token_can_read(self, wired) -> None:
        client, *_ = wired
        assert client.get("/incidents", headers=auth(READ_TOKEN)).status_code == 200

    def test_an_api_with_no_token_configured_refuses_rather_than_opening(self) -> None:
        """Fail-closed. An unset credential disables the API; it does not
        publish it."""
        app = create_app(
            settings_for(api_analyst_token=""),
            incidents=InMemoryIncidentRepository(),
            triage=InMemoryTriageRepository(),
            plans=InMemoryPlanRepository(),
            audit=InMemoryAuditLog(),
        )
        with TestClient(app) as client:
            assert client.get("/incidents").status_code == 503
            assert client.get("/incidents", headers=auth("anything")).status_code == 503


class TestScopeSeparation:
    def test_the_read_token_cannot_approve(self, wired) -> None:
        """The heart of "a separate analyst credential"."""
        client, *_ = wired
        response = client.post(
            f"/incidents/{INCIDENT_ID}/plan/approve", headers=auth(READ_TOKEN), json={"note": ""}
        )
        assert response.status_code == 403
        assert "separate analyst credential" in response.json()["detail"]

    def test_the_read_token_cannot_reject(self, wired) -> None:
        client, *_ = wired
        response = client.post(
            f"/incidents/{INCIDENT_ID}/plan/reject", headers=auth(READ_TOKEN), json={"note": ""}
        )
        assert response.status_code == 403

    def test_the_read_token_cannot_execute(self, wired) -> None:
        client, _plans, _audit, box = wired
        response = client.post(
            f"/incidents/{INCIDENT_ID}/plan/execute", headers=auth(READ_TOKEN)
        )
        assert response.status_code == 403
        assert box.records == []

    def test_the_approval_token_can_read(self, wired) -> None:
        client, *_ = wired
        assert client.get("/incidents", headers=auth(APPROVE_TOKEN)).status_code == 200

    def test_the_approval_token_cannot_authorise_a_protected_asset(self, wired) -> None:
        client, *_ = wired
        response = client.post(
            f"/incidents/{PROTECTED_INCIDENT_ID}/plan/approve",
            headers=auth(APPROVE_TOKEN),
            json={"note": ""},
        )
        assert response.status_code == 403
        assert "senior approval" in response.json()["detail"]

    def test_the_senior_token_can(self, wired) -> None:
        client, *_ = wired
        response = client.post(
            f"/incidents/{PROTECTED_INCIDENT_ID}/plan/approve",
            headers=auth(SENIOR_TOKEN),
            json={"note": "confirmed with the platform team"},
        )
        assert response.status_code == 200
        assert response.json()["approval"]["senior"] is True

    def test_identify_maps_tokens_to_scopes(self) -> None:
        settings = settings_for()
        read = identify(settings, READ_TOKEN)
        approve = identify(settings, APPROVE_TOKEN)
        senior = identify(settings, SENIOR_TOKEN)

        assert read is not None and read.scopes == {Scope.READ}
        assert approve is not None and approve.scopes == {Scope.READ, Scope.APPROVE}
        assert senior is not None and senior.scopes == {Scope.READ, Scope.APPROVE, Scope.SENIOR}

    def test_an_unset_credential_never_matches(self) -> None:
        """An empty configured value must not be matched by an empty token."""
        settings = settings_for(api_senior_token="")
        assert identify(settings, "") is None

    def test_an_approving_identity_must_be_an_analyst(self) -> None:
        """A misconfigured identity is refused at the door.

        Otherwise it would reach ``new_approval`` and surface as a 500 at the
        moment an analyst tried to approve something.
        """
        settings = settings_for(api_analyst_identity="service:console")
        assert identify(settings, APPROVE_TOKEN) is None


class TestIncidents:
    def test_the_list_includes_triage_and_plan_status(self, wired) -> None:
        client, *_ = wired
        body = client.get("/incidents", headers=auth(READ_TOKEN)).json()
        row = next(r for r in body["incidents"] if r["id"] == INCIDENT_ID)
        assert row["severity"] == "critical"
        assert row["decision"] == "needs_action"
        assert row["plan_status"] == "proposed"
        assert len(row["plan_hash"]) == 64

    def test_the_detail_includes_the_plan_and_its_actions(self, wired) -> None:
        client, *_ = wired
        body = client.get(f"/incidents/{INCIDENT_ID}", headers=auth(READ_TOKEN)).json()
        assert body["triage"]["decision"] == "needs_action"
        assert body["plan"]["actions"][0]["tool"] == "block_ip"
        assert body["plan"]["actions"][0]["rationale"]

    def test_an_unknown_incident_is_a_404(self, wired) -> None:
        client, *_ = wired
        assert client.get("/incidents/INC-nope", headers=auth(READ_TOKEN)).status_code == 404

    def test_approving_an_incident_with_no_plan_is_a_404(self, wired) -> None:
        client, *_ = wired
        response = client.post(
            "/incidents/INC-nope/plan/approve", headers=auth(APPROVE_TOKEN), json={"note": ""}
        )
        assert response.status_code == 404
        assert "needs_action" in response.json()["detail"]


class TestApprovalThroughTheApi:
    def test_approve_then_execute(self, wired) -> None:
        client, _plans, audit, box = wired

        approved = client.post(
            f"/incidents/{INCIDENT_ID}/plan/approve",
            headers=auth(APPROVE_TOKEN),
            json={"note": "confirmed exfil"},
        )
        assert approved.status_code == 200
        assert approved.json()["approval"]["approver"] == "analyst:console@gamma.local"

        executed = client.post(
            f"/incidents/{INCIDENT_ID}/plan/execute", headers=auth(APPROVE_TOKEN)
        )
        assert executed.status_code == 200
        body = executed.json()
        assert body["execution"]["outcome"] == "completed"
        assert body["simulated"] is True
        assert box.state.blocked_ips == {"185.220.101.47"}

    def test_execute_without_approval_is_a_403_and_touches_nothing(self, wired) -> None:
        client, _plans, _audit, box = wired
        response = client.post(
            f"/incidents/{INCIDENT_ID}/plan/execute", headers=auth(APPROVE_TOKEN)
        )
        assert response.status_code == 403
        assert "no approval exists" in str(response.json()["detail"])
        assert box.records == []

    def test_a_replayed_execution_is_a_403(self, wired) -> None:
        client, _plans, _audit, box = wired
        client.post(
            f"/incidents/{INCIDENT_ID}/plan/approve",
            headers=auth(APPROVE_TOKEN),
            json={"note": ""},
        )
        first = client.post(
            f"/incidents/{INCIDENT_ID}/plan/execute", headers=auth(APPROVE_TOKEN)
        )
        assert first.status_code == 200
        after_first = len(box.records)

        second = client.post(
            f"/incidents/{INCIDENT_ID}/plan/execute", headers=auth(APPROVE_TOKEN)
        )

        assert second.status_code == 403
        assert len(box.records) == after_first

    def test_a_rejected_plan_cannot_be_executed(self, wired) -> None:
        client, _plans, _audit, box = wired
        rejected = client.post(
            f"/incidents/{INCIDENT_ID}/plan/reject",
            headers=auth(APPROVE_TOKEN),
            json={"note": "false positive, this is our own scanner"},
        )
        assert rejected.status_code == 200
        assert rejected.json()["plan_status"] == "rejected"

        response = client.post(
            f"/incidents/{INCIDENT_ID}/plan/execute", headers=auth(APPROVE_TOKEN)
        )
        assert response.status_code == 403
        assert box.records == []

    def test_the_client_cannot_supply_a_plan_hash(self, wired) -> None:
        """The hash comes from the stored plan, never the request body.

        A client that could name the hash could approve a plan it had never
        been shown.
        """
        client, plans, _audit, _box = wired
        response = client.post(
            f"/incidents/{INCIDENT_ID}/plan/approve",
            headers=auth(APPROVE_TOKEN),
            json={"note": "", "plan_hash": "f" * 64},
        )
        assert response.status_code == 200
        assert response.json()["plan_hash"] != "f" * 64

    def test_the_approval_response_states_the_expiry_and_single_use(self, wired) -> None:
        client, *_ = wired
        body = client.post(
            f"/incidents/{INCIDENT_ID}/plan/approve",
            headers=auth(APPROVE_TOKEN),
            json={"note": ""},
        ).json()
        assert "single-use" in body["note"]
        assert body["approval"]["expires_at"]

    def test_approving_twice_is_refused(self, wired) -> None:
        client, *_ = wired
        first = client.post(
            f"/incidents/{INCIDENT_ID}/plan/approve",
            headers=auth(APPROVE_TOKEN),
            json={"note": ""},
        )
        assert first.status_code == 200
        second = client.post(
            f"/incidents/{INCIDENT_ID}/plan/approve",
            headers=auth(SENIOR_TOKEN),
            json={"note": ""},
        )
        assert second.status_code == 409

    def test_execution_without_a_capability_secret_is_a_503(self) -> None:
        """No secret, no token, nothing executes - said plainly.

        Letting every execution refuse with "no approval" would be the right
        behaviour and the wrong message.
        """
        plans = InMemoryPlanRepository()
        app = create_app(
            settings_for(capability_secret=""),
            incidents=InMemoryIncidentRepository(),
            triage=InMemoryTriageRepository(),
            plans=plans,
            audit=InMemoryAuditLog(),
        )
        with TestClient(app) as client:
            import asyncio

            asyncio.get_event_loop_policy().new_event_loop().run_until_complete(
                plans.save_plan(plan_for(INCIDENT_ID, [action()]))
            )
            response = client.post(
                f"/incidents/{INCIDENT_ID}/plan/execute", headers=auth(APPROVE_TOKEN)
            )
            assert response.status_code == 503
            assert "CAPABILITY_SECRET" in response.json()["detail"]


class TestAudit:
    def test_entries_are_listed(self, wired) -> None:
        client, *_ = wired
        client.post(
            f"/incidents/{INCIDENT_ID}/plan/approve",
            headers=auth(APPROVE_TOKEN),
            json={"note": ""},
        )
        body = client.get("/audit", headers=auth(READ_TOKEN)).json()
        kinds = [e["kind"] for e in body["entries"]]
        assert "approval_granted" in kinds

    def test_entries_can_be_filtered_by_incident(self, wired) -> None:
        client, *_ = wired
        client.post(
            f"/incidents/{INCIDENT_ID}/plan/approve",
            headers=auth(APPROVE_TOKEN),
            json={"note": ""},
        )
        body = client.get(
            f"/audit?incident_id={INCIDENT_ID}", headers=auth(READ_TOKEN)
        ).json()
        assert all(e["incident_id"] == INCIDENT_ID for e in body["entries"])

    def test_verify_reports_an_intact_chain(self, wired) -> None:
        client, *_ = wired
        client.post(
            f"/incidents/{INCIDENT_ID}/plan/approve",
            headers=auth(APPROVE_TOKEN),
            json={"note": ""},
        )
        body = client.get("/audit/verify", headers=auth(READ_TOKEN)).json()
        assert body["ok"] is True

    async def test_verify_reports_a_tampered_chain(self, wired) -> None:
        client, _plans, audit, _box = wired
        client.post(
            f"/incidents/{INCIDENT_ID}/plan/approve",
            headers=auth(APPROVE_TOKEN),
            json={"note": ""},
        )
        audit._tamper_payload(1, {"approver": "analyst:someone-else@gamma.local"})

        body = client.get("/audit/verify", headers=auth(READ_TOKEN)).json()

        assert body["ok"] is False
        assert body["first_bad_seq"] == 1

    async def test_a_failed_verification_is_itself_audited(self, wired) -> None:
        """Someone has to notice that someone noticed."""
        client, _plans, audit, _box = wired
        await audit.append(EventKind.DRY_RUN, "service:executor", {"n": 1})
        audit._tamper_payload(1, {"n": 2})

        client.get("/audit/verify", headers=auth(READ_TOKEN))

        kinds = [e.kind for e in await audit.entries(limit=50)]
        assert EventKind.VERIFY_FAILED in kinds

    def test_a_checkpoint_needs_the_approval_scope(self, wired) -> None:
        client, *_ = wired
        response = client.post(
            "/audit/checkpoint", headers=auth(READ_TOKEN), json={"note": ""}
        )
        assert response.status_code == 403

    def test_a_checkpoint_is_exported_with_a_fingerprint(self, wired) -> None:
        client, *_ = wired
        client.post(
            f"/incidents/{INCIDENT_ID}/plan/approve",
            headers=auth(APPROVE_TOKEN),
            json={"note": ""},
        )
        body = client.post(
            "/audit/checkpoint", headers=auth(APPROVE_TOKEN), json={"note": "nightly"}
        ).json()
        assert len(body["checkpoint"]["head_hash"]) == 64
        assert body["fingerprint"]
        assert "outside this database" in body["note"]


class TestMetrics:
    def test_it_counts_what_an_analyst_would_want(self, wired) -> None:
        client, *_ = wired
        body = client.get("/metrics", headers=auth(READ_TOKEN)).json()
        assert body["incidents"] == 2
        assert body["triaged"] == 2
        assert body["by_decision"]["needs_action"] == 2
        assert body["audit_intact"] is True

    def test_it_counts_refusals(self, wired) -> None:
        """A gate that never refuses anything is one worth looking at."""
        client, *_ = wired
        client.post(f"/incidents/{INCIDENT_ID}/plan/execute", headers=auth(APPROVE_TOKEN))

        body = client.get("/metrics", headers=auth(READ_TOKEN)).json()

        assert body["executions_refused"] == 1
        assert body["executions_run"] == 0

    def test_it_reports_the_simulated_state(self, wired) -> None:
        client, *_ = wired
        body = client.get("/metrics", headers=auth(READ_TOKEN)).json()
        assert "blocked_ips" in body["sandbox"]


class TestCors:
    def test_the_console_origin_is_allowed(self, wired) -> None:
        client, *_ = wired
        response = client.options(
            "/incidents",
            headers={
                "Origin": "http://localhost:3001",
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "authorization",
            },
        )
        assert response.status_code == 200
        assert response.headers["access-control-allow-origin"] == "http://localhost:3001"

    def test_another_origin_is_not(self, wired) -> None:
        client, *_ = wired
        response = client.options(
            "/incidents",
            headers={
                "Origin": "https://evil.example",
                "Access-Control-Request-Method": "GET",
            },
        )
        assert response.headers.get("access-control-allow-origin") != "https://evil.example"
