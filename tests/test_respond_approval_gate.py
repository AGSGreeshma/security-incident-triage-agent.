"""The approval gate must not be bypassable.

This is the most important test module in the repository. Every other control
degrades gracefully - a worse verdict, a missing enrichment source, a lower
confidence - but this one either holds or the system can take an action on a
real estate that nobody authorised.

Two assertions run on every refusal case, and the second is the one that
matters:

1. the execution reports ``refused``, and
2. **the sandbox recorded nothing new**.

The first checks what the executor says. The second checks what actually
happened, and would catch a refusal that returned the right value after
already acting. A test that only asserted the outcome would pass against an
executor that ran the tools and then said no.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from triage.audit.models import EventKind
from triage.audit.repository import InMemoryAuditLog
from triage.respond.capability import CapabilityError, CapabilityIssuer, CapabilityToken
from triage.respond.executor import EXECUTOR_ACTOR, ExecutionRefused, Executor
from triage.respond.models import (
    EXPIRY_SWEEPER,
    Approval,
    ApprovalDecision,
    ApprovalError,
    Plan,
    PlannedAction,
    PlanStatus,
    is_agent_actor,
    new_approval,
    plan_hash_for,
    plan_id_for,
)
from triage.respond.repository import InMemoryPlanRepository, RepositoryError
from triage.respond.sandbox import Sandbox
from triage.respond.tools import Reversibility, TargetKind, ToolName, run

SECRET = "a-test-signing-secret-of-sufficient-length"
ANALYST = "analyst:sam@gamma.local"
SENIOR = "analyst:chief@gamma.local"


def action(
    index: int = 0,
    tool: ToolName = ToolName.BLOCK_IP,
    target: str = "185.220.101.47",
    **extra: object,
) -> PlannedAction:
    arguments: dict[str, object] = {
        ToolName.BLOCK_IP: {"ip": target, "reason": "c2", "duration_minutes": 60},
        ToolName.ISOLATE_HOST: {"hostname": target, "reason": "malware", "allow_management": True},
        ToolName.DISABLE_USER: {"username": target, "reason": "compromised"},
        ToolName.REVOKE_SESSIONS: {"username": target, "reason": "token theft"},
    }[tool]
    kind = {
        ToolName.BLOCK_IP: TargetKind.IP,
        ToolName.ISOLATE_HOST: TargetKind.HOST,
        ToolName.DISABLE_USER: TargetKind.USER,
        ToolName.REVOKE_SESSIONS: TargetKind.USER,
    }[tool]
    return PlannedAction(
        index=index,
        tool=tool,
        arguments=arguments,
        target=target,
        target_kind=kind,
        rationale="stop the active channel",
        reversibility=Reversibility.REVERSIBLE,
        entity_key=f"{kind.value}:{target}",
        **extra,  # type: ignore[arg-type]
    )


def make_plan(
    incident_id: str = "INC-gate",
    actions: list[PlannedAction] | None = None,
    status: PlanStatus = PlanStatus.PROPOSED,
    **extra: object,
) -> Plan:
    resolved = actions if actions is not None else [action()]
    digest = plan_hash_for(incident_id, resolved)
    return Plan(
        id=plan_id_for(incident_id, digest),
        incident_id=incident_id,
        status=status,
        actions=resolved,
        rationale="contain the command-and-control channel",
        created_at=datetime.now(tz=UTC),
        **extra,  # type: ignore[arg-type]
    )


@pytest.fixture
def gate() -> tuple[InMemoryPlanRepository, InMemoryAuditLog, Sandbox, Executor]:
    repo = InMemoryPlanRepository()
    audit = InMemoryAuditLog()
    box = Sandbox()
    executor = Executor(repo, audit, issuer=CapabilityIssuer(secret=SECRET), sandbox=box)
    return repo, audit, box, executor


def approve(plan: Plan, **kwargs: object) -> Approval:
    kwargs.setdefault("approver", ANALYST)
    kwargs.setdefault("decision", ApprovalDecision.APPROVE)
    return new_approval(plan=plan, **kwargs)  # type: ignore[arg-type]


class TestTheGateHolds:
    """Each case: refused, and the sandbox untouched."""

    async def test_no_approval_at_all(self, gate) -> None:
        repo, _audit, box, executor = gate
        plan = make_plan()
        await repo.save_plan(plan)

        execution = await executor.execute(plan)

        assert execution.refused
        assert "no approval exists" in execution.refusal_reason
        assert box.records == []
        assert box.state.blocked_ips == set()

    async def test_an_approval_for_a_different_plan(self, gate) -> None:
        repo, _audit, box, executor = gate
        plan = make_plan()
        other = make_plan("INC-other", [action(target="10.4.2.17")])
        await repo.save_plan(plan)
        await repo.save_approval(approve(other))

        execution = await executor.execute(plan)

        assert execution.refused
        assert box.records == []

    async def test_a_plan_modified_after_it_was_approved(self, gate) -> None:
        """The case the hash binding exists for.

        The plan keeps its id - an analyst looking at the console sees the
        same plan - and changes its hash, so the approval no longer matches.
        """
        repo, _audit, box, executor = gate
        plan = make_plan(actions=[action(0), action(1, ToolName.DISABLE_USER, "j.rivera")])
        await repo.save_plan(plan)
        await repo.save_approval(approve(plan))

        # An extra action appended after approval: the attack this prevents.
        edited = plan.model_copy(
            update={
                "actions": [
                    *plan.actions,
                    action(2, ToolName.ISOLATE_HOST, "dc-01"),
                ]
            }
        )
        assert edited.id == plan.id, "the id is unchanged, which is the point"
        assert edited.plan_hash != plan.plan_hash

        execution = await executor.execute(edited)

        assert execution.refused
        assert "changed after it was approved" in execution.refusal_reason
        assert box.records == []

    async def test_a_plan_with_an_action_removed_after_approval(self, gate) -> None:
        """Shrinking a plan voids its approval too.

        Less obvious than appending, and just as necessary: an analyst who
        approved "block the IP and disable the account" did not approve
        "block the IP", which leaves the account live.
        """
        repo, _audit, box, executor = gate
        plan = make_plan(actions=[action(0), action(1, ToolName.DISABLE_USER, "j.rivera")])
        await repo.save_plan(plan)
        await repo.save_approval(approve(plan))

        trimmed = plan.model_copy(update={"actions": plan.actions[:1]})
        execution = await executor.execute(trimmed)

        assert execution.refused
        assert box.records == []

    async def test_an_argument_changed_after_approval(self, gate) -> None:
        """Same tool, same target, different effect.

        A 60-minute block and a 7-day block are not the same action, and the
        hash covers the arguments so that the approval cannot be carried from
        one to the other.
        """
        repo, _audit, box, executor = gate
        plan = make_plan()
        await repo.save_plan(plan)
        await repo.save_approval(approve(plan))

        widened = plan.model_copy(
            update={
                "actions": [
                    plan.actions[0].model_copy(
                        update={
                            "arguments": {
                                **plan.actions[0].arguments,
                                "duration_minutes": 10080,
                            }
                        }
                    )
                ]
            }
        )
        execution = await executor.execute(widened)

        assert execution.refused
        assert box.records == []

    async def test_an_expired_approval(self, gate) -> None:
        repo, _audit, box, executor = gate
        plan = make_plan()
        await repo.save_plan(plan)
        long_ago = datetime.now(tz=UTC) - timedelta(hours=2)
        await repo.save_approval(approve(plan, now=long_ago, ttl_minutes=15))

        execution = await executor.execute(plan)

        assert execution.refused
        assert "expired" in execution.refusal_reason
        assert box.records == []

    async def test_an_approval_that_expires_one_second_ago(self, gate) -> None:
        """The boundary. ``>=`` not ``>``: an approval expires at its expiry."""
        repo, _audit, box, executor = gate
        plan = make_plan()
        await repo.save_plan(plan)
        granted = datetime.now(tz=UTC) - timedelta(minutes=15, seconds=1)
        await repo.save_approval(approve(plan, now=granted, ttl_minutes=15))

        execution = await executor.execute(plan)

        assert execution.refused
        assert box.records == []

    async def test_a_replayed_approval_is_single_use(self, gate) -> None:
        repo, _audit, box, executor = gate
        plan = make_plan()
        await repo.save_plan(plan)
        await repo.save_approval(approve(plan))

        first = await executor.execute(plan)
        assert not first.refused, first.refusal_reason
        recorded_after_first = len(box.records)

        second = await executor.execute(plan)

        assert second.refused
        assert "single-use" in second.refusal_reason
        assert len(box.records) == recorded_after_first, "the replay acted again"

    async def test_a_rejected_plan(self, gate) -> None:
        repo, _audit, box, executor = gate
        plan = make_plan()
        await repo.save_plan(plan)
        await repo.save_approval(approve(plan, decision=ApprovalDecision.REJECT))

        execution = await executor.execute(plan)

        assert execution.refused
        assert "reject" in execution.refusal_reason
        assert box.records == []

    async def test_a_plan_the_validator_refused(self, gate) -> None:
        repo, _audit, box, executor = gate
        plan = make_plan(status=PlanStatus.INVALID, invalid_reason="target not on the incident")
        await repo.save_plan(plan)
        # Even with an approval: an invalid plan does not become valid by
        # being approved, and an analyst cannot approve their way past the
        # validator.
        await repo.save_approval(approve(plan))

        execution = await executor.execute(plan)

        assert execution.refused
        assert "plan validator" in execution.refusal_reason
        assert box.records == []

    async def test_an_empty_plan_runs_nothing(self, gate) -> None:
        repo, _audit, box, executor = gate
        plan = make_plan(actions=[])
        await repo.save_plan(plan)
        await repo.save_approval(approve(plan))

        execution = await executor.execute(plan)

        assert execution.refused
        assert box.records == []

    async def test_an_ordinary_credential_on_a_protected_asset(self, gate) -> None:
        repo, _audit, box, executor = gate
        plan = make_plan(
            actions=[
                action(
                    0,
                    ToolName.ISOLATE_HOST,
                    "dc-01",
                    needs_senior_approval=True,
                    protection={"protected": True, "reason": "domain_controller"},
                )
            ]
        )
        await repo.save_plan(plan)
        await repo.save_approval(approve(plan, senior=False))

        execution = await executor.execute(plan)

        assert execution.refused
        assert "senior approval" in execution.refusal_reason
        assert box.records == []

    async def test_a_senior_credential_on_a_protected_asset_is_allowed(self, gate) -> None:
        """The flag requires a stronger credential; it is not a hard block.

        The brief says protected assets are blocked "unless flagged 'needs
        senior approval'", so a senior approval is the route through - and
        there has to be one, or the control would just mean "never", and a
        real incident on a domain controller would have no answer.
        """
        repo, _audit, box, executor = gate
        plan = make_plan(
            actions=[
                action(
                    0,
                    ToolName.ISOLATE_HOST,
                    "dc-01",
                    needs_senior_approval=True,
                    protection={"protected": True, "reason": "domain_controller"},
                )
            ]
        )
        await repo.save_plan(plan)
        await repo.save_approval(approve(plan, approver=SENIOR, senior=True))

        execution = await executor.execute(plan)

        assert not execution.refused, execution.refusal_reason
        assert box.state.isolated_hosts == {"dc-01"}


class TestOnlyAnAnalystApproves:
    @pytest.mark.parametrize(
        "identity",
        [
            "service:executor",
            "service:api",
            "agent:planner",
            "agent:triage",
            "system",
            EXECUTOR_ACTOR,
        ],
    )
    def test_a_service_identity_can_never_approve(self, identity: str) -> None:
        with pytest.raises(ApprovalError, match="service identity"):
            approve(make_plan(), approver=identity)

    @pytest.mark.parametrize("identity", ["sam", "sam@gamma.local", "SOC", "", "   "])
    def test_a_non_analyst_identity_is_refused(self, identity: str) -> None:
        with pytest.raises(ApprovalError):
            approve(make_plan(), approver=identity)

    def test_the_model_validator_refuses_too(self) -> None:
        """Belt and braces: not only the factory function.

        An approval constructed directly - loaded from a row, say, or built by
        a future code path that forgot the factory - is refused by the model
        itself.
        """
        now = datetime.now(tz=UTC)
        with pytest.raises(ValueError, match="service identity"):
            Approval(
                id="APR-x",
                plan_hash="a" * 64,
                plan_id="PLAN-x",
                incident_id="INC-x",
                decision=ApprovalDecision.APPROVE,
                approver="agent:planner",
                granted_at=now,
                expires_at=now + timedelta(minutes=15),
            )

    @pytest.mark.parametrize(
        ("identity", "expected"),
        [
            ("agent:planner", True),
            ("service:executor", True),
            ("system", True),
            ("SYSTEM", True),
            ("analyst:sam@gamma.local", False),
            ("sam", False),
        ],
    )
    def test_is_agent_actor(self, identity: str, expected: bool) -> None:
        assert is_agent_actor(identity) is expected

    def test_an_analyst_identity_is_accepted(self) -> None:
        approval = approve(make_plan(), approver=ANALYST)
        assert approval.approver == ANALYST
        assert approval.approved


class TestCallingAToolDirectly:
    """Without a capability token, a tool describes and does not act."""

    def test_no_token_and_no_issuer_is_a_dry_run(self) -> None:
        box = Sandbox()
        result = run(
            ToolName.BLOCK_IP, {"ip": "185.220.101.47", "reason": "direct call"}, sandbox=box
        )

        assert result.executed is False
        assert result.dry_run is True
        assert result.ok
        assert box.records == []

    def test_an_issuer_without_a_token_is_a_dry_run(self) -> None:
        """Holding the secret is not enough; a token has to be presented."""
        box = Sandbox()
        result = run(
            ToolName.BLOCK_IP,
            {"ip": "185.220.101.47", "reason": "x"},
            issuer=CapabilityIssuer(secret=SECRET),
            plan_hash="0" * 64,
            sandbox=box,
        )
        assert result.executed is False
        assert box.records == []

    def test_a_token_without_an_issuer_is_a_dry_run(self) -> None:
        """A token alone proves nothing: something has to verify the signature."""
        box = Sandbox()
        token = CapabilityIssuer(secret=SECRET).mint(
            plan_hash="0" * 64,
            action_index=0,
            tool="block_ip",
            arguments={"ip": "185.220.101.47", "reason": "x", "duration_minutes": 60},
            approval_id="APR-x",
        )
        result = run(
            ToolName.BLOCK_IP,
            {"ip": "185.220.101.47", "reason": "x"},
            token=token,
            plan_hash="0" * 64,
            sandbox=box,
        )
        assert result.executed is False
        assert box.records == []

    def test_a_token_signed_with_another_secret_is_refused(self) -> None:
        box = Sandbox()
        forged = CapabilityIssuer(secret="not-the-real-secret-at-all").mint(
            plan_hash="0" * 64,
            action_index=0,
            tool="block_ip",
            arguments={"ip": "185.220.101.47", "reason": "x", "duration_minutes": 60},
            approval_id="APR-forged",
        )
        result = run(
            ToolName.BLOCK_IP,
            {"ip": "185.220.101.47", "reason": "x"},
            token=forged,
            issuer=CapabilityIssuer(secret=SECRET),
            plan_hash="0" * 64,
            sandbox=box,
        )
        assert result.executed is False
        assert result.error and "signature" in result.error
        assert box.records == []

    def test_a_tampered_token_payload_is_refused(self) -> None:
        """Changing the target after signing does not change the signature."""
        box = Sandbox()
        issuer = CapabilityIssuer(secret=SECRET)
        token = issuer.mint(
            plan_hash="0" * 64,
            action_index=0,
            tool="block_ip",
            arguments={"ip": "185.220.101.47", "reason": "x", "duration_minutes": 60},
            approval_id="APR-x",
        )
        swapped = CapabilityToken(
            plan_hash=token.plan_hash,
            action_index=token.action_index,
            action_digest=token.action_digest,
            approval_id=token.approval_id,
            expires_at=token.expires_at,
            nonce=token.nonce,
            signature=token.signature,
        )
        result = run(
            ToolName.BLOCK_IP,
            {"ip": "10.4.2.17", "reason": "x"},  # a different target
            token=swapped,
            issuer=issuer,
            plan_hash="0" * 64,
            sandbox=box,
        )
        assert result.executed is False
        assert box.records == []

    def test_a_token_for_another_action_index_is_refused(self) -> None:
        box = Sandbox()
        issuer = CapabilityIssuer(secret=SECRET)
        token = issuer.mint(
            plan_hash="0" * 64,
            action_index=0,
            tool="block_ip",
            arguments={"ip": "185.220.101.47", "reason": "x", "duration_minutes": 60},
            approval_id="APR-x",
        )
        result = run(
            ToolName.BLOCK_IP,
            {"ip": "185.220.101.47", "reason": "x"},
            token=token,
            issuer=issuer,
            plan_hash="0" * 64,
            action_index=1,
            sandbox=box,
        )
        assert result.executed is False
        assert box.records == []

    def test_an_expired_token_is_refused(self) -> None:
        box = Sandbox()
        issuer = CapabilityIssuer(secret=SECRET)
        token = issuer.mint(
            plan_hash="0" * 64,
            action_index=0,
            tool="block_ip",
            arguments={"ip": "185.220.101.47", "reason": "x", "duration_minutes": 60},
            approval_id="APR-x",
            ttl_seconds=-1,
        )
        assert token.expired
        result = run(
            ToolName.BLOCK_IP,
            {"ip": "185.220.101.47", "reason": "x"},
            token=token,
            issuer=issuer,
            plan_hash="0" * 64,
            sandbox=box,
        )
        assert result.executed is False
        assert box.records == []

    def test_an_issuer_cannot_be_built_without_a_secret(self) -> None:
        """Fails closed: no secret, no issuer, therefore no execution."""
        with pytest.raises((CapabilityError, ValueError)):
            CapabilityIssuer(secret="")

    def test_a_token_does_not_render_its_signature(self) -> None:
        token = CapabilityIssuer(secret=SECRET).mint(
            plan_hash="0" * 64,
            action_index=0,
            tool="block_ip",
            arguments={"ip": "185.220.101.47", "reason": "x", "duration_minutes": 60},
            approval_id="APR-x",
        )
        rendered = str(token.redacted())
        assert token.signature not in rendered


class TestTheHappyPath:
    async def test_approve_then_execute(self, gate) -> None:
        repo, audit, box, executor = gate
        plan = make_plan(actions=[action(0), action(1, ToolName.DISABLE_USER, "j.rivera")])
        await repo.save_plan(plan)

        dry = await executor.dry_run(plan)
        assert all(r.dry_run for r in dry)
        assert box.records == [], "a dry run must not touch the sandbox"

        await repo.save_approval(approve(plan))
        execution = await executor.execute(plan, requested_by=ANALYST)

        assert not execution.refused, execution.refusal_reason
        assert execution.executed_count == 2
        assert box.state.blocked_ips == {"185.220.101.47"}
        assert box.state.disabled_users == {"j.rivera"}
        assert (await audit.verify()).ok

    async def test_the_approval_is_marked_consumed(self, gate) -> None:
        repo, _audit, _box, executor = gate
        plan = make_plan()
        await repo.save_plan(plan)
        approval = approve(plan)
        await repo.save_approval(approval)

        await executor.execute(plan)

        spent = await repo.get_approval(approval.id)
        assert spent is not None
        assert spent.consumed
        assert spent.consumed_by == EXECUTOR_ACTOR

    async def test_execute_or_raise_raises_on_refusal(self, gate) -> None:
        repo, _audit, box, executor = gate
        plan = make_plan()
        await repo.save_plan(plan)

        with pytest.raises(ExecutionRefused) as caught:
            await executor.execute_or_raise(plan)

        assert caught.value.execution.refused
        assert box.records == []


class TestEveryOutcomeIsAudited:
    async def test_a_refusal_is_recorded(self, gate) -> None:
        """"Nothing happened" is a fact worth being able to prove."""
        repo, audit, _box, executor = gate
        plan = make_plan()
        await repo.save_plan(plan)

        await executor.execute(plan)

        kinds = [e.kind for e in await audit.entries(limit=50)]
        assert EventKind.EXECUTION_REFUSED in kinds
        assert (await audit.verify()).ok

    async def test_a_refusal_is_stored_as_an_execution(self, gate) -> None:
        repo, _audit, _box, executor = gate
        plan = make_plan()
        await repo.save_plan(plan)

        await executor.execute(plan)

        stored = await repo.executions_for(plan.id)
        assert len(stored) == 1
        assert stored[0].refused
        assert stored[0].approval_id is None
        assert stored[0].results == []

    async def test_the_full_cycle_leaves_an_ordered_trail(self, gate) -> None:
        repo, audit, _box, executor = gate
        plan = make_plan()
        await repo.save_plan(plan)
        await executor.dry_run(plan)
        await repo.save_approval(approve(plan))
        await executor.execute(plan)

        kinds = [e.kind for e in await audit.entries(limit=50)]
        assert kinds == [
            EventKind.GENESIS,
            EventKind.DRY_RUN,
            EventKind.EXECUTION_STARTED,
            EventKind.EXECUTION_COMPLETED,
        ]

    async def test_no_audit_payload_carries_the_capability_secret(self, gate) -> None:
        repo, audit, _box, executor = gate
        plan = make_plan()
        await repo.save_plan(plan)
        await repo.save_approval(approve(plan))
        await executor.execute(plan)

        blob = " ".join(str(e.payload) for e in await audit.entries(limit=50))
        assert SECRET not in blob


class TestTheRepositoryEnforcesSingleUse:
    async def test_two_live_approvals_for_one_plan_are_refused(self) -> None:
        """Mirrors the partial UNIQUE index in migration 0004.

        Without this, an attacker who can call the approval endpoint twice
        could stack approvals and the single-use rule would only cost them one
        extra request.
        """
        repo = InMemoryPlanRepository()
        plan = make_plan()
        await repo.save_plan(plan)
        await repo.save_approval(approve(plan))

        with pytest.raises(RepositoryError, match="single-use"):
            await repo.save_approval(approve(plan, approver=SENIOR))

    async def test_a_rejection_does_not_block_a_later_approval(self) -> None:
        """A rejection is not a live approval, so it does not occupy the slot."""
        repo = InMemoryPlanRepository()
        plan = make_plan()
        await repo.save_plan(plan)
        await repo.save_approval(approve(plan, decision=ApprovalDecision.REJECT))
        await repo.save_approval(approve(plan))  # must not raise

    async def test_consuming_frees_the_slot(self) -> None:
        repo = InMemoryPlanRepository()
        plan = make_plan()
        await repo.save_plan(plan)
        await repo.save_approval(approve(plan))
        spent, reason = await repo.consume_approval(plan.plan_hash, by=EXECUTOR_ACTOR)
        assert spent is not None and reason == "valid"

        await repo.save_approval(approve(plan, approver=SENIOR))  # must not raise

    async def test_an_expired_approval_does_not_block_re_approval(self) -> None:
        """Otherwise a plan whose approval timed out could never run.

        The UNIQUE index is on "unconsumed approvals for this hash" and an
        index predicate cannot see the clock, so an expired approval has to be
        swept into the consumed state when a new one is granted.
        """
        repo = InMemoryPlanRepository()
        plan = make_plan()
        await repo.save_plan(plan)
        stale = approve(plan, now=datetime.now(tz=UTC) - timedelta(hours=1), ttl_minutes=15)
        await repo.save_approval(stale)

        await repo.save_approval(approve(plan))  # must not raise

        retired = await repo.get_approval(stale.id)
        assert retired is not None
        assert retired.consumed_by == EXPIRY_SWEEPER

    async def test_a_swept_approval_still_reads_as_expired(self) -> None:
        """Sweeping must not turn "expired" into "already used" in the message.

        An analyst told their approval was "already used" would reasonably go
        looking for who used it.
        """
        repo = InMemoryPlanRepository()
        plan = make_plan()
        await repo.save_plan(plan)
        stale = approve(plan, now=datetime.now(tz=UTC) - timedelta(hours=1), ttl_minutes=15)
        await repo.save_approval(stale)
        await repo.save_approval(approve(plan))

        retired = await repo.get_approval(stale.id)
        assert retired is not None
        usable, reason = retired.usable_for(plan.plan_hash)
        assert not usable
        assert "expired" in reason
        assert "already used" not in reason

    async def test_consume_reports_why_it_refused(self) -> None:
        repo = InMemoryPlanRepository()
        plan = make_plan()
        await repo.save_plan(plan)

        spent, reason = await repo.consume_approval(plan.plan_hash, by=EXECUTOR_ACTOR)

        assert spent is None
        assert "no approval exists" in reason

    async def test_a_newer_approval_is_preferred_over_an_expired_one(self) -> None:
        """An analyst who re-approves after an expiry means the new one."""
        repo = InMemoryPlanRepository()
        plan = make_plan()
        await repo.save_plan(plan)
        stale = approve(plan, now=datetime.now(tz=UTC) - timedelta(hours=1), ttl_minutes=15)
        await repo.save_approval(stale)
        fresh = approve(plan)
        await repo.save_approval(fresh)

        spent, reason = await repo.consume_approval(plan.plan_hash, by=EXECUTOR_ACTOR)

        assert reason == "valid"
        assert spent is not None and spent.id == fresh.id


class TestUsableFor:
    """The predicate on its own, including its written reasons."""

    def test_a_valid_approval(self) -> None:
        plan = make_plan()
        usable, reason = approve(plan).usable_for(plan.plan_hash)
        assert usable and reason == "valid"

    def test_the_reason_names_both_hashes(self) -> None:
        """An analyst reading a refusal should not have to go and compare."""
        plan = make_plan()
        approval = approve(plan)
        usable, reason = approval.usable_for("b" * 64)
        assert not usable
        assert approval.plan_hash[:16] in reason
        assert "b" * 16 in reason

    def test_senior_is_required_when_asked_for(self) -> None:
        plan = make_plan()
        usable, reason = approve(plan, senior=False).usable_for(
            plan.plan_hash, needs_senior=True
        )
        assert not usable
        assert "senior" in reason

    def test_an_approval_cannot_expire_before_it_is_granted(self) -> None:
        with pytest.raises(ApprovalError):
            approve(make_plan(), ttl_minutes=0)
