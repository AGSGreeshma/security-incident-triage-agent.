"""The controls that only exist in the database.

Three of milestone 5's requirements cannot be tested against an in-memory
double, because the double would be asserting its own rules:

* ``REVOKE`` plus the trigger that blocks UPDATE, DELETE and TRUNCATE. The
  revoke alone does not bind the table's owner, and this schema's tables are
  owned by the role the app connects as, so the trigger is the real control -
  which means it has to be exercised against a real Postgres.
* Concurrent appends keeping one chain. The in-memory log serialises on an
  asyncio lock, which proves nothing about two processes.
* The partial UNIQUE index that makes an approval single-use.

These skip when the compose stack is not up. A skipped test is honest; a test
that quietly checked something weaker would not be.

They run against ``triage_test``, not ``triage``. The audit log is append-only
by design, so entries a test writes to the real database can never be removed,
and a few hundred ``INC-pgtest`` rows make the real chain unreadable. Override
with ``TRIAGE_TEST_DATABASE_URL`` if your Postgres is elsewhere.
"""

from __future__ import annotations

import asyncio
import os
import uuid
from datetime import UTC, datetime, timedelta

import pytest

from triage.audit.models import EventKind
from triage.audit.repository import PostgresAuditLog
from triage.config import get_settings
from triage.db.pool import connect
from triage.respond.models import (
    ApprovalDecision,
    Plan,
    PlannedAction,
    PlanStatus,
    new_approval,
    plan_hash_for,
    plan_id_for,
)
from triage.respond.repository import PostgresPlanRepository
from triage.respond.tools import Reversibility, TargetKind, ToolName

pytestmark = pytest.mark.postgres

ANALYST = "analyst:sam@gamma.local"


async def _reachable(url: str) -> bool:
    try:
        async with connect(url) as conn, conn.cursor() as cur:
            await cur.execute("SELECT 1")
            await cur.fetchone()
    except Exception:  # noqa: BLE001 - any failure means "not available"
        return False
    return True


def _test_database_url() -> str:
    """The main DSN with the database swapped for ``triage_test``."""
    override = os.environ.get("TRIAGE_TEST_DATABASE_URL")
    if override:
        return override
    url = get_settings().database_url
    if not url:
        return ""
    head, _, _tail = url.rpartition("/")
    return f"{head}/triage_test" if head else ""


@pytest.fixture(scope="module")
def database_url() -> str:
    url = _test_database_url()
    if not url:
        pytest.skip("no DATABASE_URL configured")
    loop = asyncio.new_event_loop()
    try:
        if not loop.run_until_complete(_reachable(url)):
            pytest.skip(
                "triage_test is not reachable. Start the stack with "
                "docker compose up -d postgres; the database is created by "
                "docker/postgres/init-databases.sh on a fresh volume, or by "
                "hand with: CREATE DATABASE triage_test;"
            )
        # The tests need the schema, and this database is theirs to migrate.
        loop.run_until_complete(_migrate(url))
    finally:
        loop.close()
    return url


async def _migrate(url: str) -> None:
    from triage.db.migrate import migrate

    async with connect(url) as conn:
        await migrate(conn)


@pytest.fixture
async def conn(database_url: str):  # noqa: ANN201
    async with connect(database_url) as connection:
        yield connection


def unique_incident() -> str:
    return f"INC-pgtest{uuid.uuid4().hex[:8]}"


class TestAppendOnlyIsEnforcedByTheDatabase:
    """Not by the application. An application control stops an application."""

    async def test_update_is_blocked(self, conn, database_url: str) -> None:
        log = PostgresAuditLog(database_url)
        try:
            entry = await log.append(
                EventKind.DRY_RUN, "service:executor", {"n": 1}, incident_id=unique_incident()
            )
        finally:
            await log.close()

        with pytest.raises(Exception, match="append-only"):
            async with conn.cursor() as cur:
                await cur.execute(
                    "UPDATE audit_log SET actor = 'attacker' WHERE seq = %s", (entry.seq,)
                )

    async def test_delete_is_blocked(self, conn, database_url: str) -> None:
        log = PostgresAuditLog(database_url)
        try:
            entry = await log.append(
                EventKind.DRY_RUN, "service:executor", {"n": 2}, incident_id=unique_incident()
            )
        finally:
            await log.close()

        with pytest.raises(Exception, match="append-only"):
            async with conn.cursor() as cur:
                await cur.execute("DELETE FROM audit_log WHERE seq = %s", (entry.seq,))

    async def test_truncate_is_blocked(self, conn) -> None:
        with pytest.raises(Exception, match="append-only"):
            async with conn.cursor() as cur:
                await cur.execute("TRUNCATE audit_log")

    async def test_the_error_says_what_to_do_instead(self, conn, database_url: str) -> None:
        """A refusal that does not say what to do gets worked around."""
        log = PostgresAuditLog(database_url)
        try:
            entry = await log.append(
                EventKind.DRY_RUN, "service:executor", {"n": 3}, incident_id=unique_incident()
            )
        finally:
            await log.close()

        with pytest.raises(Exception) as caught:  # noqa: PT011 - psycopg error type
            async with conn.cursor() as cur:
                await cur.execute(
                    "UPDATE audit_log SET actor = 'x' WHERE seq = %s", (entry.seq,)
                )
        assert "appended as new entries" in str(caught.value)

    async def test_a_forked_chain_is_impossible(self, conn, database_url: str) -> None:
        """UNIQUE (prev_hash): two entries cannot claim the same parent."""
        log = PostgresAuditLog(database_url)
        try:
            head = await log.append(
                EventKind.DRY_RUN, "service:executor", {"n": 4}, incident_id=unique_incident()
            )
            previous = head.prev_hash
        finally:
            await log.close()

        with pytest.raises(Exception, match="(?i)unique|duplicate"):
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    INSERT INTO audit_log
                        (seq, ts, kind, actor, payload, payload_hash, prev_hash, hash)
                    VALUES (%s, now(), 'dry_run', 'attacker', '{}'::jsonb, %s, %s, %s)
                    """,
                    (10_000_000, "a" * 64, previous, "b" * 64),
                )


class TestConcurrentAppends:
    async def test_many_writers_keep_one_valid_chain(self, database_url: str) -> None:
        """Each writer gets its own connection, so this is a real race.

        The advisory lock serialises read-head-then-append; without it two
        writers read the same head and the chain forks.
        """
        incident = unique_incident()
        logs = [PostgresAuditLog(database_url) for _ in range(8)]
        try:
            await asyncio.gather(
                *(
                    log.append(
                        EventKind.DRY_RUN,
                        "service:executor",
                        {"writer": index},
                        incident_id=incident,
                    )
                    for index, log in enumerate(logs)
                )
            )
        finally:
            await asyncio.gather(*(log.close() for log in logs))

        checker = PostgresAuditLog(database_url)
        try:
            result = await checker.verify()
            mine = await checker.entries(limit=100, incident_id=incident)
        finally:
            await checker.close()

        assert result.ok, result.detail
        assert len(mine) == 8
        assert len({e.seq for e in mine}) == 8, "no two appends took the same sequence number"
        assert len({e.prev_hash for e in mine}) == 8, "no two appends took the same parent"


class TestTheSingleUseIndex:
    def _plan(self, incident_id: str) -> Plan:
        actions = [
            PlannedAction(
                index=0,
                tool=ToolName.BLOCK_IP,
                arguments={"ip": "185.220.101.47", "reason": "c2", "duration_minutes": 60},
                target="185.220.101.47",
                target_kind=TargetKind.IP,
                rationale="stops the active channel",
                reversibility=Reversibility.REVERSIBLE,
                entity_key="ip:185.220.101.47",
            )
        ]
        digest = plan_hash_for(incident_id, actions)
        return Plan(
            id=plan_id_for(incident_id, digest),
            incident_id=incident_id,
            status=PlanStatus.PROPOSED,
            actions=actions,
            rationale="contain the c2 channel",
            created_at=datetime.now(tz=UTC),
        )

    async def test_two_live_approvals_for_one_plan_are_refused(self, database_url: str) -> None:
        repo = PostgresPlanRepository(database_url)
        try:
            plan = self._plan(unique_incident())
            await repo.save_plan(plan)
            await repo.save_approval(
                new_approval(plan=plan, approver=ANALYST, decision=ApprovalDecision.APPROVE)
            )

            with pytest.raises(Exception, match="(?i)unique|duplicate"):
                await repo.save_approval(
                    new_approval(
                        plan=plan,
                        approver="analyst:other@gamma.local",
                        decision=ApprovalDecision.APPROVE,
                    )
                )
        finally:
            await repo.close()

    async def test_an_expired_approval_is_swept_so_re_approval_works(
        self, database_url: str
    ) -> None:
        repo = PostgresPlanRepository(database_url)
        try:
            plan = self._plan(unique_incident())
            await repo.save_plan(plan)
            stale = new_approval(
                plan=plan,
                approver=ANALYST,
                decision=ApprovalDecision.APPROVE,
                now=datetime.now(tz=UTC) - timedelta(hours=2),
                ttl_minutes=15,
            )
            await repo.save_approval(stale)

            # Must not raise: the expired row is retired first.
            await repo.save_approval(
                new_approval(plan=plan, approver=ANALYST, decision=ApprovalDecision.APPROVE)
            )

            retired = await repo.get_approval(stale.id)
            assert retired is not None and retired.consumed
        finally:
            await repo.close()

    async def test_consume_is_atomic_under_concurrency(self, database_url: str) -> None:
        """Two executors racing one approval: exactly one wins.

        This is the single-use rule under the only conditions that can break
        it. The advisory lock plus the conditional UPDATE ... RETURNING are
        what make the spend atomic.
        """
        incident = unique_incident()
        plan = self._plan(incident)
        setup = PostgresPlanRepository(database_url)
        try:
            await setup.save_plan(plan)
            await setup.save_approval(
                new_approval(plan=plan, approver=ANALYST, decision=ApprovalDecision.APPROVE)
            )
        finally:
            await setup.close()

        racers = [PostgresPlanRepository(database_url) for _ in range(4)]
        try:
            outcomes = await asyncio.gather(
                *(
                    repo.consume_approval(plan.plan_hash, by=f"service:executor-{i}")
                    for i, repo in enumerate(racers)
                )
            )
        finally:
            await asyncio.gather(*(repo.close() for repo in racers))

        won = [approval for approval, _reason in outcomes if approval is not None]
        assert len(won) == 1, f"{len(won)} executors spent the same approval"

    async def test_a_rejection_does_not_occupy_the_slot(self, database_url: str) -> None:
        repo = PostgresPlanRepository(database_url)
        try:
            plan = self._plan(unique_incident())
            await repo.save_plan(plan)
            await repo.save_approval(
                new_approval(plan=plan, approver=ANALYST, decision=ApprovalDecision.REJECT)
            )
            # Must not raise.
            await repo.save_approval(
                new_approval(plan=plan, approver=ANALYST, decision=ApprovalDecision.APPROVE)
            )
        finally:
            await repo.close()


class TestPlansRoundTrip:
    """Requirement 3: plans persist, and come back the same.

    Worth testing against the real schema rather than the twin, because the
    plan hash is recomputed from the stored actions: a column that silently
    changed a value - a numeric scale, a JSON key order - would produce a plan
    that no longer matches its own approval.
    """

    def _plan(self, incident_id: str) -> Plan:
        actions = [
            PlannedAction(
                index=0,
                tool=ToolName.BLOCK_IP,
                arguments={"ip": "185.220.101.47", "reason": "c2", "duration_minutes": 1440},
                target="185.220.101.47",
                target_kind=TargetKind.IP,
                rationale="stops the active channel",
                reversibility=Reversibility.REVERSIBLE,
                entity_key="ip:185.220.101.47",
            ),
            PlannedAction(
                index=1,
                tool=ToolName.ISOLATE_HOST,
                arguments={"hostname": "dc-01", "reason": "dc", "allow_management": True},
                target="dc-01",
                target_kind=TargetKind.HOST,
                rationale="the compromised controller",
                reversibility=Reversibility.REVERSIBLE_WITH_DISRUPTION,
                needs_senior_approval=True,
                protection={"protected": True, "reason": "domain_controller"},
                entity_key="host:dc-01",
            ),
        ]
        digest = plan_hash_for(incident_id, actions)
        return Plan(
            id=plan_id_for(incident_id, digest),
            incident_id=incident_id,
            status=PlanStatus.PROPOSED,
            actions=actions,
            rationale="contain the controller and the channel",
            model_requested="triage-primary",
            model_used="triage-primary",
            prompt_tokens=1943,
            completion_tokens=261,
            cost_usd=0.005974,
            latency_ms=3075.4,
            triage_digest="digest-x",
            created_at=datetime.now(tz=UTC),
        )

    async def test_a_plan_survives_the_round_trip_with_its_hash(
        self, database_url: str
    ) -> None:
        repo = PostgresPlanRepository(database_url)
        try:
            original = self._plan(unique_incident())
            await repo.save_plan(original)

            loaded = await repo.get_plan(original.id)

            assert loaded is not None
            assert loaded.plan_hash == original.plan_hash, "the hash must survive storage"
            assert [a.tool for a in loaded.actions] == [a.tool for a in original.actions]
            assert loaded.actions[1].needs_senior_approval is True
            assert loaded.actions[1].protection["reason"] == "domain_controller"
            assert loaded.needs_senior_approval is True
            assert loaded.cost_usd == pytest.approx(0.005974)
        finally:
            await repo.close()

    async def test_re_proposing_the_same_plan_is_idempotent(self, database_url: str) -> None:
        """One plan per (incident, hash). Proposing twice is not two plans."""
        repo = PostgresPlanRepository(database_url)
        try:
            incident = unique_incident()
            first = await repo.save_plan(self._plan(incident))
            second = await repo.save_plan(self._plan(incident))
            assert first == second

            loaded = await repo.get_plan(first)
            assert loaded is not None
            assert len(loaded.actions) == 2, "the actions were rewritten, not duplicated"
        finally:
            await repo.close()

    async def test_a_plan_is_found_by_its_hash(self, database_url: str) -> None:
        repo = PostgresPlanRepository(database_url)
        try:
            plan = self._plan(unique_incident())
            await repo.save_plan(plan)
            found = await repo.plan_by_hash(plan.plan_hash)
            assert found is not None and found.id == plan.id
        finally:
            await repo.close()

    async def test_the_latest_plan_for_an_incident(self, database_url: str) -> None:
        repo = PostgresPlanRepository(database_url)
        try:
            plan = self._plan(unique_incident())
            await repo.save_plan(plan)
            latest = await repo.latest_plan(plan.incident_id)
            assert latest is not None and latest.id == plan.id
        finally:
            await repo.close()

    async def test_setting_a_status_that_does_not_exist_is_refused(
        self, database_url: str
    ) -> None:
        repo = PostgresPlanRepository(database_url)
        try:
            from triage.respond.repository import RepositoryError

            with pytest.raises(RepositoryError, match="no such plan"):
                await repo.set_plan_status("PLAN-nope", PlanStatus.APPROVED)
        finally:
            await repo.close()


class TestTheSchemaRefusesBadRows:
    async def test_a_service_identity_cannot_be_written_as_an_approver(self, conn) -> None:
        """The gate, in the schema.

        The model refuses it and the factory refuses it; this is the layer
        that still refuses when a future code path forgets both.
        """
        with pytest.raises(Exception, match="(?i)approver_is_an_analyst|check constraint"):
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    INSERT INTO approvals
                        (id, plan_hash, plan_id, incident_id, decision, approver,
                         granted_at, expires_at)
                    VALUES (%s, %s, 'PLAN-x', 'INC-x', 'approve', 'agent:planner',
                            now(), now() + interval '15 minutes')
                    """,
                    (f"APR-{uuid.uuid4().hex[:12]}", "a" * 64),
                )

    async def test_an_approval_cannot_expire_before_it_is_granted(self, conn) -> None:
        with pytest.raises(Exception, match="(?i)expire_after_grant|check constraint"):
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    INSERT INTO approvals
                        (id, plan_hash, plan_id, incident_id, decision, approver,
                         granted_at, expires_at)
                    VALUES (%s, %s, 'PLAN-x', 'INC-x', 'approve', 'analyst:sam@gamma.local',
                            now(), now() - interval '1 minute')
                    """,
                    (f"APR-{uuid.uuid4().hex[:12]}", "b" * 64),
                )

    async def test_an_invalid_plan_must_record_why(self, conn) -> None:
        with pytest.raises(Exception, match="(?i)invalid_has_reason|check constraint"):
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    INSERT INTO plans (id, incident_id, plan_hash, status, invalid_reason)
                    VALUES (%s, 'INC-x', %s, 'invalid', '')
                    """,
                    (f"PLAN-{uuid.uuid4().hex[:12]}", "c" * 64),
                )

    async def test_a_senior_flag_must_carry_its_reason(self, conn) -> None:
        """A flag with no stated reason is an assertion with no evidence."""
        plan_id = f"PLAN-{uuid.uuid4().hex[:12]}"
        async with conn.cursor() as cur:
            await cur.execute(
                """
                INSERT INTO plans (id, incident_id, plan_hash, status)
                VALUES (%s, %s, %s, 'proposed')
                """,
                (plan_id, unique_incident(), "d" * 64),
            )
        with pytest.raises(Exception, match="(?i)senior_has_protection|check constraint"):
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    INSERT INTO plan_actions
                        (plan_id, idx, tool, target, target_kind, reversibility,
                         needs_senior_approval, protection)
                    VALUES (%s, 0, 'isolate_host', 'dc-01', 'host', 'reversible',
                            true, '{}'::jsonb)
                    """,
                    (plan_id,),
                )

    async def test_an_unknown_tool_cannot_be_stored(self, conn) -> None:
        plan_id = f"PLAN-{uuid.uuid4().hex[:12]}"
        async with conn.cursor() as cur:
            await cur.execute(
                """
                INSERT INTO plans (id, incident_id, plan_hash, status)
                VALUES (%s, %s, %s, 'proposed')
                """,
                (plan_id, unique_incident(), "e" * 64),
            )
        with pytest.raises(Exception, match="(?i)tool_known|check constraint"):
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    INSERT INTO plan_actions
                        (plan_id, idx, tool, target, target_kind, reversibility)
                    VALUES (%s, 0, 'nuke_from_orbit', 'x', 'host', 'reversible')
                    """,
                    (plan_id,),
                )

    async def test_a_successful_execution_must_name_its_approval(self, conn) -> None:
        with pytest.raises(Exception, match="(?i)success_has_approval|check constraint"):
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    INSERT INTO executions
                        (id, plan_id, plan_hash, incident_id, outcome, executed_by, started_at)
                    VALUES (%s, 'PLAN-x', %s, 'INC-x', 'completed', 'service:executor', now())
                    """,
                    (f"EXEC-{uuid.uuid4().hex[:12]}", "f" * 64),
                )
