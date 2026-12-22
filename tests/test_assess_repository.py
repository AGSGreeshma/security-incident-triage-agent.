"""Triage persistence: idempotence, and the gate restated at the write.

Idempotence is a property of the key, not of the caller. ``(incident_id,
input_digest)`` is unique, so re-triaging an unchanged incident updates one
row; an incident whose alerts changed gets its own row, and the old verdict
stays readable next to the new one.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from triage.assess.graph import TriageConfig, run_triage
from triage.assess.models import (
    Decision,
    EvidenceKind,
    EvidenceRef,
    TriageResult,
    input_digest,
)
from triage.assess.repository import (
    InMemoryTriageRepository,
    PostgresTriageRepository,
    TriageRepository,
    triage_repository_for,
)
from triage.correlate.engine import assemble_incidents
from triage.correlate.entities import CorrelationPolicy
from triage.correlate.partition import partition
from triage.llm.fake import ScriptedLLM
from triage.schemas.alert import Alert, Severity

REPO_ROOT = Path(__file__).resolve().parents[1]
BASE = datetime(2026, 3, 14, 9, 0, 0, tzinfo=UTC)
NO_ENRICH = TriageConfig(enrich=False)


def alert(alert_id: str, offset: float = 0.0, **fields: object) -> Alert:
    payload: dict[str, object] = {
        "id": alert_id,
        "ts": BASE + timedelta(seconds=offset),
        "source": "sysmon",
        "rule": "Office application spawning a shell",
        "severity": Severity.HIGH,
        "host": "ws-fin-07",
    }
    payload.update(fields)
    return Alert(**payload)  # type: ignore[arg-type]


def make_incident(alerts: list[Alert]):
    return assemble_incidents(alerts, partition(alerts, CorrelationPolicy()))[0]


def result(
    *,
    incident_id: str = "INC-1",
    decision: Decision = Decision.NEEDS_ACTION,
    severity: Severity = Severity.HIGH,
    digest: str = "d" * 32,
    reason: str = "an analyst should look at this",
    **fields: object,
) -> TriageResult:
    payload: dict[str, object] = {
        "incident_id": incident_id,
        "decision": decision,
        "severity": severity,
        "confidence": 0.9,
        "model_confidence": 0.9,
        "rationale": "because of the evidence",
        "reason": reason,
        "evidence": [EvidenceRef(kind=EvidenceKind.ALERT, ref="sysmon-1", note="n")],
        "input_digest": digest,
    }
    payload.update(fields)
    return TriageResult(**payload)  # type: ignore[arg-type]


@pytest.fixture
def repo() -> InMemoryTriageRepository:
    return InMemoryTriageRepository()


class TestIdempotence:
    async def test_storing_the_same_result_twice_leaves_one_row(
        self, repo: InMemoryTriageRepository
    ) -> None:
        await repo.save(result())
        await repo.save(result())
        assert await repo.count() == 1

    async def test_the_second_save_returns_the_same_row_id(
        self, repo: InMemoryTriageRepository
    ) -> None:
        first = await repo.save(result())
        second = await repo.save(result())
        assert first == second

    async def test_a_changed_verdict_on_the_same_input_updates_in_place(
        self, repo: InMemoryTriageRepository
    ) -> None:
        await repo.save(result(severity=Severity.HIGH))
        await repo.save(result(severity=Severity.CRITICAL))
        assert await repo.count() == 1
        latest = await repo.latest_for("INC-1")
        assert latest is not None
        assert latest.severity is Severity.CRITICAL

    async def test_a_changed_input_gets_its_own_row(
        self, repo: InMemoryTriageRepository
    ) -> None:
        await repo.save(result(digest="a" * 32))
        await repo.save(result(digest="b" * 32))
        assert await repo.count() == 2
        assert len(await repo.history("INC-1")) == 2

    async def test_the_earlier_verdict_stays_readable(
        self, repo: InMemoryTriageRepository
    ) -> None:
        await repo.save(result(digest="a" * 32, severity=Severity.LOW))
        await repo.save(result(digest="b" * 32, severity=Severity.CRITICAL))
        history = await repo.history("INC-1")
        assert [r.severity for r in history] == [Severity.CRITICAL, Severity.LOW]

    async def test_different_incidents_do_not_collide(
        self, repo: InMemoryTriageRepository
    ) -> None:
        await repo.save(result(incident_id="INC-1"))
        await repo.save(result(incident_id="INC-2"))
        assert await repo.count() == 2

    async def test_re_saving_does_not_move_created_at(
        self, repo: InMemoryTriageRepository
    ) -> None:
        first = result(created_at=BASE)
        await repo.save(first)
        await repo.save(result(created_at=BASE + timedelta(hours=3)))
        latest = await repo.latest_for("INC-1")
        assert latest is not None
        assert latest.created_at == BASE


class TestIdempotenceThroughTheGraph:
    async def test_re_triaging_an_unchanged_incident_writes_one_row(self) -> None:
        alerts = [alert("sysmon-1"), alert("sysmon-2", 30.0)]
        incident = make_incident(alerts)
        repo = InMemoryTriageRepository()

        for _ in range(3):
            produced = await run_triage(
                incident,
                alerts,
                client=ScriptedLLM(
                    ['{"severity":"high","confidence":0.9,"rationale":"r",'
                     '"evidence":[{"kind":"alert","ref":"sysmon-1"}]}']
                ),
                config=NO_ENRICH,
            )
            await repo.save(produced)

        assert await repo.count() == 1

    async def test_an_incident_that_gained_an_alert_is_triaged_again(self) -> None:
        alerts = [alert("sysmon-1"), alert("sysmon-2", 30.0)]
        repo = InMemoryTriageRepository()
        script = (
            '{"severity":"high","confidence":0.9,"rationale":"r",'
            '"evidence":[{"kind":"alert","ref":"sysmon-1"}]}'
        )

        first = await run_triage(
            make_incident(alerts), alerts, client=ScriptedLLM([script]), config=NO_ENRICH
        )
        await repo.save(first)

        grown = [*alerts, alert("sysmon-3", 60.0)]
        second = await run_triage(
            make_incident(grown), grown, client=ScriptedLLM([script]), config=NO_ENRICH
        )
        await repo.save(second)

        assert first.input_digest != second.input_digest
        assert await repo.count() == 2

    async def test_the_digest_is_stable_across_runs_of_the_same_input(self) -> None:
        alerts = [alert("sysmon-1"), alert("sysmon-2", 30.0)]
        incident = make_incident(alerts)
        script = (
            '{"severity":"high","confidence":0.9,"rationale":"r",'
            '"evidence":[{"kind":"alert","ref":"sysmon-1"}]}'
        )
        one = await run_triage(
            incident, alerts, client=ScriptedLLM([script]), config=NO_ENRICH
        )
        two = await run_triage(
            incident, alerts, client=ScriptedLLM([script]), config=NO_ENRICH
        )
        assert one.input_digest == two.input_digest

    async def test_a_reordered_alert_list_is_the_same_input(self) -> None:
        alerts = [alert("sysmon-1"), alert("sysmon-2", 30.0)]
        incident = make_incident(alerts)
        assert input_digest(incident.id, ["sysmon-1", "sysmon-2"]) == input_digest(
            incident.id, ["sysmon-2", "sysmon-1"]
        )


class TestTheAutoCloseGateAtTheWrite:
    @pytest.mark.parametrize("severity", [Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL])
    async def test_an_auto_close_above_low_is_refused(
        self, repo: InMemoryTriageRepository, severity: Severity
    ) -> None:
        with pytest.raises(ValueError, match="only low severity"):
            await repo.save(result(decision=Decision.AUTO_CLOSE, severity=severity))

    async def test_an_auto_close_with_no_reason_is_refused(
        self, repo: InMemoryTriageRepository
    ) -> None:
        with pytest.raises(ValueError, match="no written reason"):
            await repo.save(
                result(decision=Decision.AUTO_CLOSE, severity=Severity.LOW, reason="  ")
            )

    async def test_a_legitimate_auto_close_is_stored(
        self, repo: InMemoryTriageRepository
    ) -> None:
        row = await repo.save(
            result(
                decision=Decision.AUTO_CLOSE,
                severity=Severity.LOW,
                reason="low severity on complete enrichment",
            )
        )
        assert row > 0
        assert await repo.count() == 1

    async def test_a_refused_write_leaves_nothing_behind(
        self, repo: InMemoryTriageRepository
    ) -> None:
        with pytest.raises(ValueError):
            await repo.save(result(decision=Decision.AUTO_CLOSE, severity=Severity.CRITICAL))
        assert await repo.count() == 0

    def test_the_database_enforces_the_same_rule(self) -> None:
        # Belt and braces: the application check above can be bypassed by
        # anything writing SQL directly, the constraint cannot.
        sql = (REPO_ROOT / "migrations" / "0002_triage.sql").read_text(encoding="utf-8")
        assert "triage_results_no_auto_close_above_low" in sql
        assert "decision <> 'auto_close' OR severity = 'low'" in sql

    def test_the_database_requires_a_reason_for_an_auto_close(self) -> None:
        sql = (REPO_ROOT / "migrations" / "0002_triage.sql").read_text(encoding="utf-8")
        assert "triage_results_auto_close_has_reason" in sql

    def test_the_database_makes_the_input_key_unique(self) -> None:
        sql = (REPO_ROOT / "migrations" / "0002_triage.sql").read_text(encoding="utf-8")
        assert "UNIQUE (incident_id, input_digest)" in sql


class TestReadBack:
    async def test_evidence_survives_a_round_trip(
        self, repo: InMemoryTriageRepository
    ) -> None:
        await repo.save(result())
        back = await repo.latest_for("INC-1")
        assert back is not None
        assert [e.ref for e in back.evidence] == ["sysmon-1"]
        assert back.evidence[0].kind is EvidenceKind.ALERT

    async def test_a_missing_incident_reads_as_none(
        self, repo: InMemoryTriageRepository
    ) -> None:
        assert await repo.latest_for("INC-nope") is None
        assert await repo.get_by_digest("INC-nope", "x" * 32) is None

    async def test_listing_returns_newest_first(
        self, repo: InMemoryTriageRepository
    ) -> None:
        await repo.save(result(incident_id="INC-1"))
        await repo.save(result(incident_id="INC-2"))
        listed = await repo.list_results()
        assert [r.incident_id for r in listed] == ["INC-2", "INC-1"]

    async def test_a_stored_result_is_a_copy(
        self, repo: InMemoryTriageRepository
    ) -> None:
        original = result()
        await repo.save(original)
        original.severity = Severity.LOW
        back = await repo.latest_for("INC-1")
        assert back is not None
        assert back.severity is Severity.HIGH

    async def test_clear_empties_the_store(self, repo: InMemoryTriageRepository) -> None:
        await repo.save(result())
        await repo.clear()
        assert await repo.count() == 0


class TestRepositorySelection:
    def test_no_url_gives_the_in_memory_double(self) -> None:
        assert isinstance(triage_repository_for(None), InMemoryTriageRepository)
        assert isinstance(triage_repository_for(""), InMemoryTriageRepository)

    def test_a_url_gives_the_postgres_repository(self) -> None:
        repo = triage_repository_for("postgresql://u:p@localhost/db")
        assert isinstance(repo, PostgresTriageRepository)

    def test_both_satisfy_the_protocol(self) -> None:
        assert isinstance(InMemoryTriageRepository(), TriageRepository)
        assert isinstance(PostgresTriageRepository("postgresql://x"), TriageRepository)


class TestMigrationShape:
    def test_the_migration_is_discovered(self) -> None:
        from triage.db.migrate import discover

        names = [m.name for m in discover()]
        assert "triage" in names

    def test_it_runs_after_the_incidents_migration(self) -> None:
        from triage.db.migrate import discover

        found = discover()
        order = [m.name for m in found]
        assert order.index("incidents") < order.index("triage")

    def test_evidence_is_a_table_not_a_blob(self) -> None:
        # An analyst asking "what backed this verdict?" should get rows.
        sql = (REPO_ROOT / "migrations" / "0002_triage.sql").read_text(encoding="utf-8")
        assert "CREATE TABLE IF NOT EXISTS triage_evidence" in sql
        assert "jsonb" not in sql.lower()


class TestTheCurrentVerdictAfterARestore:
    """Re-triaging an incident whose enrichment recovered.

    The degraded run has its own input digest, so it gets its own row. The
    recovered run writes the *earlier* digest again, updating a row that was
    created first. Ordering history by row id - or by created_at, which an
    upsert deliberately does not move - would leave the console showing the
    degraded verdict after the outage was over. See DECISIONS D85.
    """

    async def test_the_restored_verdict_is_the_latest(self) -> None:
        repo = InMemoryTriageRepository()
        healthy = result(digest="a" * 32, severity=Severity.CRITICAL)
        degraded = result(digest="b" * 32, severity=Severity.HIGH)

        await repo.save(healthy)
        await repo.save(degraded)
        assert (await repo.latest_for("INC-1")).severity is Severity.HIGH

        # Intel comes back: the same input digest as the first run.
        await repo.save(healthy)
        latest = await repo.latest_for("INC-1")
        assert latest is not None
        assert latest.severity is Severity.CRITICAL

    async def test_the_restore_does_not_add_a_row(self) -> None:
        repo = InMemoryTriageRepository()
        await repo.save(result(digest="a" * 32))
        await repo.save(result(digest="b" * 32))
        await repo.save(result(digest="a" * 32))
        assert await repo.count() == 2

    async def test_history_still_shows_both(self) -> None:
        """The degraded verdict is not erased; it stops being the current one."""
        repo = InMemoryTriageRepository()
        await repo.save(result(digest="a" * 32, severity=Severity.CRITICAL))
        await repo.save(result(digest="b" * 32, severity=Severity.HIGH))
        await repo.save(result(digest="a" * 32, severity=Severity.CRITICAL))
        history = await repo.history("INC-1")
        assert [r.severity for r in history] == [Severity.CRITICAL, Severity.HIGH]

    async def test_list_results_leads_with_the_most_recent_write(self) -> None:
        repo = InMemoryTriageRepository()
        await repo.save(result(incident_id="INC-1", digest="a" * 32))
        await repo.save(result(incident_id="INC-2", digest="c" * 32))
        await repo.save(result(incident_id="INC-1", digest="a" * 32, severity=Severity.LOW))
        rows = await repo.list_results()
        assert rows[0].incident_id == "INC-1"
        assert rows[0].severity is Severity.LOW
