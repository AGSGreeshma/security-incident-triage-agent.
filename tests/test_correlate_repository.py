"""Incident persistence, the migration runner, and the correlation worker."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from triage.correlate.engine import CorrelationEngine
from triage.correlate.entities import CorrelationPolicy, SuppressionReason
from triage.correlate.models import IgnoredEntity, Incident, IncidentStatus, TechniqueRef
from triage.correlate.repository import (
    InMemoryIncidentRepository,
    PostgresIncidentRepository,
    repository_for,
)
from triage.correlate.timeline import build_timeline
from triage.correlate.worker import CorrelationWorker
from triage.db.migrate import MigrationError, discover
from triage.db.pool import normalize_dsn
from triage.schemas.alert import Alert, Severity
from triage.store.memory import InMemoryAlertStore

BASE = datetime(2026, 3, 14, 9, 0, 0, tzinfo=UTC)


def alert(alert_id: str, offset: float = 0.0, **fields: object) -> Alert:
    payload: dict[str, object] = {
        "id": alert_id,
        "ts": BASE + timedelta(seconds=offset),
        "source": "sysmon",
        "rule": "test rule",
    }
    payload.update(fields)
    return Alert(**payload)  # type: ignore[arg-type]


def incident(incident_id: str = "INC-aaaaaaaaaaaa", **fields: object) -> Incident:
    alerts = [alert("a1", 0, host="ws-01"), alert("a2", 60, host="ws-01")]
    payload: dict[str, object] = {
        "id": incident_id,
        "seed_alert_id": "a1",
        "alert_ids": ["a1", "a2"],
        "entities": ["host:ws-01"],
        "first_seen": alerts[0].ts,
        "last_seen": alerts[1].ts,
        "max_severity": Severity.HIGH,
        "timeline": build_timeline(alerts),
    }
    payload.update(fields)
    return Incident(**payload)  # type: ignore[arg-type]


class TestInMemoryRepository:
    async def test_save_then_get(self) -> None:
        repo = InMemoryIncidentRepository()
        await repo.save(incident())
        found = await repo.get("INC-aaaaaaaaaaaa")
        assert found is not None
        assert found.alert_ids == ["a1", "a2"]
        assert len(found.timeline) == 2

    async def test_get_an_unknown_id_is_none(self) -> None:
        assert await InMemoryIncidentRepository().get("INC-nope") is None

    async def test_saving_twice_is_an_update_not_a_duplicate(self) -> None:
        repo = InMemoryIncidentRepository()
        await repo.save(incident())
        await repo.save(incident())
        assert await repo.count() == 1

    async def test_a_stored_incident_is_a_copy(self) -> None:
        """A caller mutating its own object must not change the store."""
        repo = InMemoryIncidentRepository()
        original = incident()
        await repo.save(original)
        original.alert_ids.append("a3")
        found = await repo.get(original.id)
        assert found is not None
        assert found.alert_ids == ["a1", "a2"]

    async def test_incident_for_alert(self) -> None:
        repo = InMemoryIncidentRepository()
        await repo.save(incident())
        found = await repo.incident_for_alert("a2")
        assert found is not None
        assert found.id == "INC-aaaaaaaaaaaa"

    async def test_an_alert_belongs_to_exactly_one_incident(self) -> None:
        """Membership is exclusive: a move must not leave the alert in both."""
        repo = InMemoryIncidentRepository()
        await repo.save(incident("INC-first"))
        await repo.save(incident("INC-second"))
        first = await repo.get("INC-first")
        assert first is not None
        assert first.alert_ids == []
        found = await repo.incident_for_alert("a1")
        assert found is not None
        assert found.id == "INC-second"

    async def test_a_merged_id_redirects_to_the_survivor(self) -> None:
        repo = InMemoryIncidentRepository()
        await repo.save(incident("INC-survivor", merged_ids=["INC-absorbed"]))
        found = await repo.get("INC-absorbed")
        assert found is not None
        assert found.id == "INC-survivor"

    async def test_an_absorbed_incident_is_removed(self) -> None:
        repo = InMemoryIncidentRepository()
        await repo.save(incident("INC-absorbed"))
        await repo.save(incident("INC-survivor", merged_ids=["INC-absorbed"]))
        assert await repo.count() == 1

    async def test_entities_and_reasons_round_trip(self) -> None:
        repo = InMemoryIncidentRepository()
        await repo.save(
            incident(
                ignored_entities=[
                    IgnoredEntity(key="ip:8.8.8.8", reason=SuppressionReason.DENYLIST, degree=4)
                ]
            )
        )
        found = await repo.get("INC-aaaaaaaaaaaa")
        assert found is not None
        assert found.ignored_entities[0].key == "ip:8.8.8.8"
        assert found.ignored_entities[0].reason is SuppressionReason.DENYLIST
        assert found.ignored_entities[0].degree == 4

    async def test_techniques_round_trip(self) -> None:
        repo = InMemoryIncidentRepository()
        await repo.save(
            incident(
                techniques=[
                    TechniqueRef(
                        technique_id="T1003.001",
                        name="LSASS Memory",
                        tactics=("credential-access",),
                    )
                ]
            )
        )
        found = await repo.get("INC-aaaaaaaaaaaa")
        assert found is not None
        assert found.techniques[0].tactics == ("credential-access",)

    async def test_list_is_ordered_by_last_seen_descending(self) -> None:
        repo = InMemoryIncidentRepository()
        await repo.save(incident("INC-old", last_seen=BASE))
        await repo.save(incident("INC-new", last_seen=BASE + timedelta(hours=2)))
        listed = await repo.list_incidents()
        assert [i.id for i in listed] == ["INC-new", "INC-old"]

    async def test_list_respects_the_limit(self) -> None:
        repo = InMemoryIncidentRepository()
        for index in range(5):
            await repo.save(incident(f"INC-{index:012d}", alert_ids=[f"a{index}"]))
        assert len(await repo.list_incidents(limit=2)) == 2

    async def test_clear_empties_the_store(self) -> None:
        repo = InMemoryIncidentRepository()
        await repo.save(incident())
        await repo.clear()
        assert await repo.count() == 0

    async def test_save_many_returns_the_count(self) -> None:
        repo = InMemoryIncidentRepository()
        saved = await repo.save_many(
            [incident("INC-1", alert_ids=["a1"]), incident("INC-2", alert_ids=["a2"])]
        )
        assert saved == 2

    async def test_save_many_of_nothing_is_fine(self) -> None:
        assert await InMemoryIncidentRepository().save_many([]) == 0


class TestRepositorySelection:
    def test_no_url_gives_the_in_memory_store(self) -> None:
        assert isinstance(repository_for(None), InMemoryIncidentRepository)
        assert isinstance(repository_for(""), InMemoryIncidentRepository)

    def test_a_url_gives_the_postgres_store(self) -> None:
        repo = repository_for("postgresql://localhost/triage")
        assert isinstance(repo, PostgresIncidentRepository)


class TestDsnNormalization:
    @pytest.mark.parametrize(
        ("given", "expected"),
        [
            ("postgresql+psycopg://u:p@h:5432/db", "postgresql://u:p@h:5432/db"),
            ("postgresql+psycopg2://u@h/db", "postgresql://u@h/db"),
            ("postgres://u@h/db", "postgresql://u@h/db"),
            ("postgresql://u@h/db", "postgresql://u@h/db"),
        ],
    )
    def test_driver_suffixes_are_stripped(self, given: str, expected: str) -> None:
        assert normalize_dsn(given) == expected

    def test_whitespace_is_trimmed(self) -> None:
        assert normalize_dsn("  postgresql://h/db  ") == "postgresql://h/db"


class TestMigrationDiscovery:
    def test_the_repository_migrations_are_discoverable(self, repo_root: Path) -> None:
        migrations = discover(repo_root / "migrations")
        assert migrations
        assert migrations[0].version == 1
        assert "incident" in migrations[0].name

    def test_migrations_come_back_in_version_order(self, repo_root: Path) -> None:
        versions = [m.version for m in discover(repo_root / "migrations")]
        assert versions == sorted(versions)

    def test_every_migration_has_a_stable_checksum(self, repo_root: Path) -> None:
        first = discover(repo_root / "migrations")
        second = discover(repo_root / "migrations")
        assert [m.checksum for m in first] == [m.checksum for m in second]

    def test_the_incidents_migration_creates_the_expected_tables(self, repo_root: Path) -> None:
        sql = discover(repo_root / "migrations")[0].sql.lower()
        for table in (
            "incidents",
            "incident_alerts",
            "incident_merges",
            "incident_entities",
            "incident_techniques",
            "incident_timeline",
        ):
            assert f"create table if not exists {table}" in sql

    def test_alert_membership_is_unique_in_the_schema(self, repo_root: Path) -> None:
        """The database, not the correlator, enforces one incident per alert."""
        sql = discover(repo_root / "migrations")[0].sql.lower()
        assert "unique (alert_id)" in sql

    def test_the_checksum_is_newline_independent(self, tmp_path: Path) -> None:
        """A Windows checkout and a Linux one must agree.

        The runner refuses to proceed when an applied migration's checksum
        changes. If CRLF altered the hash, the same commit would be "edited"
        on one platform and not the other, and deploys would stop dead.
        """
        body = "CREATE TABLE a (b INT);\nSELECT 1;\n"
        lf_dir, crlf_dir = tmp_path / "lf", tmp_path / "crlf"
        lf_dir.mkdir()
        crlf_dir.mkdir()
        (lf_dir / "0001_x.sql").write_bytes(body.encode())
        (crlf_dir / "0001_x.sql").write_bytes(body.replace("\n", "\r\n").encode())

        assert (lf_dir / "0001_x.sql").read_bytes() != (crlf_dir / "0001_x.sql").read_bytes()
        assert discover(lf_dir)[0].checksum == discover(crlf_dir)[0].checksum

    def test_a_badly_named_file_is_rejected(self, tmp_path: Path) -> None:
        (tmp_path / "nope.sql").write_text("SELECT 1", encoding="utf-8")
        with pytest.raises(MigrationError, match="not a migration filename"):
            discover(tmp_path)

    def test_a_duplicate_version_is_rejected(self, tmp_path: Path) -> None:
        (tmp_path / "0001_one.sql").write_text("SELECT 1", encoding="utf-8")
        (tmp_path / "0001_two.sql").write_text("SELECT 2", encoding="utf-8")
        with pytest.raises(MigrationError, match="duplicate migration version"):
            discover(tmp_path)

    def test_a_missing_directory_is_an_error(self, tmp_path: Path) -> None:
        with pytest.raises(MigrationError, match="no migrations directory"):
            discover(tmp_path / "absent")

    def test_an_empty_directory_yields_nothing(self, tmp_path: Path) -> None:
        assert discover(tmp_path) == []


class TestCorrelationWorker:
    async def test_alerts_become_persisted_incidents(self) -> None:
        repo = InMemoryIncidentRepository()
        worker = CorrelationWorker(repo)
        await worker.handle_alerts([alert("a1", 0, host="ws-01"), alert("a2", 60, host="ws-01")])
        assert await repo.count() == 1
        found = await repo.incident_for_alert("a1")
        assert found is not None
        assert found.alert_ids == ["a1", "a2"]

    async def test_a_second_batch_merges_and_persists(self) -> None:
        repo = InMemoryIncidentRepository()
        worker = CorrelationWorker(repo)
        await worker.handle_alerts([alert("a1", 0, host="ws-01")])
        await worker.handle_alerts([alert("a2", 60, user="u")])
        assert await repo.count() == 2
        await worker.handle_alerts([alert("a3", 120, host="ws-01", user="u")])
        assert await repo.count() == 1

    async def test_replaying_a_batch_changes_nothing(self) -> None:
        repo = InMemoryIncidentRepository()
        worker = CorrelationWorker(repo)
        batch = [alert("a1", 0, host="ws-01"), alert("a2", 60, host="ws-01")]
        await worker.handle_alerts(batch)
        before = {i.id: tuple(i.alert_ids) for i in await repo.list_incidents()}

        await worker.handle_alerts(batch)

        after = {i.id: tuple(i.alert_ids) for i in await repo.list_incidents()}
        assert after == before
        assert worker.stats.duplicates == 2

    async def test_an_empty_batch_is_a_no_op(self) -> None:
        repo = InMemoryIncidentRepository()
        worker = CorrelationWorker(repo)
        assert await worker.handle_alerts([]) == []
        assert await repo.count() == 0

    async def test_a_malformed_payload_is_rejected_not_raised(self) -> None:
        repo = InMemoryIncidentRepository()
        worker = CorrelationWorker(repo)
        await worker.handle_payloads([b"{not json", b"\xff\xfe binary"])
        assert worker.stats.rejected == 2
        assert worker.stats.normalized == 0
        assert await repo.count() == 0

    async def test_a_good_payload_among_bad_ones_still_lands(self) -> None:
        import json

        repo = InMemoryIncidentRepository()
        worker = CorrelationWorker(repo)
        envelope = json.dumps(
            {
                "source": "okta",
                "event": {
                    "uuid": "0000abcdefghij",
                    "published": "2026-03-14T09:00:00.000Z",
                    "eventType": "user.session.start",
                    "actor": {"alternateId": "j.rivera@gamma.local"},
                    "client": {"ipAddress": "185.220.101.47"},
                },
            }
        ).encode()
        await worker.handle_payloads([b"{bad", envelope, b"also bad"])
        assert worker.stats.normalized == 1
        assert worker.stats.rejected == 2
        assert await repo.count() == 1

    async def test_warming_from_the_alert_store_rebuilds_state(self) -> None:
        """A restart must not start with an empty graph."""
        store = InMemoryAlertStore()
        await store.index_alerts([alert("a1", 0, host="ws-01"), alert("a2", 60, host="ws-01")])

        repo = InMemoryIncidentRepository()
        worker = CorrelationWorker(repo)
        warmed = await worker.warm_from_store(store)

        assert warmed == 2
        assert await repo.count() == 1
        assert worker.engine.alert_count == 2

    async def test_warming_an_empty_store_writes_nothing(self) -> None:
        repo = InMemoryIncidentRepository()
        worker = CorrelationWorker(repo)
        assert await worker.warm_from_store(InMemoryAlertStore()) == 0
        assert await repo.count() == 0

    async def test_the_worker_reuses_an_injected_engine(self) -> None:
        engine = CorrelationEngine(policy=CorrelationPolicy(window_seconds=10))
        worker = CorrelationWorker(InMemoryIncidentRepository(), engine=engine)
        await worker.handle_alerts([alert("a1", 0, host="h"), alert("a2", 60, host="h")])
        # 60s apart with a 10s window: two incidents, not one.
        assert len(engine.incidents()) == 2

    async def test_stats_accumulate_across_batches(self) -> None:
        worker = CorrelationWorker(InMemoryIncidentRepository())
        await worker.handle_payloads([b"{bad"])
        await worker.handle_payloads([b"{also bad"])
        assert worker.stats.received == 2
        assert worker.stats.rejected == 2


class TestIncidentModel:
    def test_absorb_takes_alerts_and_records_the_id(self) -> None:
        survivor = incident("INC-survivor", alert_ids=["a1"])
        other = incident("INC-other", alert_ids=["a2"], merged_ids=["INC-older"])
        survivor.absorb(other)
        assert survivor.alert_ids == ["a1", "a2"]
        assert survivor.merged_ids == ["INC-older", "INC-other"]

    def test_absorbing_itself_is_an_error(self) -> None:
        one = incident("INC-one")
        with pytest.raises(ValueError, match="cannot absorb itself"):
            one.absorb(one)

    def test_an_incident_cannot_list_itself_as_merged(self) -> None:
        with pytest.raises(ValueError, match="cannot have absorbed itself"):
            Incident(id="INC-1", seed_alert_id="a1", merged_ids=["INC-1"])

    def test_all_ids_covers_current_and_absorbed(self) -> None:
        one = incident("INC-one", merged_ids=["INC-two", "INC-three"])
        assert one.all_ids() == frozenset({"INC-one", "INC-two", "INC-three"})

    def test_status_defaults_to_open(self) -> None:
        assert incident().status is IncidentStatus.OPEN


class TestRebuildPreservesIdentity:
    """Regression tests for a bug found only by running against Postgres.

    The rebuild CLI used the pure assembler, which derives an id from each
    component's earliest alert. The streaming worker seeds ids from whichever
    alert created the incident, so after a stream the two disagree - and a
    rebuild then wrote a second row per incident, leaving the worker's rows
    orphaned with a stale ``alert_count``. Twelve incidents where there were
    ten, two of them describing alerts they no longer owned.

    Once milestone 5 references incidents by id from the audit chain, a
    silently renamed incident is a broken citation, not a cosmetic wart.
    """

    def _streamed_then_rebuilt(self) -> tuple[CorrelationEngine, CorrelationEngine]:
        alerts = [
            alert("a1", 0, host="ws-01"),
            alert("a2", 60, host="ws-01"),
            alert("a3", 120, host="ws-01"),
        ]
        # Arrive out of order, so the seed is not the earliest alert.
        streamed = CorrelationEngine()
        streamed.add_many([alerts[2], alerts[0], alerts[1]])

        rebuilt = CorrelationEngine()
        rebuilt.load(streamed.incidents())
        rebuilt.rebuild(alerts)
        return streamed, rebuilt

    def test_a_rebuild_keeps_the_streamed_id(self) -> None:
        streamed, rebuilt = self._streamed_then_rebuilt()
        assert {i.id for i in rebuilt.incidents()} == {i.id for i in streamed.incidents()}

    def test_a_rebuild_keeps_the_grouping(self) -> None:
        streamed, rebuilt = self._streamed_then_rebuilt()
        assert {frozenset(i.alert_ids) for i in rebuilt.incidents()} == {
            frozenset(i.alert_ids) for i in streamed.incidents()
        }

    def test_load_restores_seed_and_status(self) -> None:
        stored = incident("INC-stored", status=IncidentStatus.TRIAGED)
        engine = CorrelationEngine()
        engine.load([stored])
        engine.rebuild([alert("a1", 0, host="ws-01"), alert("a2", 60, host="ws-01")])
        rebuilt = engine.incidents()[0]
        assert rebuilt.id == "INC-stored"
        assert rebuilt.seed_alert_id == "a1"
        assert rebuilt.status is IncidentStatus.TRIAGED

    def test_an_incident_left_with_no_alerts_is_reported_as_removed(self) -> None:
        engine = CorrelationEngine()
        engine.load([incident("INC-stale", alert_ids=["gone-1", "gone-2"], seed_alert_id="gone-1")])
        engine.rebuild([alert("b1", 0, host="x")])
        assert "INC-stale" in engine.removed_ids
        assert "INC-stale" not in {i.id for i in engine.incidents()}

    def test_an_absorbed_incident_is_reported_as_removed(self) -> None:
        engine = CorrelationEngine()
        engine.add(alert("a1", 0, host="ws-01"))
        absorbed = engine.add(alert("a2", 60, user="u"))
        engine.add(alert("a3", 120, host="ws-01", user="u"))
        assert absorbed.id in engine.removed_ids

    async def test_delete_many_removes_orphans(self) -> None:
        repo = InMemoryIncidentRepository()
        await repo.save(incident("INC-keep", alert_ids=["a1"], seed_alert_id="a1"))
        await repo.save(incident("INC-drop", alert_ids=["a2"], seed_alert_id="a2"))
        assert await repo.delete_many(["INC-drop"]) == 1
        assert await repo.count() == 1
        assert await repo.get("INC-drop") is None

    async def test_delete_many_of_an_absent_id_is_harmless(self) -> None:
        repo = InMemoryIncidentRepository()
        assert await repo.delete_many(["INC-never-existed"]) == 0

    async def test_delete_many_of_nothing_is_harmless(self) -> None:
        assert await InMemoryIncidentRepository().delete_many([]) == 0

    async def test_a_full_round_trip_leaves_no_orphans(self) -> None:
        """The end-to-end shape of the bug: stream, then rebuild, then count."""
        alerts = [
            alert("a1", 0, host="ws-01"),
            alert("a2", 60, host="ws-01"),
            alert("a3", 120, user="u"),
            alert("a4", 180, user="u"),
        ]
        repo = InMemoryIncidentRepository()
        worker = CorrelationWorker(repo)
        await worker.handle_alerts([alerts[2], alerts[0], alerts[3], alerts[1]])
        streamed_ids = {i.id for i in await repo.list_incidents()}
        assert len(streamed_ids) == 2

        engine = CorrelationEngine()
        engine.load(await repo.list_incidents(limit=1000))
        rebuilt = engine.rebuild(alerts)
        await repo.save_many(rebuilt)
        await repo.delete_many(
            [i for i in engine.removed_ids if i not in {x.id for x in rebuilt}]
        )

        assert await repo.count() == 2
        assert {i.id for i in await repo.list_incidents()} == streamed_ids
        stored = await repo.list_incidents()
        assert sum(i.alert_count for i in stored) == 4
