"""The incremental engine: merges, stable ids, and agreement with a rebuild."""

from __future__ import annotations

import random
from datetime import UTC, datetime, timedelta

import pytest

from triage.correlate.engine import CorrelationEngine, assemble_incident, assemble_incidents
from triage.correlate.entities import CorrelationPolicy, SuppressionReason
from triage.correlate.models import IncidentStatus, incident_id_for
from triage.correlate.partition import partition
from triage.correlate.techniques import StaticTechniqueResolver
from triage.schemas.alert import Alert, Severity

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


def signature(incidents: list) -> frozenset[frozenset[str]]:
    return frozenset(frozenset(inc.alert_ids) for inc in incidents)


class TestIncidentId:
    def test_the_id_is_derived_from_the_seed(self) -> None:
        assert incident_id_for("a1") == incident_id_for("a1")
        assert incident_id_for("a1") != incident_id_for("a2")

    def test_the_id_looks_like_an_incident_id(self) -> None:
        assert incident_id_for("a1").startswith("INC-")
        assert len(incident_id_for("a1")) == len("INC-") + 12

    def test_an_empty_seed_is_rejected(self) -> None:
        with pytest.raises(ValueError, match="seed_alert_id is required"):
            incident_id_for("")


class TestAssembly:
    def test_fields_are_derived_from_the_alerts(self) -> None:
        alerts = [
            alert("a1", 0, host="ws-01", severity=Severity.LOW),
            alert("a2", 600, host="ws-01", severity=Severity.CRITICAL),
        ]
        incident = assemble_incident(alerts)
        assert incident.alert_ids == ["a1", "a2"]
        assert incident.first_seen == BASE
        assert incident.last_seen == BASE + timedelta(seconds=600)
        assert incident.max_severity is Severity.CRITICAL
        assert incident.status is IncidentStatus.OPEN
        assert incident.seed_alert_id == "a1"

    def test_the_seed_is_the_earliest_alert(self) -> None:
        incident = assemble_incident([alert("zzz", 0), alert("aaa", 60)])
        assert incident.seed_alert_id == "zzz"

    def test_a_tie_on_time_breaks_on_id(self) -> None:
        incident = assemble_incident([alert("zzz", 0), alert("aaa", 0)])
        assert incident.seed_alert_id == "aaa"

    def test_an_incident_needs_at_least_one_alert(self) -> None:
        with pytest.raises(ValueError, match="at least one alert"):
            assemble_incident([])

    def test_techniques_are_resolved_with_tactics(self) -> None:
        resolver = StaticTechniqueResolver({"T1003.001": ("LSASS Memory", ("credential-access",))})
        incident = assemble_incident(
            [alert("a1", 0, mitre_techniques=["T1003.001"])], resolver=resolver
        )
        assert incident.techniques[0].name == "LSASS Memory"
        assert incident.techniques[0].tactics == ("credential-access",)
        assert incident.tactics == ("credential-access",)

    def test_an_unresolvable_technique_keeps_its_id(self) -> None:
        incident = assemble_incident(
            [alert("a1", 0, mitre_techniques=["T9999"])],
            resolver=StaticTechniqueResolver({}),
        )
        assert incident.techniques[0].technique_id == "T9999"
        assert incident.techniques[0].name is None

    def test_techniques_are_de_duplicated_across_alerts(self) -> None:
        alerts = [
            alert("a1", 0, host="h", mitre_techniques=["T1059.001"]),
            alert("a2", 30, host="h", mitre_techniques=["T1059.001", "T1105"]),
        ]
        incident = assemble_incident(alerts)
        assert [t.technique_id for t in incident.techniques] == ["T1059.001", "T1105"]

    def test_ignored_entities_are_recorded_with_reason_and_degree(self) -> None:
        alerts = [
            alert("a1", 0, host="ws-01", dst_ip="8.8.8.8"),
            alert("a2", 30, host="ws-01", dst_ip="8.8.8.8"),
        ]
        result = partition(alerts)
        incident = assemble_incidents(alerts, result)[0]
        recorded = {item.key: item for item in incident.ignored_entities}
        assert "ip:8.8.8.8" in recorded
        assert recorded["ip:8.8.8.8"].reason is SuppressionReason.DENYLIST
        assert recorded["ip:8.8.8.8"].degree == 2

    def test_linking_entities_are_recorded(self) -> None:
        alerts = [alert("a1", 0, host="ws-01"), alert("a2", 30, host="ws-01")]
        incident = assemble_incidents(alerts, partition(alerts))[0]
        assert incident.entities == ["host:ws-01"]

    def test_an_entity_that_did_not_link_is_not_listed_as_linking(self) -> None:
        """A host present on only one alert drew no edge."""
        alerts = [alert("a1", 0, host="ws-01", user="u"), alert("a2", 30, user="u")]
        incident = assemble_incidents(alerts, partition(alerts))[0]
        assert incident.entities == ["user:u"]

    def test_duplicate_alert_ids_are_rejected(self) -> None:
        from triage.correlate.models import Incident

        with pytest.raises(ValueError, match="duplicate alert ids"):
            Incident(id="INC-1", seed_alert_id="a1", alert_ids=["a1", "a1"])


class TestIncrementalBasics:
    def test_one_alert_makes_one_incident(self) -> None:
        engine = CorrelationEngine()
        incident = engine.add(alert("a1"))
        assert incident.alert_ids == ["a1"]
        assert engine.alert_count == 1

    def test_a_linked_alert_joins_the_existing_incident(self) -> None:
        engine = CorrelationEngine()
        first = engine.add(alert("a1", 0, host="ws-01"))
        second = engine.add(alert("a2", 60, host="ws-01"))
        assert first.id == second.id
        assert second.alert_ids == ["a1", "a2"]
        assert len(engine.incidents()) == 1

    def test_an_unrelated_alert_starts_its_own_incident(self) -> None:
        engine = CorrelationEngine()
        engine.add(alert("a1", 0, host="ws-01"))
        engine.add(alert("a2", 60, host="ws-02"))
        assert len(engine.incidents()) == 2

    def test_re_adding_an_alert_changes_nothing(self) -> None:
        engine = CorrelationEngine()
        one = alert("a1", 0, host="ws-01")
        first = engine.add(one)
        second = engine.add(one)
        assert first.id == second.id
        assert engine.alert_count == 1
        assert len(engine.incidents()) == 1

    def test_incident_for_alert_resolves(self) -> None:
        engine = CorrelationEngine()
        engine.add(alert("a1", 0, host="ws-01"))
        found = engine.incident_for_alert("a1")
        assert found is not None
        assert "a1" in found.alert_ids

    def test_incident_for_an_unknown_alert_is_none(self) -> None:
        assert CorrelationEngine().incident_for_alert("nope") is None


class TestMerging:
    def test_a_bridging_alert_merges_two_incidents(self) -> None:
        """The brief's case: one id survives, the other is recorded."""
        engine = CorrelationEngine()
        left = engine.add(alert("a1", 0, host="ws-01"))
        right = engine.add(alert("a2", 60, user="j.rivera"))
        assert left.id != right.id
        assert len(engine.incidents()) == 2

        merged = engine.add(alert("a3", 120, host="ws-01", user="j.rivera"))

        assert len(engine.incidents()) == 1
        assert merged.alert_ids == ["a1", "a2", "a3"]
        # One id survives...
        assert merged.id in {left.id, right.id}
        # ...and the other is recorded on it.
        absorbed = ({left.id, right.id} - {merged.id}).pop()
        assert absorbed in merged.merged_ids

    def test_the_surviving_id_is_the_one_seeded_by_the_earliest_alert(self) -> None:
        engine = CorrelationEngine()
        first = engine.add(alert("a1", 0, host="ws-01"))
        engine.add(alert("a2", 60, user="u"))
        merged = engine.add(alert("a3", 120, host="ws-01", user="u"))
        assert merged.id == first.id
        assert merged.seed_alert_id == "a1"

    def test_an_absorbed_id_still_resolves(self) -> None:
        """Anything that cited the old id has to keep landing."""
        engine = CorrelationEngine()
        engine.add(alert("a1", 0, host="ws-01"))
        right = engine.add(alert("a2", 60, user="u"))
        merged = engine.add(alert("a3", 120, host="ws-01", user="u"))
        assert engine.resolve_id(right.id) == merged.id

    def test_a_merge_is_reported(self) -> None:
        engine = CorrelationEngine()
        engine.add(alert("a1", 0, host="ws-01"))
        engine.add(alert("a2", 60, user="u"))
        engine.add(alert("a3", 120, host="ws-01", user="u"))
        assert len(engine.merges) == 1

    def test_a_three_way_merge_records_both_absorbed_ids(self) -> None:
        engine = CorrelationEngine()
        a = engine.add(alert("a1", 0, host="h1"))
        b = engine.add(alert("a2", 30, host="h2"))
        c = engine.add(alert("a3", 60, host="h3"))
        assert len({a.id, b.id, c.id}) == 3
        merged = engine.add(alert("a4", 90, host="h1", user="u"))
        merged = engine.add(alert("a5", 120, host="h2", user="u"))
        merged = engine.add(alert("a6", 150, host="h3", user="u"))
        assert len(engine.incidents()) == 1
        assert len(merged.merged_ids) == 2
        assert merged.id == a.id

    def test_merged_ids_do_not_contain_the_survivor(self) -> None:
        engine = CorrelationEngine()
        engine.add(alert("a1", 0, host="ws-01"))
        engine.add(alert("a2", 60, user="u"))
        merged = engine.add(alert("a3", 120, host="ws-01", user="u"))
        assert merged.id not in merged.merged_ids

    def test_the_id_survives_further_growth(self) -> None:
        engine = CorrelationEngine()
        first = engine.add(alert("a1", 0, host="ws-01"))
        for index in range(2, 8):
            engine.add(alert(f"a{index}", index * 30, host="ws-01"))
        assert engine.incidents()[0].id == first.id

    def test_an_alert_arriving_before_the_seed_does_not_rename_the_incident(self) -> None:
        """A stable id cannot depend on what arrives next."""
        engine = CorrelationEngine()
        first = engine.add(alert("a5", 300, host="ws-01"))
        grown = engine.add(alert("a0", 0, host="ws-01"))
        assert grown.id == first.id
        assert "a0" in grown.alert_ids


class TestIncrementalEqualsBatch:
    def _alerts(self) -> list[Alert]:
        return [
            alert("a1", 0, host="ws-01", user="j.rivera"),
            alert("a2", 60, host="ws-01"),
            alert("a3", 120, user="j.rivera", dst_ip="203.0.113.9"),
            alert("a4", 180, dst_ip="203.0.113.9"),
            alert("a5", 9000, host="ws-99"),
            alert("a6", 9060, host="ws-99"),
            alert("a7", 400, host="ws-50", dst_ip="8.8.8.8"),
            alert("a8", 460, host="ws-51", dst_ip="8.8.8.8"),
        ]

    def test_in_order_matches_a_batch_partition(self) -> None:
        alerts = self._alerts()
        engine = CorrelationEngine()
        engine.add_many(alerts)
        assert signature(engine.incidents()) == partition(alerts).signature

    def test_reverse_order_matches_a_batch_partition(self) -> None:
        alerts = self._alerts()
        engine = CorrelationEngine()
        engine.add_many(reversed(alerts))
        assert signature(engine.incidents()) == partition(alerts).signature

    @pytest.mark.parametrize("seed", [0, 1, 2, 3, 4, 5, 6, 7, 8, 9])
    def test_any_arrival_order_matches(self, seed: int) -> None:
        alerts = self._alerts()
        shuffled = list(alerts)
        random.Random(seed).shuffle(shuffled)
        engine = CorrelationEngine()
        engine.add_many(shuffled)
        assert signature(engine.incidents()) == partition(alerts).signature

    def test_out_of_order_equals_in_order(self) -> None:
        alerts = self._alerts()
        forward = CorrelationEngine()
        forward.add_many(sorted(alerts, key=lambda a: a.ts))
        backward = CorrelationEngine()
        backward.add_many(sorted(alerts, key=lambda a: a.ts, reverse=True))
        assert signature(forward.incidents()) == signature(backward.incidents())

    def test_replaying_every_alert_twice_changes_nothing(self) -> None:
        alerts = self._alerts()
        engine = CorrelationEngine()
        engine.add_many(alerts)
        before = signature(engine.incidents())
        ids_before = {inc.id for inc in engine.incidents()}

        engine.add_many(alerts)

        assert signature(engine.incidents()) == before
        assert {inc.id for inc in engine.incidents()} == ids_before
        assert engine.alert_count == len(alerts)

    def test_a_rebuild_reproduces_the_incremental_grouping(self) -> None:
        alerts = self._alerts()
        engine = CorrelationEngine()
        engine.add_many(alerts)
        before = signature(engine.incidents())
        engine.rebuild()
        assert signature(engine.incidents()) == before

    def test_a_rebuild_preserves_incident_ids(self) -> None:
        alerts = self._alerts()
        engine = CorrelationEngine()
        engine.add_many(alerts)
        ids_before = {inc.id for inc in engine.incidents()}
        engine.rebuild()
        assert {inc.id for inc in engine.incidents()} == ids_before


class TestDegreeCapCrossingMidStream:
    """The hard case for an incremental correlator.

    An entity under the cap links alerts; a later alert pushes it over, and the
    grouping it produced is no longer supported. Leaving the merge in place
    would be a wrong merge, so the engine splits and says so.
    """

    #: Three alerts a side. With a cap of 5 the shared account links the first
    #: five, and the sixth pushes it to degree 6 - over the cap.
    def _hub_alerts(self) -> list[Alert]:
        left = [alert(f"L{i}", i * 10, host="ws-left", user="svc_monitor") for i in range(3)]
        right = [alert(f"R{i}", i * 10 + 5, host="ws-right", user="svc_monitor") for i in range(3)]
        return [left[0], left[1], left[2], right[0], right[1], right[2]]

    def test_crossing_the_cap_splits_the_wrongly_merged_incident(self) -> None:
        policy = CorrelationPolicy(degree_cap=5)
        engine = CorrelationEngine(policy=policy)
        alerts = self._hub_alerts()

        engine.add_many(alerts[:5])
        assert len(engine.incidents()) == 1, "precondition: the hub has merged them"

        engine.add(alerts[5])

        assert signature(engine.incidents()) == partition(alerts, policy).signature
        assert len(engine.incidents()) == 2

    def test_a_split_is_recorded(self) -> None:
        policy = CorrelationPolicy(degree_cap=5)
        engine = CorrelationEngine(policy=policy)
        engine.add_many(self._hub_alerts())
        assert engine.splits, "the engine must report that it un-merged"

    @pytest.mark.parametrize("seed", [0, 1, 2, 3, 4])
    def test_the_final_answer_is_order_independent_even_with_a_crossing(self, seed: int) -> None:
        policy = CorrelationPolicy(degree_cap=5)
        alerts = self._hub_alerts()
        shuffled = list(alerts)
        random.Random(seed).shuffle(shuffled)
        engine = CorrelationEngine(policy=policy)
        engine.add_many(shuffled)
        assert signature(engine.incidents()) == partition(alerts, policy).signature


class TestEngineRebuild:
    def test_rebuild_accepts_a_fresh_alert_set(self) -> None:
        engine = CorrelationEngine()
        engine.add_many([alert("a1", 0, host="h"), alert("a2", 30, host="h")])
        replacement = [alert("b1", 0, host="x"), alert("b2", 30, host="y")]
        engine.rebuild(replacement)
        assert engine.alert_count == 2
        assert signature(engine.incidents()) == partition(replacement).signature

    def test_rebuilding_an_empty_engine_is_harmless(self) -> None:
        engine = CorrelationEngine()
        assert engine.rebuild() == []


class TestTechniquesAcrossAnIncident:
    def test_tactics_are_collected_from_every_alert(self) -> None:
        resolver = StaticTechniqueResolver(
            {
                "T1566.001": ("Spearphishing Attachment", ("initial-access",)),
                "T1003.001": ("LSASS Memory", ("credential-access",)),
            }
        )
        engine = CorrelationEngine(resolver=resolver)
        engine.add(alert("a1", 0, host="h", mitre_techniques=["T1566.001"]))
        incident = engine.add(alert("a2", 60, host="h", mitre_techniques=["T1003.001"]))
        assert set(incident.tactics) == {"initial-access", "credential-access"}
