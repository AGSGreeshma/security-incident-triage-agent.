"""The correlation algorithm: linking, windows, noise control, determinism."""

from __future__ import annotations

import random
from datetime import UTC, datetime, timedelta

import pytest

from triage.correlate.entities import CorrelationPolicy, SuppressionReason
from triage.correlate.partition import explain, partition
from triage.correlate.unionfind import UnionFind
from triage.schemas.alert import Alert, Severity

BASE = datetime(2026, 3, 14, 9, 0, 0, tzinfo=UTC)


def alert(alert_id: str, offset_seconds: float = 0.0, **fields: object) -> Alert:
    payload: dict[str, object] = {
        "id": alert_id,
        "ts": BASE + timedelta(seconds=offset_seconds),
        "source": "sysmon",
        "rule": "test rule",
    }
    payload.update(fields)
    return Alert(**payload)  # type: ignore[arg-type]


def grouping(result: object) -> set[frozenset[str]]:
    return {frozenset(component) for component in result.components}  # type: ignore[attr-defined]


class TestUnionFind:
    def test_singletons_start_apart(self) -> None:
        finder = UnionFind(["a", "b"])
        assert not finder.connected("a", "b")

    def test_union_joins(self) -> None:
        finder = UnionFind(["a", "b"])
        finder.union("a", "b")
        assert finder.connected("a", "b")

    def test_union_reports_survivor_and_absorbed(self) -> None:
        finder = UnionFind(["a", "b"])
        assert finder.union("b", "a") == ("a", "b")

    def test_a_repeated_union_reports_nothing(self) -> None:
        finder = UnionFind(["a", "b"])
        finder.union("a", "b")
        assert finder.union("a", "b") is None

    def test_the_smaller_key_always_wins(self) -> None:
        """Roots must not depend on which direction the union came from."""
        left = UnionFind(["a", "b", "c"])
        left.union("a", "b")
        left.union("b", "c")
        right = UnionFind(["a", "b", "c"])
        right.union("c", "b")
        right.union("b", "a")
        assert left.find("c") == right.find("a") == "a"

    def test_components_are_sorted_deterministically(self) -> None:
        finder = UnionFind(["z", "m", "a"])
        finder.union("z", "a")
        assert finder.components() == [["a", "z"], ["m"]]

    def test_transitive_closure(self) -> None:
        finder = UnionFind(["a", "b", "c", "d"])
        finder.union("a", "b")
        finder.union("c", "d")
        assert not finder.connected("a", "d")
        finder.union("b", "c")
        assert finder.connected("a", "d")
        assert finder.size("a") == 4

    def test_find_on_an_unknown_key_raises(self) -> None:
        with pytest.raises(KeyError):
            UnionFind(["a"]).find("missing")

    def test_a_long_chain_does_not_recurse(self) -> None:
        keys = [f"a{i:05d}" for i in range(5000)]
        finder = UnionFind(keys)
        for earlier, later in zip(keys, keys[1:], strict=False):
            finder.union(earlier, later)
        assert finder.size("a04999") == 5000


class TestLinking:
    def test_a_shared_entity_inside_the_window_links(self) -> None:
        alerts = [alert("a1", 0, host="ws-01"), alert("a2", 60, host="ws-01")]
        assert grouping(partition(alerts)) == {frozenset({"a1", "a2"})}

    def test_outside_the_window_does_not_link(self) -> None:
        alerts = [alert("a1", 0, host="ws-01"), alert("a2", 1801, host="ws-01")]
        assert grouping(partition(alerts)) == {frozenset({"a1"}), frozenset({"a2"})}

    def test_exactly_on_the_window_boundary_links(self) -> None:
        """The window is inclusive; a gap *equal* to it is still a link."""
        alerts = [alert("a1", 0, host="ws-01"), alert("a2", 1800, host="ws-01")]
        assert grouping(partition(alerts)) == {frozenset({"a1", "a2"})}

    def test_no_shared_entity_does_not_link(self) -> None:
        alerts = [alert("a1", 0, host="ws-01"), alert("a2", 10, host="ws-02")]
        assert grouping(partition(alerts)) == {frozenset({"a1"}), frozenset({"a2"})}

    def test_an_alert_with_no_entities_stands_alone(self) -> None:
        alerts = [alert("a1", 0, host="ws-01"), alert("a2", 10)]
        assert frozenset({"a2"}) in grouping(partition(alerts))

    @pytest.mark.parametrize(
        ("field", "value", "other"),
        [
            ("host", "ws-01", "ws-02"),
            ("user", "j.rivera", "a.other"),
            ("src_ip", "203.0.113.5", "203.0.113.6"),
            ("dst_ip", "203.0.113.5", "203.0.113.6"),
            ("domain", "evil.example", "good.example"),
        ],
    )
    def test_every_entity_kind_links(self, field: str, value: str, other: str) -> None:
        same = [alert("a1", 0, **{field: value}), alert("a2", 30, **{field: value})]
        assert grouping(partition(same)) == {frozenset({"a1", "a2"})}
        apart = [alert("a1", 0, **{field: value}), alert("a2", 30, **{field: other})]
        assert len(grouping(partition(apart))) == 2

    def test_a_file_hash_links(self) -> None:
        digest = "c" * 64
        alerts = [
            alert("a1", 0, hashes={"sha256": digest}),
            alert("a2", 30, hashes={"sha256": digest}),
        ]
        assert grouping(partition(alerts)) == {frozenset({"a1", "a2"})}

    def test_a_src_ip_links_to_a_dst_ip(self) -> None:
        """One sensor's source is another's destination."""
        alerts = [alert("a1", 0, src_ip="10.10.50.25"), alert("a2", 30, dst_ip="10.10.50.25")]
        assert grouping(partition(alerts)) == {frozenset({"a1", "a2"})}

    def test_chaining_spans_more_than_one_window(self) -> None:
        """A campaign in steps is one story, however long it runs."""
        alerts = [alert(f"a{i}", i * 1500, host="ws-01") for i in range(6)]
        assert len(grouping(partition(alerts))) == 1

    def test_a_gap_in_the_chain_splits_it(self) -> None:
        alerts = [
            alert("a1", 0, host="ws-01"),
            alert("a2", 100, host="ws-01"),
            alert("a3", 5000, host="ws-01"),
            alert("a4", 5100, host="ws-01"),
        ]
        assert grouping(partition(alerts)) == {
            frozenset({"a1", "a2"}),
            frozenset({"a3", "a4"}),
        }

    def test_transitive_linking_through_different_entities(self) -> None:
        alerts = [
            alert("a1", 0, host="ws-01"),
            alert("a2", 60, host="ws-01", user="j.rivera"),
            alert("a3", 120, user="j.rivera"),
        ]
        assert grouping(partition(alerts)) == {frozenset({"a1", "a2", "a3"})}

    def test_window_is_configurable(self) -> None:
        alerts = [alert("a1", 0, host="ws-01"), alert("a2", 600, host="ws-01")]
        assert len(grouping(partition(alerts, CorrelationPolicy(window_seconds=300)))) == 2
        assert len(grouping(partition(alerts, CorrelationPolicy(window_seconds=900)))) == 1

    def test_an_empty_input_yields_no_components(self) -> None:
        assert partition([]).components == []

    def test_links_record_the_entity_and_the_gap(self) -> None:
        result = partition([alert("a1", 0, host="ws-01"), alert("a2", 90, host="ws-01")])
        assert len(result.links) == 1
        assert result.links[0].entity == "host:ws-01"
        assert result.links[0].gap_seconds == 90.0


class TestNoiseControl:
    def test_a_denied_entity_does_not_link(self) -> None:
        alerts = [alert("a1", 0, dst_ip="8.8.8.8"), alert("a2", 30, dst_ip="8.8.8.8")]
        result = partition(alerts)
        assert len(grouping(result)) == 2
        assert result.suppressed["ip:8.8.8.8"] is SuppressionReason.DENYLIST

    def test_a_denied_entity_does_not_block_a_good_one(self) -> None:
        """Suppression removes one edge, it does not disqualify the alerts."""
        alerts = [
            alert("a1", 0, host="ws-01", dst_ip="8.8.8.8"),
            alert("a2", 30, host="ws-01", dst_ip="8.8.8.8"),
        ]
        assert grouping(partition(alerts)) == {frozenset({"a1", "a2"})}

    def test_a_shared_service_account_denied_by_config_stops_linking(self) -> None:
        policy = CorrelationPolicy(deny={"user:svc_monitor"})
        alerts = [alert("a1", 0, user="svc_monitor"), alert("a2", 30, user="svc_monitor")]
        assert len(grouping(partition(alerts, policy))) == 2

    def test_the_degree_cap_stops_a_hub_merging_unrelated_incidents(self) -> None:
        """The headline case: one shared account must not fuse the estate.

        Two self-contained incidents, each on its own host, plus a monitoring
        account that touches every alert in both. Without a cap the account
        chains all of them into one blob.
        """
        left = [alert(f"L{i}", i * 10, host="ws-left", user="svc_monitor") for i in range(5)]
        right = [alert(f"R{i}", i * 10 + 5, host="ws-right", user="svc_monitor") for i in range(5)]
        alerts = left + right

        fused = partition(alerts, CorrelationPolicy(degree_cap=100))
        assert len(grouping(fused)) == 1, "no cap should merge them - guard for the test itself"

        # Cap sits above each host's degree (5) and below the account's (10),
        # so the hub is suppressed while the real links survive.
        capped = partition(alerts, CorrelationPolicy(degree_cap=5))
        assert grouping(capped) == {
            frozenset({f"L{i}" for i in range(5)}),
            frozenset({f"R{i}" for i in range(5)}),
        }
        assert capped.suppressed["user:svc_monitor"] is SuppressionReason.DEGREE_CAP
        assert capped.degrees["user:svc_monitor"] == 10

    def test_the_cap_counts_distinct_alerts_not_repeats(self) -> None:
        one = alert("a1", 0, host="hub")
        result = partition([one, one, one], CorrelationPolicy(degree_cap=2))
        assert "host:hub" not in result.suppressed

    def test_an_allow_listed_hub_still_links(self) -> None:
        alerts = [alert(f"a{i}", i * 10, user="svc_monitor") for i in range(10)]
        policy = CorrelationPolicy(degree_cap=3, allow={"user:svc_monitor"})
        assert len(grouping(partition(alerts, policy))) == 1

    def test_suppressed_entities_are_reported_with_their_degree(self) -> None:
        alerts = [alert(f"a{i}", i * 10, user="svc_monitor") for i in range(9)]
        result = partition(alerts, CorrelationPolicy(degree_cap=4))
        assert result.suppressed == {"user:svc_monitor": SuppressionReason.DEGREE_CAP}
        assert result.degrees["user:svc_monitor"] == 9

    def test_a_gateway_hub_does_not_merge_two_incidents(self) -> None:
        """Gateways cannot be enumerated, so the cap is what catches them."""
        left = [alert(f"L{i}", i * 5, host="ws-left", dst_ip="10.0.0.1") for i in range(4)]
        right = [alert(f"R{i}", i * 5 + 2, host="ws-right", dst_ip="10.0.0.1") for i in range(4)]
        result = partition(left + right, CorrelationPolicy(degree_cap=5))
        assert len(grouping(result)) == 2
        assert result.suppressed["ip:10.0.0.1"] is SuppressionReason.DEGREE_CAP

    def test_known_common_entities_are_suppressed_without_configuration(self) -> None:
        alerts = [
            alert("a1", 0, user="SYSTEM", dst_ip="1.1.1.1"),
            alert("a2", 30, user="SYSTEM", dst_ip="1.1.1.1"),
        ]
        result = partition(alerts)
        assert len(grouping(result)) == 2
        assert set(result.suppressed) == {"user:system", "ip:1.1.1.1"}


class TestDeterminism:
    """Idempotence and order independence, which hold by construction."""

    def _mixed_alerts(self) -> list[Alert]:
        return [
            alert("a1", 0, host="ws-01", user="j.rivera"),
            alert("a2", 60, host="ws-01"),
            alert("a3", 120, user="j.rivera", dst_ip="203.0.113.9"),
            alert("a4", 180, dst_ip="203.0.113.9"),
            alert("a5", 9000, host="ws-99"),
            alert("a6", 9060, host="ws-99"),
            alert("a7", 400, host="ws-50", dst_ip="8.8.8.8"),
        ]

    def test_running_twice_gives_the_same_answer(self) -> None:
        alerts = self._mixed_alerts()
        first, second = partition(alerts), partition(alerts)
        assert first.components == second.components
        assert first.suppressed == second.suppressed

    def test_replaying_the_same_alerts_twice_changes_nothing(self) -> None:
        """Duplicate delivery must not alter the grouping."""
        alerts = self._mixed_alerts()
        assert partition(alerts).signature == partition(alerts + alerts).signature

    def test_reversed_input_gives_the_same_answer(self) -> None:
        alerts = self._mixed_alerts()
        assert partition(alerts).signature == partition(list(reversed(alerts))).signature

    @pytest.mark.parametrize("seed", [0, 1, 2, 3, 4, 5, 6, 7])
    def test_any_shuffle_gives_the_same_answer(self, seed: int) -> None:
        alerts = self._mixed_alerts()
        expected = partition(alerts)
        shuffled = list(alerts)
        random.Random(seed).shuffle(shuffled)
        actual = partition(shuffled)
        assert actual.components == expected.components
        assert actual.signature == expected.signature

    def test_out_of_order_arrival_matches_in_order(self) -> None:
        """Same alerts, worst-case order: identical components."""
        alerts = self._mixed_alerts()
        in_order = partition(sorted(alerts, key=lambda a: a.ts))
        out_of_order = partition(sorted(alerts, key=lambda a: a.ts, reverse=True))
        assert in_order.signature == out_of_order.signature

    def test_the_link_list_is_reproducible(self) -> None:
        alerts = self._mixed_alerts()
        first = [(link.left, link.right, link.entity) for link in partition(alerts).links]
        shuffled = list(alerts)
        random.Random(99).shuffle(shuffled)
        second = [(link.left, link.right, link.entity) for link in partition(shuffled).links]
        assert first == second


class TestExplain:
    def test_explains_why_two_alerts_are_together(self) -> None:
        alerts = [
            alert("a1", 0, host="ws-01"),
            alert("a2", 60, host="ws-01", user="j.rivera"),
            alert("a3", 120, user="j.rivera"),
        ]
        result = partition(alerts)
        path = explain(result, "a1", "a3")
        assert [link.entity for link in path] == ["host:ws-01", "user:j.rivera"]

    def test_unconnected_alerts_explain_to_nothing(self) -> None:
        result = partition([alert("a1", 0, host="ws-01"), alert("a2", 30, host="ws-02")])
        assert explain(result, "a1", "a2") == []


class TestComponentLookup:
    def test_component_for_finds_the_group(self) -> None:
        result = partition([alert("a1", 0, host="h"), alert("a2", 30, host="h")])
        assert result.component_for("a1") == ["a1", "a2"]

    def test_component_for_an_unknown_alert_raises(self) -> None:
        with pytest.raises(KeyError):
            partition([alert("a1")]).component_for("nope")


class TestSeverityAndEntitiesAreNotLinkKeys:
    def test_severity_does_not_link(self) -> None:
        alerts = [
            alert("a1", 0, severity=Severity.CRITICAL),
            alert("a2", 30, severity=Severity.CRITICAL),
        ]
        assert len(grouping(partition(alerts))) == 2

    def test_source_does_not_link(self) -> None:
        alerts = [alert("a1", 0, source="zeek"), alert("a2", 30, source="zeek")]
        assert len(grouping(partition(alerts))) == 2

    def test_technique_does_not_link(self) -> None:
        """Two hosts running the same technique are not one incident."""
        alerts = [
            alert("a1", 0, mitre_techniques=["T1059.001"]),
            alert("a2", 30, mitre_techniques=["T1059.001"]),
        ]
        assert len(grouping(partition(alerts))) == 2
