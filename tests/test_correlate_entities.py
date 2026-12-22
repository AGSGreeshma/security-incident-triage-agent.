"""Entity extraction and the policy that decides what may link."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from triage.correlate.entities import (
    DEFAULT_DEGREE_CAP,
    CorrelationPolicy,
    Entity,
    EntityKind,
    SuppressionReason,
    degrees,
    entity_index,
    extract_entities,
)
from triage.schemas.alert import Alert

TS = datetime(2026, 3, 14, 9, 0, 0, tzinfo=UTC)


def alert(alert_id: str = "a1", **fields: object) -> Alert:
    payload: dict[str, object] = {
        "id": alert_id,
        "ts": TS,
        "source": "sysmon",
        "rule": "test rule",
    }
    payload.update(fields)
    return Alert(**payload)  # type: ignore[arg-type]


class TestEntity:
    def test_key_is_kind_and_value(self) -> None:
        assert Entity(kind=EntityKind.HOST, value="WS-01").key == "host:ws-01"

    def test_values_are_lowercased_and_stripped(self) -> None:
        assert Entity(kind=EntityKind.USER, value="  J.Rivera  ").value == "j.rivera"

    def test_entities_are_hashable_and_compare_by_value(self) -> None:
        left = Entity(kind=EntityKind.IP, value="10.0.0.1")
        right = Entity(kind=EntityKind.IP, value="10.0.0.1")
        assert left == right
        assert len({left, right}) == 1

    def test_same_value_under_different_kinds_is_a_different_entity(self) -> None:
        host = Entity(kind=EntityKind.HOST, value="shared")
        user = Entity(kind=EntityKind.USER, value="shared")
        assert host != user
        assert len({host, user}) == 2

    def test_parse_round_trips_a_key(self) -> None:
        assert Entity.parse("ip:10.0.0.1").key == "ip:10.0.0.1"

    def test_parse_keeps_colons_in_the_value(self) -> None:
        # IPv6 and Windows paths both contain colons.
        assert Entity.parse("ip:2001:db8::1").value == "2001:db8::1"

    def test_parse_rejects_a_bare_value(self) -> None:
        with pytest.raises(ValueError, match="not an entity key"):
            Entity.parse("10.0.0.1")

    def test_parse_rejects_an_unknown_kind(self) -> None:
        with pytest.raises(ValueError):
            Entity.parse("process:evil.exe")

    def test_an_empty_value_is_rejected(self) -> None:
        with pytest.raises(ValidationError):
            Entity(kind=EntityKind.HOST, value="")


class TestExtraction:
    def test_pulls_the_five_kinds(self) -> None:
        found = extract_entities(
            alert(
                host="WS-FIN-07",
                user="j.rivera",
                src_ip="10.0.0.5",
                dst_ip="185.220.101.47",
                domain="Evil.Example",
                hashes={"sha256": "a" * 64},
            )
        )
        assert {e.key for e in found} == {
            "host:ws-fin-07",
            "user:j.rivera",
            "ip:10.0.0.5",
            "ip:185.220.101.47",
            "domain:evil.example",
            f"hash:{'a' * 64}",
        }

    def test_private_ips_are_entities(self) -> None:
        """Internal pivots are the substance of lateral movement."""
        found = {e.key for e in extract_entities(alert(src_ip="10.10.50.25"))}
        assert "ip:10.10.50.25" in found

    @pytest.mark.parametrize(
        "address",
        ["127.0.0.1", "::1", "169.254.1.1", "0.0.0.0", "224.0.0.251", "255.255.255.255"],
    )
    def test_addresses_identifying_no_machine_are_not_entities(self, address: str) -> None:
        found = {e.key for e in extract_entities(alert(src_ip=address))}
        assert not any(key.startswith("ip:") for key in found), address

    def test_an_alert_with_nothing_shareable_yields_no_entities(self) -> None:
        assert extract_entities(alert()) == frozenset()

    def test_nothing_is_read_from_raw(self) -> None:
        found = extract_entities(
            alert(raw={"host": "SHOULD-NOT-APPEAR", "user": "also-not", "ip": "203.0.113.9"})
        )
        assert found == frozenset()

    def test_the_rule_name_is_not_an_entity(self) -> None:
        found = extract_entities(alert(rule="Scan::Address_Scan", rule_id="zeek:scan"))
        assert found == frozenset()

    def test_both_ips_of_one_alert_are_extracted(self) -> None:
        found = {e.key for e in extract_entities(alert(src_ip="10.0.0.1", dst_ip="10.0.0.2"))}
        assert found == {"ip:10.0.0.1", "ip:10.0.0.2"}

    def test_a_repeated_digest_under_two_names_is_one_entity(self) -> None:
        digest = "b" * 64
        found = extract_entities(alert(hashes={"sha256": digest, "imphash": digest}))
        assert len(found) == 1


class TestIndexing:
    def test_index_groups_alerts_by_entity(self) -> None:
        alerts = [
            alert("a1", host="ws-01"),
            alert("a2", host="ws-01"),
            alert("a3", host="ws-02"),
        ]
        index = entity_index(alerts)
        assert index[Entity(kind=EntityKind.HOST, value="ws-01")] == ["a1", "a2"]
        assert index[Entity(kind=EntityKind.HOST, value="ws-02")] == ["a3"]

    def test_index_is_independent_of_input_order(self) -> None:
        alerts = [alert("a1", host="h"), alert("a2", host="h"), alert("a3", user="u")]
        assert entity_index(alerts) == entity_index(list(reversed(alerts)))

    def test_a_repeated_alert_counts_once(self) -> None:
        one = alert("a1", host="ws-01")
        index = entity_index([one, one, one])
        assert index[Entity(kind=EntityKind.HOST, value="ws-01")] == ["a1"]

    def test_degrees_count_distinct_alerts(self) -> None:
        alerts = [alert(f"a{i}", host="hub") for i in range(7)]
        assert degrees(entity_index(alerts))[Entity(kind=EntityKind.HOST, value="hub")] == 7


class TestPolicy:
    def test_an_ordinary_entity_may_link(self) -> None:
        policy = CorrelationPolicy()
        assert policy.suppression_for(Entity(kind=EntityKind.HOST, value="ws-01"), 3) is None

    @pytest.mark.parametrize(
        "key",
        ["ip:8.8.8.8", "ip:1.1.1.1", "user:system", "user:nt authority\\system", "host:localhost"],
    )
    def test_default_denylist_blocks_known_common_entities(self, key: str) -> None:
        policy = CorrelationPolicy()
        assert policy.suppression_for(Entity.parse(key), 2) is SuppressionReason.DENYLIST

    def test_the_empty_file_digest_is_denied(self) -> None:
        """Every failed read produces it, so it links unrelated alerts."""
        empty_sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        policy = CorrelationPolicy()
        reason = policy.suppression_for(Entity(kind=EntityKind.HASH, value=empty_sha), 9)
        assert reason is SuppressionReason.DENYLIST

    @pytest.mark.parametrize(
        "key",
        ["domain:wpad.gamma.local", "domain:1.0.10.in-addr.arpa", "domain:printer.local"],
    )
    def test_deny_patterns_block_broadcast_name_noise(self, key: str) -> None:
        policy = CorrelationPolicy()
        assert policy.suppression_for(Entity.parse(key), 2) is SuppressionReason.DENY_PATTERN

    def test_a_pattern_does_not_block_a_lookalike(self) -> None:
        policy = CorrelationPolicy()
        assert policy.suppression_for(Entity.parse("domain:wpad-exfil.example"), 2) is None

    def test_degree_cap_blocks_a_hub(self) -> None:
        policy = CorrelationPolicy(degree_cap=5)
        entity = Entity(kind=EntityKind.USER, value="svc_backup")
        assert policy.suppression_for(entity, 5) is None
        assert policy.suppression_for(entity, 6) is SuppressionReason.DEGREE_CAP

    def test_allow_list_beats_the_degree_cap(self) -> None:
        entity = Entity(kind=EntityKind.USER, value="svc_backup")
        policy = CorrelationPolicy(degree_cap=2, allow={"user:svc_backup"})
        assert policy.suppression_for(entity, 500) is None

    def test_denylist_beats_the_allow_list(self) -> None:
        """Two contradictory instructions resolve to the safer one."""
        policy = CorrelationPolicy(deny={"ip:8.8.8.8"}, allow={"ip:8.8.8.8"})
        assert policy.suppression_for(Entity.parse("ip:8.8.8.8"), 2) is SuppressionReason.DENYLIST

    def test_keys_are_compared_case_insensitively(self) -> None:
        policy = CorrelationPolicy(deny={"USER:Svc_Backup"})
        entity = Entity(kind=EntityKind.USER, value="SVC_BACKUP")
        assert policy.suppression_for(entity, 1) is SuppressionReason.DENYLIST

    def test_a_string_denylist_is_rejected(self) -> None:
        """ "ip:8.8.8.8" as a bare string would iterate into characters."""
        with pytest.raises(ValidationError):
            CorrelationPolicy(deny="ip:8.8.8.8")  # type: ignore[arg-type]

    def test_window_must_be_positive(self) -> None:
        with pytest.raises(ValidationError):
            CorrelationPolicy(window_seconds=0)

    def test_degree_cap_must_be_positive(self) -> None:
        with pytest.raises(ValidationError):
            CorrelationPolicy(degree_cap=0)

    def test_policy_is_frozen(self) -> None:
        policy = CorrelationPolicy()
        with pytest.raises(ValidationError):
            policy.window_seconds = 60  # type: ignore[misc]

    def test_defaults_match_the_brief(self) -> None:
        policy = CorrelationPolicy()
        assert policy.window_seconds == 30 * 60
        assert policy.degree_cap == DEFAULT_DEGREE_CAP


class TestPolicyFromSettings:
    def test_reads_overrides_from_settings(self) -> None:
        class FakeSettings:
            correlate_window_seconds = 600
            correlate_degree_cap = 4
            correlate_deny_extra = "ip:10.0.0.1, user:svc_mon"
            correlate_allow = "user:j.rivera"

        policy = CorrelationPolicy.from_settings(FakeSettings())
        assert policy.window_seconds == 600
        assert policy.degree_cap == 4
        assert "ip:10.0.0.1" in policy.deny
        assert "user:svc_mon" in policy.deny
        assert policy.allow == frozenset({"user:j.rivera"})

    def test_extra_denies_add_to_the_defaults_rather_than_replacing_them(self) -> None:
        class FakeSettings:
            correlate_deny_extra = "ip:10.0.0.1"

        policy = CorrelationPolicy.from_settings(FakeSettings())
        assert "ip:8.8.8.8" in policy.deny
        assert "ip:10.0.0.1" in policy.deny

    def test_missing_attributes_fall_back_to_defaults(self) -> None:
        policy = CorrelationPolicy.from_settings(object())
        assert policy.window_seconds == 30 * 60
        assert policy.degree_cap == DEFAULT_DEGREE_CAP
