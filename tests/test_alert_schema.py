"""The Alert contract: what the schema must accept, coerce and refuse."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from triage.schemas.alert import (
    Alert,
    IndicatorType,
    Severity,
    classify_hash,
    stable_alert_id,
)


def make_alert(**overrides) -> Alert:
    fields = {
        "id": "sysmon-10001",
        "ts": datetime(2026, 3, 14, 9, 0, tzinfo=UTC),
        "source": "sysmon",
        "rule": "Office application spawning a shell",
    }
    fields.update(overrides)
    return Alert(**fields)


class TestSeverity:
    def test_ordering_is_by_rank_not_alphabetical(self):
        # "critical" < "low" as strings; by rank it is the other way round.
        assert Severity.LOW < Severity.CRITICAL
        assert Severity.CRITICAL > Severity.LOW
        assert Severity.HIGH >= Severity.HIGH
        assert Severity.MEDIUM <= Severity.HIGH

    def test_sorts_low_to_critical(self):
        unsorted = [Severity.CRITICAL, Severity.LOW, Severity.HIGH, Severity.MEDIUM]
        assert sorted(unsorted) == [
            Severity.LOW,
            Severity.MEDIUM,
            Severity.HIGH,
            Severity.CRITICAL,
        ]

    def test_max_picks_the_worst(self):
        assert max([Severity.LOW, Severity.HIGH, Severity.MEDIUM]) is Severity.HIGH


class TestTimestamps:
    def test_naive_timestamp_is_assumed_utc(self):
        alert = make_alert(ts=datetime(2026, 3, 14, 9, 0))
        assert alert.ts.tzinfo is not None
        assert alert.ts == datetime(2026, 3, 14, 9, 0, tzinfo=UTC)

    def test_aware_timestamp_is_converted_to_utc(self):
        alert = make_alert(ts=datetime(2026, 3, 14, 11, 0, tzinfo=timezone(timedelta(hours=2))))
        assert alert.ts == datetime(2026, 3, 14, 9, 0, tzinfo=UTC)


class TestFieldValidation:
    def test_rejects_unknown_fields(self):
        with pytest.raises(ValidationError):
            make_alert(not_a_real_field="x")

    def test_rejects_a_malformed_ip(self):
        with pytest.raises(ValidationError):
            make_alert(src_ip="999.1.1.1")

    def test_rejects_a_hostname_in_an_ip_field(self):
        with pytest.raises(ValidationError):
            make_alert(dst_ip="evil.example.com")

    def test_blank_entity_fields_become_none(self):
        alert = make_alert(host="   ", user="", domain=None)
        assert alert.host is None
        assert alert.user is None
        assert alert.domain is None

    def test_hashes_are_lowercased_and_blanks_dropped(self):
        alert = make_alert(hashes={"SHA256": "A" * 64, "MD5": "  ", "sha1": "B" * 40})
        assert alert.hashes == {"sha256": "a" * 64, "sha1": "b" * 40}

    @pytest.mark.parametrize(
        "hashes",
        [
            {"sha256": "a" * 65},
            {"sha256": "a" * 63},
            {"md5": "a" * 40},
            {"sha1": "z" * 40},
            {"sha256": "not-a-digest"},
        ],
    )
    def test_malformed_digests_are_rejected(self, hashes):
        """A bad digest yields an indicator no intel source can look up.

        That reads downstream as "no data" rather than "we never asked", so
        the alert is quarantined instead.
        """
        with pytest.raises(ValidationError):
            make_alert(hashes=hashes)

    def test_unknown_hash_names_are_passed_through(self):
        # imphash, ssdeep and friends have no fixed length.
        alert = make_alert(hashes={"imphash": "ABC123"})
        assert alert.hashes == {"imphash": "abc123"}

    def test_rejects_a_non_technique_string(self):
        with pytest.raises(ValidationError):
            make_alert(mitre_techniques=["TA0001"])

    def test_techniques_are_uppercased_and_deduplicated(self):
        alert = make_alert(mitre_techniques=["t1566.001", "T1566.001", "t1059"])
        assert alert.mitre_techniques == ["T1566.001", "T1059"]


class TestIndicators:
    def test_private_addresses_are_not_sent_to_threat_intel(self):
        alert = make_alert(src_ip="10.4.2.17", dst_ip="185.220.101.47")
        values = {i.value for i in alert.indicators()}
        assert "10.4.2.17" not in values
        assert "185.220.101.47" in values

    def test_loopback_is_excluded(self):
        alert = make_alert(src_ip="127.0.0.1")
        assert alert.indicators() == []

    def test_hash_type_is_inferred_from_digest_length(self):
        alert = make_alert(
            hashes={
                "sha256": "a" * 64,
                "md5": "b" * 32,
                "sha1": "c" * 40,
            }
        )
        kinds = {i.type for i in alert.indicators()}
        assert kinds == {IndicatorType.SHA256, IndicatorType.MD5, IndicatorType.SHA1}

    def test_indicators_are_deduplicated(self):
        alert = make_alert(src_ip="185.220.101.47", dst_ip="185.220.101.47")
        assert len(alert.indicators()) == 1

    def test_domain_is_enrichable(self):
        alert = make_alert(domain="cdn-sync-update.net")
        assert any(
            i.type is IndicatorType.DOMAIN and i.value == "cdn-sync-update.net"
            for i in alert.indicators()
        )


class TestEntityKeys:
    def test_keys_are_typed_and_lowercased(self):
        alert = make_alert(host="WS-FIN-07", user="J.Rivera", domain="CDN-Sync.NET")
        keys = alert.entity_keys()
        assert "host:ws-fin-07" in keys
        assert "user:j.rivera" in keys
        assert "domain:cdn-sync.net" in keys

    def test_private_ips_are_not_correlation_keys(self):
        # Half the estate shares 10.x; it would merge unrelated incidents.
        alert = make_alert(src_ip="10.4.2.17", dst_ip="185.220.101.47")
        keys = alert.entity_keys()
        assert "ip:10.4.2.17" not in keys
        assert "ip:185.220.101.47" in keys

    def test_two_alerts_on_one_host_share_a_key(self):
        a = make_alert(id="a", host="WS-FIN-07")
        b = make_alert(id="b", host="ws-fin-07.gamma.local".split(".")[0])
        assert a.entity_keys() & b.entity_keys()


class TestStableAlertId:
    def test_same_event_gives_the_same_id(self):
        event = {"EventID": 1, "Computer": "WS-FIN-07"}
        assert stable_alert_id("sysmon", event) == stable_alert_id("sysmon", event)

    def test_key_order_does_not_matter(self):
        assert stable_alert_id("sysmon", {"a": 1, "b": 2}) == stable_alert_id(
            "sysmon", {"b": 2, "a": 1}
        )

    def test_different_events_give_different_ids(self):
        assert stable_alert_id("sysmon", {"a": 1}) != stable_alert_id("sysmon", {"a": 2})

    def test_source_is_part_of_the_id(self):
        assert stable_alert_id("sysmon", {"a": 1}) != stable_alert_id("zeek", {"a": 1})
        assert stable_alert_id("sysmon", {"a": 1}).startswith("sysmon-")


class TestClassifyHash:
    @pytest.mark.parametrize(
        ("digest", "expected"),
        [
            ("a" * 32, IndicatorType.MD5),
            ("a" * 40, IndicatorType.SHA1),
            ("a" * 64, IndicatorType.SHA256),
            ("a" * 63, None),
            ("not-a-hash", None),
            ("", None),
        ],
    )
    def test_classification(self, digest, expected):
        assert classify_hash(digest) == expected


def test_raw_round_trips_untouched(sysmon_event):
    alert = make_alert(raw=sysmon_event)
    assert alert.raw == sysmon_event
    assert alert.model_dump(mode="json")["raw"] == sysmon_event
