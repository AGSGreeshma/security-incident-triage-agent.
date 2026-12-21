"""The generated dataset must satisfy the demo requirements and the evals.

These assertions are the contract the later milestones build on: correlation
(milestone 3) is graded against these clusters, and triage (milestone 4) is
graded against these labels.
"""

from __future__ import annotations

from collections import Counter

from triage.normalize import normalize_envelope
from triage.schemas.alert import Severity
from triage.schemas.ground_truth import Disposition


class TestDemoRequirements:
    def test_at_least_fifty_alerts(self, envelopes):
        assert len(envelopes) >= 50

    def test_three_labelled_incidents(self, ground_truth):
        assert len(ground_truth.incidents) == 3

    def test_exactly_one_benign_cluster(self, ground_truth):
        benign = [
            i for i in ground_truth.incidents if i.expected_disposition is Disposition.AUTO_CLOSE
        ]
        assert len(benign) == 1
        assert benign[0].id == "GT-INC-003"
        assert benign[0].expected_severity is Severity.LOW

    def test_the_benign_cluster_is_a_real_trap(self, ground_truth, envelopes):
        """It must look like recon/brute force, or it tests nothing."""
        benign = next(i for i in ground_truth.incidents if i.id == "GT-INC-003")
        by_id = {normalize_envelope(e).id: normalize_envelope(e) for e in envelopes}
        alerts = [by_id[a] for a in benign.alert_ids]

        rules = " ".join(a.rule.lower() for a in alerts)
        assert "scan" in rules
        assert any("session.start" in a.rule for a in alerts)
        # ...but carries no malicious indicator at all.
        assert all(not a.hashes for a in alerts)
        assert all(a.indicators() == [] for a in alerts)

    def test_there_are_unclustered_singletons(self, ground_truth):
        assert len(ground_truth.unclustered_alert_ids) >= 5

    def test_severity_spread_covers_every_bucket(self, envelopes):
        severities = {normalize_envelope(e).severity for e in envelopes}
        assert severities == {Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL}

    def test_every_source_is_represented(self, envelopes):
        counts = Counter(e["source"] for e in envelopes)
        assert set(counts) == {"sysmon", "zeek", "okta", "firewall", "edr"}
        assert all(n >= 3 for n in counts.values())


class TestIntegrity:
    def test_every_alert_normalizes(self, envelopes):
        for envelope in envelopes:
            normalize_envelope(envelope)

    def test_alert_ids_are_unique(self, envelopes):
        ids = [normalize_envelope(e).id for e in envelopes]
        assert len(ids) == len(set(ids))

    def test_ground_truth_ids_all_exist_in_the_dataset(self, envelopes, ground_truth):
        dataset_ids = {normalize_envelope(e).id for e in envelopes}
        labelled = set(ground_truth.incident_for_alert()) | set(
            ground_truth.unclustered_alert_ids
        )
        assert labelled <= dataset_ids

    def test_every_alert_is_labelled(self, envelopes, ground_truth):
        dataset_ids = {normalize_envelope(e).id for e in envelopes}
        labelled = set(ground_truth.incident_for_alert()) | set(
            ground_truth.unclustered_alert_ids
        )
        assert dataset_ids == labelled

    def test_alert_count_matches(self, envelopes, ground_truth):
        assert ground_truth.alert_count == len(envelopes)

    def test_envelopes_are_in_time_order(self, envelopes):
        times = [normalize_envelope(e).ts for e in envelopes]
        assert times == sorted(times)


class TestDeterminism:
    def test_two_builds_with_the_same_seed_are_identical(self, base_time, seed):
        from generate_dataset import build

        first_envelopes, first_truth = build(base_time, seed)
        second_envelopes, second_truth = build(base_time, seed)

        assert first_envelopes == second_envelopes
        assert [i.alert_ids for i in first_truth.incidents] == [
            i.alert_ids for i in second_truth.incidents
        ]

    def test_a_different_seed_changes_the_data(self, base_time, seed):
        from generate_dataset import build

        base, _ = build(base_time, seed)
        other, _ = build(base_time, seed + 1)
        assert base != other


class TestClusterShape:
    def test_incident_one_spans_hosts_users_and_an_external_ip(self, envelopes, ground_truth):
        incident = next(i for i in ground_truth.incidents if i.id == "GT-INC-001")
        by_id = {normalize_envelope(e).id: normalize_envelope(e) for e in envelopes}
        alerts = [by_id[a] for a in incident.alert_ids]

        assert len({a.host for a in alerts if a.host}) >= 2
        assert {a.user for a in alerts if a.user} == {"j.rivera"}
        assert any("185.220.101.47" in (a.src_ip or a.dst_ip or "") for a in alerts)
        assert len({a.source for a in alerts}) >= 4

    def test_clusters_share_a_correlation_entity(self, envelopes, ground_truth):
        """Milestone 3 groups by entity; each labelled cluster must be joinable."""
        by_id = {normalize_envelope(e).id: normalize_envelope(e) for e in envelopes}
        for incident in ground_truth.incidents:
            alerts = [by_id[a] for a in incident.alert_ids]
            all_keys: Counter = Counter()
            for alert in alerts:
                all_keys.update(alert.entity_keys())
            shared = [key for key, count in all_keys.items() if count >= 2]
            assert shared, f"{incident.id} has no shared entity to correlate on"

    def test_malicious_clusters_carry_mitre_techniques(self, ground_truth):
        for incident in ground_truth.incidents:
            if incident.expected_disposition is Disposition.ESCALATE:
                assert incident.mitre_techniques

    def test_incidents_carry_a_written_narrative(self, ground_truth):
        for incident in ground_truth.incidents:
            assert len(incident.narrative) > 80
