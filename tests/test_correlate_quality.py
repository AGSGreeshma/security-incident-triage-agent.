"""Correlation measured against the labelled dataset.

These are the acceptance tests for milestone 3: they run the real correlator
over the real 53-alert dataset and compare with ``data/ground_truth.json``.
"""

from __future__ import annotations

import random
from datetime import timedelta

import pytest
from correlation_quality import adjusted_rand_index, evaluate, render

from triage.correlate.engine import CorrelationEngine, assemble_incidents
from triage.correlate.entities import CorrelationPolicy
from triage.correlate.partition import partition
from triage.correlate.techniques import AttackTechniqueResolver
from triage.normalize import normalize_envelope
from triage.schemas.alert import Alert
from triage.schemas.ground_truth import GroundTruth

#: The brief's target, and what the dataset now yields: the three labelled
#: incidents, each recovered exactly. See ``TestTheBenignClusterIsWhole``.
EXPECTED_MULTI_ALERT_INCIDENTS = 3


@pytest.fixture(scope="module")
def alerts(envelopes: list[dict]) -> list[Alert]:
    return [normalize_envelope(envelope) for envelope in envelopes]


@pytest.fixture(scope="module")
def report(alerts: list[Alert], ground_truth: GroundTruth):
    return evaluate(alerts, ground_truth, partition(alerts))


class TestTheDataset:
    def test_the_dataset_is_the_expected_size(self, alerts: list[Alert]) -> None:
        assert len(alerts) == 53

    def test_every_alert_is_labelled(self, alerts: list[Alert], ground_truth: GroundTruth) -> None:
        labelled = set(ground_truth.incident_for_alert()) | set(ground_truth.unclustered_alert_ids)
        assert {a.id for a in alerts} == labelled


class TestQualityOnTheDataset:
    def test_nothing_is_wrongly_merged(self, report) -> None:
        """The expensive error. Must be zero."""
        assert report.wrongly_merged == []
        assert report.precision == 1.0

    def test_the_report_passes(self, report) -> None:
        assert report.ok

    def test_nothing_is_wrongly_split(self, report) -> None:
        assert report.wrongly_split == []
        assert report.recall == 1.0

    def test_the_grouping_matches_the_labels_exactly(self, report) -> None:
        assert report.ari == 1.0
        assert len(report.exact_matches) == 3

    def test_all_three_incidents_are_recovered_exactly(self, report) -> None:
        """Every labelled incident comes out as the ground truth drew it."""
        assert sorted(report.exact_matches) == ["GT-INC-001", "GT-INC-002", "GT-INC-003"]

    def test_the_benign_cluster_is_never_merged_into_a_malicious_one(
        self, report, ground_truth: GroundTruth
    ) -> None:
        """The false-positive trap: benign noise must stay out of the attacks."""
        benign = next(i for i in ground_truth.incidents if i.id == "GT-INC-003")
        benign_alerts = set(benign.alert_ids)
        malicious = {
            alert_id
            for inc in ground_truth.incidents
            if inc.id != "GT-INC-003"
            for alert_id in inc.alert_ids
        }
        for name, origins in report.merged_incidents.items():
            assert not ({"GT-INC-001", "GT-INC-003"} <= set(origins)), name
            assert not ({"GT-INC-002", "GT-INC-003"} <= set(origins)), name
        # And directly: no component holds alerts from both sides.
        for group in report.truth_breakdown["GT-INC-003"]:
            assert group != "MISSING"
        assert benign_alerts.isdisjoint(malicious)

    def test_unclustered_alerts_stay_unclustered(
        self, alerts: list[Alert], ground_truth: GroundTruth
    ) -> None:
        """Six singletons in the truth must not be swept into an incident."""
        result = partition(alerts)
        singles = {
            alert_id
            for component in result.components
            if len(component) == 1
            for alert_id in component
        }
        assert set(ground_truth.unclustered_alert_ids) <= singles

    def test_the_expected_number_of_incidents_is_produced(self, report) -> None:
        assert report.predicted_multi_alert_count == EXPECTED_MULTI_ALERT_INCIDENTS

    def test_the_report_renders(self, report) -> None:
        text = render(report)
        assert "CORRELATION QUALITY" in text
        assert "VERDICT: PASS" in text
        assert "wrongly MERGED pairs    : 0" in text

    def test_noise_entities_are_reported_as_suppressed(self, report) -> None:
        assert "ip:8.8.8.8" in report.suppressed_entities
        assert "user:system" in report.suppressed_entities


class TestTheBenignClusterIsWhole:
    """GT-INC-003 was split until the Okta normalizer learned to read a device.

    The label always asserted that ``ws-hr-09`` and ``m.okafor`` belong to this
    incident. The data could not support it: Okta events carried no host, so
    her sign-in trouble shared no entity with the scan sweeping the very
    machine she was sitting at. ``_okta()`` now reads ``device.name`` into
    ``Alert.host`` - a field real Okta System Log events carry - and the two
    halves link through ``host:ws-hr-09``, 24 seconds apart.

    No correlation rule changed, and no label changed. The fix supplied missing
    evidence for a claim the ground truth was already making. See DECISIONS D35.
    """

    def test_the_benign_cluster_is_one_incident(self, report) -> None:
        assert len(report.truth_breakdown["GT-INC-003"]) == 1
        assert "GT-INC-003" in report.exact_matches

    def test_the_okta_sign_ins_carry_the_host_they_came_from(
        self, alerts: list[Alert], ground_truth: GroundTruth
    ) -> None:
        benign = next(i for i in ground_truth.incidents if i.id == "GT-INC-003")
        by_id = {a.id: a for a in alerts}
        okta = [by_id[a] for a in benign.alert_ids if by_id[a].source == "okta"]
        assert okta
        assert all(a.host == "ws-hr-09" for a in okta)

    def test_the_two_halves_now_share_an_entity(
        self, alerts: list[Alert], ground_truth: GroundTruth
    ) -> None:
        from triage.correlate.entities import extract_entities

        benign = next(i for i in ground_truth.incidents if i.id == "GT-INC-003")
        by_id = {a.id: a for a in alerts}
        okta_half = {a for a in benign.alert_ids if by_id[a].source == "okta"}
        scan_half = set(benign.alert_ids) - okta_half

        okta_entities: set[str] = set()
        for a_id in okta_half:
            okta_entities |= {e.key for e in extract_entities(by_id[a_id])}
        scan_entities: set[str] = set()
        for a_id in scan_half:
            scan_entities |= {e.key for e in extract_entities(by_id[a_id])}

        assert okta_entities & scan_entities == {"host:ws-hr-09"}

    def test_the_link_is_the_scanned_host_not_a_coincidence(
        self, alerts: list[Alert]
    ) -> None:
        """The joining edge is the scan hitting the host she signed in from."""
        from triage.correlate.partition import explain

        by_id = {a.id: a for a in alerts}
        scan_on_her_host = next(
            a.id
            for a in alerts
            if a.source == "zeek" and a.host == "ws-hr-09"
        )
        her_first_signin = min(
            (a for a in alerts if a.source == "okta" and a.host == "ws-hr-09"),
            key=lambda a: a.ts,
        ).id
        result = partition(alerts)
        path = explain(result, scan_on_her_host, her_first_signin)
        assert path
        assert all(link.entity == "host:ws-hr-09" for link in path)
        assert by_id[her_first_signin].ts - by_id[scan_on_her_host].ts < timedelta(minutes=1)

    def test_j_rivera_sign_ins_still_have_no_host(self, alerts: list[Alert]) -> None:
        """The attacker's device is unknown to Okta, and stays unknown.

        Only enrolled devices report a name. Inventing one for a session
        hijacked from a hostile address would be fabricating evidence.
        """
        okta_rivera = [a for a in alerts if a.source == "okta" and a.user == "j.rivera"]
        assert okta_rivera
        assert all(a.host is None for a in okta_rivera)

    def test_the_fix_did_not_merge_anything_new(self, report) -> None:
        assert report.wrongly_merged == []
        assert report.unclustered_in_truth == 6


class TestDeterminismOnTheDataset:
    def test_replaying_the_dataset_twice_gives_the_same_incidents(
        self, alerts: list[Alert]
    ) -> None:
        assert partition(alerts).signature == partition(alerts + alerts).signature

    @pytest.mark.parametrize("seed", [1, 2, 3])
    def test_any_arrival_order_gives_the_same_incidents(
        self, alerts: list[Alert], seed: int
    ) -> None:
        shuffled = list(alerts)
        random.Random(seed).shuffle(shuffled)
        assert partition(shuffled).signature == partition(alerts).signature

    def test_the_incremental_engine_matches_the_batch_answer(self, alerts: list[Alert]) -> None:
        engine = CorrelationEngine()
        engine.add_many(alerts)
        assert frozenset(frozenset(i.alert_ids) for i in engine.incidents()) == (
            partition(alerts).signature
        )

    def test_shuffled_incremental_matches_the_batch_answer(self, alerts: list[Alert]) -> None:
        shuffled = list(alerts)
        random.Random(7).shuffle(shuffled)
        engine = CorrelationEngine()
        engine.add_many(shuffled)
        assert frozenset(frozenset(i.alert_ids) for i in engine.incidents()) == (
            partition(alerts).signature
        )

    def test_a_second_pass_through_the_worker_adds_nothing(self, alerts: list[Alert]) -> None:
        engine = CorrelationEngine()
        engine.add_many(alerts)
        first = {i.id: tuple(i.alert_ids) for i in engine.incidents()}
        engine.add_many(alerts)
        assert {i.id: tuple(i.alert_ids) for i in engine.incidents()} == first


@pytest.fixture(scope="module")
def incidents(alerts: list[Alert]) -> list:
    return assemble_incidents(alerts, partition(alerts), resolver=AttackTechniqueResolver())


class TestIncidentsFromTheDataset:
    def test_every_alert_lands_in_exactly_one_incident(
        self, incidents: list, alerts: list[Alert]
    ) -> None:
        owned = [a for inc in incidents for a in inc.alert_ids]
        assert sorted(owned) == sorted(a.id for a in alerts)
        assert len(owned) == len(set(owned))

    def test_the_largest_incident_has_techniques_with_tactics(self, incidents: list) -> None:
        largest = max(incidents, key=lambda i: i.alert_count)
        assert largest.alert_count == 18
        assert largest.techniques
        named = [t for t in largest.techniques if t.name]
        assert named, "the vendored ATT&CK bundle should name these"
        assert any(t.tactics for t in largest.techniques)
        assert "credential-access" in largest.tactics

    def test_the_largest_incident_is_critical(self, incidents: list) -> None:
        largest = max(incidents, key=lambda i: i.alert_count)
        assert largest.max_severity.value == "critical"

    def test_every_incident_has_a_timeline_covering_its_alerts(self, incidents: list) -> None:
        for inc in incidents:
            assert len(inc.timeline) == inc.alert_count
            assert sorted(e.alert_id for e in inc.timeline) == sorted(inc.alert_ids)

    def test_timelines_are_in_time_order(self, incidents: list) -> None:
        for inc in incidents:
            stamps = [e.ts for e in inc.timeline]
            assert stamps == sorted(stamps)

    def test_the_dataset_at_normal_speed_has_no_ambiguous_ordering(self, incidents: list) -> None:
        """Stated so the next test's premise is visible.

        The generator spaces every alert, so at 1x no two alerts share a
        second and nothing is flagged. Ambiguity is a property of compressed
        or coarse timestamps, which the next test produces.
        """
        flagged = [e for inc in incidents for e in inc.timeline if e.order_ambiguous]
        assert flagged == []

    def test_no_timeline_text_contains_a_command_line(
        self, incidents: list, alerts: list[Alert]
    ) -> None:
        """Nothing from raw reaches the timeline, checked against real data."""
        command_lines = [str(a.raw.get("CommandLine")) for a in alerts if a.raw.get("CommandLine")]
        assert command_lines, "the dataset should contain command lines to leak"
        blob = "\n".join(event.summary for inc in incidents for event in inc.timeline)
        for command_line in command_lines:
            assert command_line not in blob

    def test_incidents_record_what_they_declined_to_link_through(self, incidents: list) -> None:
        ignored = [item for inc in incidents for item in inc.ignored_entities]
        assert ignored, "the dataset contains denylisted entities"
        assert all(item.reason is not None for item in ignored)


class TestAdjustedRandIndex:
    def test_identical_groupings_score_one(self) -> None:
        truth = {"a": "1", "b": "1", "c": "2"}
        assert adjusted_rand_index(truth, dict(truth)) == pytest.approx(1.0)

    def test_a_renamed_grouping_still_scores_one(self) -> None:
        truth = {"a": "1", "b": "1", "c": "2"}
        predicted = {"a": "X", "b": "X", "c": "Y"}
        assert adjusted_rand_index(truth, predicted) == pytest.approx(1.0)

    def test_a_split_scores_below_one(self) -> None:
        truth = {"a": "1", "b": "1", "c": "1", "d": "1"}
        predicted = {"a": "X", "b": "X", "c": "Y", "d": "Y"}
        assert adjusted_rand_index(truth, predicted) < 1.0

    def test_too_few_points_is_defined_as_perfect(self) -> None:
        assert adjusted_rand_index({"a": "1"}, {"a": "X"}) == 1.0


class TestQualityScriptEntryPoint:
    def test_the_script_runs_and_reports_pass(self, capsys) -> None:
        from correlation_quality import main

        code = main([])
        captured = capsys.readouterr()
        assert code == 0
        assert "VERDICT: PASS" in captured.out
        assert f"{EXPECTED_MULTI_ALERT_INCIDENTS} with more than one alert" in captured.out

    def test_json_output_is_machine_readable(self, capsys) -> None:
        import json

        from correlation_quality import main

        assert main(["--json"]) == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["ok"] is True
        assert payload["precision"] == 1.0
        assert payload["wrongly_merged"] == []
        assert payload["predicted_multi_alert_count"] == EXPECTED_MULTI_ALERT_INCIDENTS

    def test_expect_incidents_fails_when_the_count_differs(self, capsys) -> None:
        from correlation_quality import main

        assert main(["--expect-incidents", "99"]) == 1

    def test_expect_incidents_passes_on_the_real_count(self, capsys) -> None:
        from correlation_quality import main

        assert main(["--expect-incidents", str(EXPECTED_MULTI_ALERT_INCIDENTS)]) == 0

    def test_a_tiny_window_splits_everything(self, capsys) -> None:
        """A sanity check that the knob reaches the algorithm."""
        from correlation_quality import main

        assert main(["--window", "1", "--json"]) == 0
        import json

        payload = json.loads(capsys.readouterr().out)
        assert payload["recall"] < 0.5


class TestPolicySensitivity:
    """How the answer moves with the knobs, so a reviewer can see the margin."""

    def test_a_shorter_window_never_merges_more(
        self, alerts: list[Alert], ground_truth: GroundTruth
    ) -> None:
        wide = evaluate(alerts, ground_truth, partition(alerts))
        narrow = evaluate(
            alerts, ground_truth, partition(alerts, CorrelationPolicy(window_seconds=120))
        )
        assert narrow.precision >= wide.precision
        assert narrow.recall <= wide.recall

    def test_the_default_window_has_headroom(self, alerts: list[Alert]) -> None:
        """The widest real gap is far inside the default, so it is not tuned."""
        tight = partition(alerts, CorrelationPolicy(window_seconds=20 * 60))
        assert tight.signature == partition(alerts).signature

    def test_a_very_low_degree_cap_fragments_the_dataset(
        self, alerts: list[Alert], ground_truth: GroundTruth
    ) -> None:
        capped = evaluate(alerts, ground_truth, partition(alerts, CorrelationPolicy(degree_cap=2)))
        assert capped.recall < 0.5
        assert capped.wrongly_merged == []

    def test_no_cap_still_does_not_merge_the_truth_incidents(
        self, alerts: list[Alert], ground_truth: GroundTruth
    ) -> None:
        """This dataset has no hub, so the cap is inert on it - stated plainly."""
        uncapped = evaluate(
            alerts, ground_truth, partition(alerts, CorrelationPolicy(degree_cap=10_000))
        )
        default = evaluate(alerts, ground_truth, partition(alerts))
        assert uncapped.wrongly_merged == []
        # Identical to the default run: nothing in this dataset reaches the cap,
        # so the guard is exercised by the synthetic hub tests, not by this data.
        assert uncapped.precision == default.precision
        assert uncapped.recall == default.recall


class TestAmbiguityUnderReplay:
    """Same-second ties arise when a replay compresses the clock.

    This is the real path to an ambiguous timeline, and it joins milestone 1
    to milestone 3: ``replay.py --speed 60`` divides the dataset's own gaps by
    sixty, and sources that write whole-second timestamps (firewall, EDR) then
    land in the same second as a Zeek log with microseconds. The order between
    them is an artefact of the tie-break, and the timeline must say so rather
    than present it as a known sequence.
    """

    @staticmethod
    def _replayed(envelopes: list[dict], speed: float) -> list[Alert]:
        from replay import plan_schedule

        planned = plan_schedule(envelopes, speed=speed, max_gap=5.0, rebase=True)
        return [normalize_envelope(envelope) for _delay, envelope in planned]

    def test_replaying_at_speed_creates_cross_source_ties(self, envelopes: list[dict]) -> None:
        from collections import defaultdict

        alerts = self._replayed(envelopes, 60.0)
        by_second: dict[object, set[str]] = defaultdict(set)
        for alert in alerts:
            by_second[alert.ts.replace(microsecond=0)].add(alert.source)
        assert any(len(sources) > 1 for sources in by_second.values())

    def test_those_ties_are_flagged_in_the_timeline(self, envelopes: list[dict]) -> None:
        alerts = self._replayed(envelopes, 60.0)
        incidents = assemble_incidents(alerts, partition(alerts))
        flagged = [e for inc in incidents for e in inc.timeline if e.order_ambiguous]
        assert flagged, "a compressed replay must produce ambiguous orderings"

    def test_flagged_events_really_do_share_a_second_with_another_source(
        self, envelopes: list[dict]
    ) -> None:
        alerts = self._replayed(envelopes, 60.0)
        by_id = {a.id: a for a in alerts}
        incidents = assemble_incidents(alerts, partition(alerts))
        for incident in incidents:
            for event in incident.timeline:
                if not event.order_ambiguous:
                    continue
                second = event.ts.replace(microsecond=0)
                peers = [
                    a
                    for a in alerts
                    if a.ts.replace(microsecond=0) == second and a.id != event.alert_id
                ]
                assert any(peer.source != by_id[event.alert_id].source for peer in peers)

    def test_an_unflagged_event_has_no_cross_source_peer_in_its_own_incident(
        self, envelopes: list[dict]
    ) -> None:
        """Ambiguity is scoped to one timeline, which is the right scope.

        Two alerts in different incidents have no ordering relationship in
        either story, so a shared second across incidents is not ambiguity.
        """
        alerts = self._replayed(envelopes, 60.0)
        incidents = assemble_incidents(alerts, partition(alerts))
        for incident in incidents:
            for event in incident.timeline:
                if event.order_ambiguous:
                    continue
                second = event.ts.replace(microsecond=0)
                peers = [
                    other
                    for other in incident.timeline
                    if other.ts.replace(microsecond=0) == second
                    and other.alert_id != event.alert_id
                    and other.source != event.source
                ]
                assert peers == [], f"{event.alert_id} should have been flagged"


class TestReplaySpeedDistortsCorrelation:
    """Replaying faster than 1x costs precision, and the reason is structural.

    ``replay.py --rebase`` rewrites each event's timestamp so the dataset looks
    like it is happening now, dividing the original gaps by ``--speed``. The
    correlation window is 30 minutes of *event* time. Compress event time and
    the window stops meaning what it meant: alerts that sat an hour apart in
    the source data arrive seconds apart, fall inside the window, and link.

    Measured on this dataset: 1x is exact, and from 10x upward one unclustered
    alert is pulled into the largest incident - 18 wrongly merged pairs,
    precision 1.000 -> 0.943. Recall is unaffected, because compression only
    ever adds links.

    The operational consequence, recorded in DECISIONS D29: a demo that cares
    about correlation replays with ``--no-rebase``, or at ``--speed 1``.
    """

    @staticmethod
    def _replayed(envelopes: list[dict], speed: float, *, rebase: bool = True) -> list[Alert]:
        from replay import plan_schedule

        planned = plan_schedule(envelopes, speed=speed, max_gap=5.0, rebase=rebase)
        return [normalize_envelope(envelope) for _delay, envelope in planned]

    def test_replaying_at_one_times_speed_is_exact(
        self, envelopes: list[dict], ground_truth: GroundTruth
    ) -> None:
        alerts = self._replayed(envelopes, 1.0)
        report = evaluate(alerts, ground_truth, partition(alerts))
        assert report.precision == 1.0
        assert report.wrongly_merged == []

    def test_not_rebasing_is_exact_at_any_speed(
        self, envelopes: list[dict], ground_truth: GroundTruth
    ) -> None:
        """``--no-rebase`` keeps the source clock, so grouping is unaffected."""
        alerts = self._replayed(envelopes, 300.0, rebase=False)
        baseline = [normalize_envelope(envelope) for envelope in envelopes]
        assert partition(alerts).signature == partition(baseline).signature
        report = evaluate(alerts, ground_truth, partition(alerts))
        assert report.precision == 1.0

    @pytest.mark.parametrize("speed", [10.0, 60.0, 300.0])
    def test_compression_adds_links_and_costs_precision(
        self, envelopes: list[dict], ground_truth: GroundTruth, speed: float
    ) -> None:
        alerts = self._replayed(envelopes, speed)
        report = evaluate(alerts, ground_truth, partition(alerts))
        assert report.wrongly_merged, "compression should over-link; if not, re-measure"
        assert report.precision < 1.0

    @pytest.mark.parametrize("speed", [10.0, 60.0, 300.0])
    def test_compression_never_costs_recall(
        self, envelopes: list[dict], ground_truth: GroundTruth, speed: float
    ) -> None:
        """Shrinking gaps can only add edges, never remove them."""
        alerts = self._replayed(envelopes, speed)
        baseline = [normalize_envelope(envelope) for envelope in envelopes]
        compressed = evaluate(alerts, ground_truth, partition(alerts))
        original = evaluate(baseline, ground_truth, partition(baseline))
        assert compressed.recall >= original.recall

    def test_the_distortion_is_bounded_and_known(
        self, envelopes: list[dict], ground_truth: GroundTruth
    ) -> None:
        """Pin the measured cost so a regression is visible, not a surprise."""
        alerts = self._replayed(envelopes, 60.0)
        report = evaluate(alerts, ground_truth, partition(alerts))
        assert len(report.wrongly_merged) == 18
        assert report.precision == pytest.approx(0.9510, abs=5e-4)
        assert report.predicted_multi_alert_count == EXPECTED_MULTI_ALERT_INCIDENTS
