"""Ground-truth schema: labels that silently disagree would corrupt the evals."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from triage.schemas.alert import Severity
from triage.schemas.ground_truth import (
    Disposition,
    GroundTruth,
    GroundTruthEntities,
    GroundTruthIncident,
)

NOW = datetime(2026, 3, 14, 9, 0, tzinfo=UTC)


def incident(ident: str = "GT-INC-001", alert_ids: list[str] | None = None) -> GroundTruthIncident:
    # `alert_ids or [...]` would swallow the empty list we deliberately test.
    return GroundTruthIncident(
        id=ident,
        name="test incident",
        narrative="a" * 90,
        alert_ids=["a1", "a2"] if alert_ids is None else alert_ids,
        expected_severity=Severity.HIGH,
        expected_disposition=Disposition.ESCALATE,
        entities=GroundTruthEntities(hosts=["h1"]),
        mitre_techniques=["T1566.001"],
    )


def truth(**overrides) -> GroundTruth:
    fields = {
        "generated_at": NOW,
        "base_time": NOW,
        "seed": 1,
        "alert_count": 2,
        "incidents": [incident()],
        "unclustered_alert_ids": [],
    }
    fields.update(overrides)
    return GroundTruth(**fields)


class TestIncident:
    def test_a_valid_incident_builds(self):
        assert incident().id == "GT-INC-001"

    def test_duplicate_alert_ids_are_rejected(self):
        with pytest.raises(ValidationError, match="duplicate alert ids"):
            incident(alert_ids=["a1", "a1"])

    def test_an_incident_needs_at_least_one_alert(self):
        with pytest.raises(ValidationError):
            incident(alert_ids=[])

    def test_unknown_severity_is_rejected(self):
        with pytest.raises(ValidationError):
            GroundTruthIncident(
                id="x",
                name="x",
                narrative="x",
                alert_ids=["a"],
                expected_severity="catastrophic",
                expected_disposition=Disposition.ESCALATE,
            )

    def test_unknown_disposition_is_rejected(self):
        with pytest.raises(ValidationError):
            GroundTruthIncident(
                id="x",
                name="x",
                narrative="x",
                alert_ids=["a"],
                expected_severity=Severity.LOW,
                expected_disposition="maybe_later",
            )


class TestBundle:
    def test_a_valid_bundle_builds(self):
        assert truth().alert_count == 2

    def test_one_alert_cannot_belong_to_two_incidents(self):
        with pytest.raises(ValidationError, match="claimed by"):
            truth(
                incidents=[incident("GT-INC-001"), incident("GT-INC-002", ["a2", "a3"])],
                alert_count=3,
            )

    def test_an_alert_cannot_be_both_clustered_and_unclustered(self):
        with pytest.raises(ValidationError, match="both clustered and unclustered"):
            truth(unclustered_alert_ids=["a1"], alert_count=2)

    def test_alert_count_must_match_the_labels(self):
        with pytest.raises(ValidationError, match="labelled alerts"):
            truth(alert_count=99)

    def test_unclustered_alerts_count_towards_the_total(self):
        assert truth(unclustered_alert_ids=["n1", "n2"], alert_count=4).alert_count == 4

    def test_incident_for_alert_maps_every_clustered_alert(self):
        mapping = truth().incident_for_alert()
        assert mapping == {"a1": "GT-INC-001", "a2": "GT-INC-001"}


class TestRoundTrip:
    def test_dump_then_load(self, tmp_path):
        path = tmp_path / "ground_truth.json"
        original = truth()
        original.dump(path)
        assert path.read_text(encoding="utf-8").endswith("\n")
        assert GroundTruth.load(path) == original

    def test_loading_a_corrupt_file_fails_loudly(self, tmp_path):
        path = tmp_path / "bad.json"
        path.write_text('{"alert_count": 2}', encoding="utf-8")
        with pytest.raises(ValidationError):
            GroundTruth.load(path)


class TestGeneratedBundle:
    def test_the_shipped_bundle_validates(self, ground_truth):
        assert ground_truth.alert_count >= 50

    def test_it_round_trips(self, ground_truth, tmp_path):
        path = tmp_path / "gt.json"
        ground_truth.dump(path)
        assert GroundTruth.load(path) == ground_truth

    def test_the_committed_file_matches_the_generator(self, repo_root, ground_truth):
        """Guards against a stale data/ground_truth.json after a generator edit."""
        path = repo_root / "data" / "ground_truth.json"
        if not path.exists():
            pytest.skip("data/ground_truth.json not generated yet")
        committed = GroundTruth.load(path)
        assert committed.alert_count == ground_truth.alert_count
        assert [i.alert_ids for i in committed.incidents] == [
            i.alert_ids for i in ground_truth.incidents
        ]
        assert committed.unclustered_alert_ids == ground_truth.unclustered_alert_ids
