"""replay.py: loading, scheduling and the dry-run pipeline."""

from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest

import replay
from triage.normalize import normalize_envelope


@pytest.fixture
def dataset_file(tmp_path, envelopes):
    path = tmp_path / "alerts.ndjson"
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        for envelope in envelopes:
            handle.write(json.dumps(envelope, separators=(",", ":")) + "\n")
    return path


class TestLoadEnvelopes:
    def test_loads_every_line(self, dataset_file, envelopes):
        assert len(replay.load_envelopes(dataset_file)) == len(envelopes)

    def test_blank_lines_are_skipped(self, tmp_path, sysmon_event):
        path = tmp_path / "a.ndjson"
        line = json.dumps({"source": "sysmon", "event": sysmon_event})
        path.write_text(f"{line}\n\n   \n{line}\n", encoding="utf-8")
        assert len(replay.load_envelopes(path)) == 2

    def test_limit_is_applied(self, dataset_file):
        assert len(replay.load_envelopes(dataset_file, limit=5)) == 5

    def test_output_is_sorted_by_event_time(self, dataset_file):
        loaded = replay.load_envelopes(dataset_file)
        times = [normalize_envelope(e).ts for e in loaded]
        assert times == sorted(times)

    def test_a_malformed_line_is_a_hard_error(self, tmp_path):
        # A bad dataset line is a bug in the dataset, not something to stream.
        path = tmp_path / "bad.ndjson"
        path.write_text("{not json}\n", encoding="utf-8")
        with pytest.raises(replay.ReplayError, match="invalid JSON"):
            replay.load_envelopes(path)

    def test_an_unnormalizable_line_is_a_hard_error(self, tmp_path):
        path = tmp_path / "bad.ndjson"
        path.write_text(json.dumps({"source": "nope", "event": {}}) + "\n", encoding="utf-8")
        with pytest.raises(replay.ReplayError):
            replay.load_envelopes(path)


class TestPlanSchedule:
    def test_one_entry_per_alert(self, envelopes):
        schedule = replay.plan_schedule(envelopes, speed=1, rebase=False, max_gap=1e9)
        assert len(schedule) == len(envelopes)

    def test_the_first_alert_is_sent_immediately(self, envelopes):
        schedule = replay.plan_schedule(envelopes, speed=1, rebase=False, max_gap=1e9)
        assert schedule[0][0] == 0.0

    def test_speed_divides_the_gaps(self, envelopes):
        slow = replay.plan_schedule(envelopes, speed=1, rebase=False, max_gap=1e9)
        fast = replay.plan_schedule(envelopes, speed=10, rebase=False, max_gap=1e9)
        slow_total = sum(d for d, _ in slow)
        fast_total = sum(d for d, _ in fast)
        assert slow_total == pytest.approx(fast_total * 10, rel=1e-6)

    def test_max_gap_caps_a_long_quiet_period(self, envelopes):
        schedule = replay.plan_schedule(envelopes, speed=1, rebase=False, max_gap=2.0)
        assert all(delay <= 2.0 for delay, _ in schedule)

    def test_gaps_are_never_negative(self, envelopes):
        schedule = replay.plan_schedule(envelopes, speed=3, rebase=False, max_gap=5)
        assert all(delay >= 0 for delay, _ in schedule)

    def test_zero_or_negative_speed_is_rejected(self, envelopes):
        for bad in (0, -1):
            with pytest.raises(replay.ReplayError, match="greater than 0"):
                replay.plan_schedule(envelopes, speed=bad, rebase=False, max_gap=5)

    def test_an_empty_dataset_yields_an_empty_schedule(self):
        assert replay.plan_schedule([], speed=1, rebase=False, max_gap=5) == []

    def test_no_rebase_leaves_timestamps_alone(self, envelopes):
        schedule = replay.plan_schedule(envelopes, speed=1, rebase=False, max_gap=1e9)
        assert [e for _d, e in schedule] == envelopes


class TestRebase:
    def test_rebasing_moves_the_window_onto_now(self, envelopes):
        start = datetime(2026, 12, 1, 18, 0, 0, tzinfo=UTC)
        schedule = replay.plan_schedule(
            envelopes, speed=60, rebase=True, max_gap=1e9, start=start
        )
        first = normalize_envelope(schedule[0][1])
        assert first.ts == start

    def test_rebasing_preserves_every_alert_id(self, envelopes):
        """Ground-truth labels must survive replaying history as live."""
        original_ids = [normalize_envelope(e).id for e in envelopes]
        schedule = replay.plan_schedule(
            envelopes,
            speed=60,
            rebase=True,
            max_gap=1e9,
            start=datetime(2026, 12, 1, 18, 0, 0, tzinfo=UTC),
        )
        assert [normalize_envelope(e).id for _d, e in schedule] == original_ids

    def test_rebasing_preserves_ordering_and_compresses_the_span(self, envelopes):
        start = datetime(2026, 12, 1, 18, 0, 0, tzinfo=UTC)
        schedule = replay.plan_schedule(
            envelopes, speed=60, rebase=True, max_gap=1e9, start=start
        )
        times = [normalize_envelope(e).ts for _d, e in schedule]
        assert times == sorted(times)
        original = [normalize_envelope(e).ts for e in envelopes]
        original_span = (original[-1] - original[0]).total_seconds()
        new_span = (times[-1] - times[0]).total_seconds()
        assert new_span == pytest.approx(original_span / 60, abs=1.0)

    def test_whole_second_sources_are_not_reordered_by_compression(self):
        """Regression: firewall/EDR write whole seconds.

        At speed 60 a 5s gap becomes 83ms, which truncates to the same second
        or to an earlier one than the sub-second source before it. The queue
        must never show a later alert first.
        """
        envelopes = [
            {
                "source": "sysmon",
                "event": {
                    "RecordNumber": "1",
                    "EventID": 1,
                    "UtcTime": "2026-03-14 09:00:00.000",
                    "RuleName": "payload dropped",
                },
            },
            {
                "source": "firewall",
                "event": {
                    "seqno": "2",
                    "time_generated": "2026/03/14 09:00:05",
                    "rule": "outbound-web",
                    "threat_name": "C2 callback",
                },
            },
            {
                "source": "edr",
                "event": {
                    "detection_id": "det-3",
                    "timestamp": "2026-03-14T09:00:06Z",
                    "threat_name": "credential dumper",
                },
            },
        ]
        schedule = replay.plan_schedule(
            envelopes,
            speed=60,
            rebase=True,
            max_gap=1e9,
            start=datetime(2026, 12, 1, 18, 0, 0, 500000, tzinfo=UTC),
        )
        times = [normalize_envelope(e).ts for _d, e in schedule]
        assert times == sorted(times)
        # Order is preserved by source, not just by timestamp.
        assert [e["source"] for _d, e in schedule] == ["sysmon", "firewall", "edr"]

    def test_the_source_file_is_not_mutated(self, envelopes):
        before = json.dumps(envelopes, sort_keys=True)
        replay.plan_schedule(envelopes, speed=60, rebase=True, max_gap=1e9)
        assert json.dumps(envelopes, sort_keys=True) == before


class TestDryRun:
    async def test_dry_run_ingests_everything_and_proves_idempotency(self, envelopes, capsys):
        schedule = replay.plan_schedule(envelopes, speed=1e9, rebase=False, max_gap=0)
        await replay.replay_dry_run(schedule)
        out = capsys.readouterr().out

        assert "DRY RUN" in out
        assert f"alerts in file        : {len(envelopes)}" in out
        assert "quarantined           : 0" in out
        assert f"indexed (first pass)  : {len(envelopes)}" in out
        assert f"duplicates={len(envelopes)}" in out
        assert "indexed=0" in out


class TestCli:
    def test_dry_run_exits_zero(self, dataset_file):
        assert replay.main(["--file", str(dataset_file), "--dry-run", "--speed", "1e9"]) == 0

    def test_a_missing_file_exits_two(self, tmp_path):
        assert replay.main(["--file", str(tmp_path / "nope.ndjson"), "--dry-run"]) == 2

    def test_a_malformed_file_exits_one(self, tmp_path):
        path = tmp_path / "bad.ndjson"
        path.write_text("{not json}\n", encoding="utf-8")
        assert replay.main(["--file", str(path), "--dry-run"]) == 1

    def test_an_empty_file_exits_one(self, tmp_path):
        path = tmp_path / "empty.ndjson"
        path.write_text("", encoding="utf-8")
        assert replay.main(["--file", str(path), "--dry-run"]) == 1

    def test_rebase_defaults_to_on(self):
        assert replay.build_parser().parse_args([]).rebase is True

    def test_no_rebase_turns_it_off(self):
        assert replay.build_parser().parse_args(["--no-rebase"]).rebase is False

    def test_rebase_flags_are_mutually_exclusive(self):
        with pytest.raises(SystemExit):
            replay.build_parser().parse_args(["--rebase", "--no-rebase"])

    def test_defaults_match_the_documented_contract(self):
        args = replay.build_parser().parse_args([])
        assert args.file == "data/alerts.ndjson"
        assert args.speed == 60.0
        assert args.dry_run is False
        assert args.max_gap == replay.DEFAULT_MAX_GAP_SECONDS
