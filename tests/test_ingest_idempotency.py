"""Ingest worker: idempotency and quarantine.

Redpanda gives at-least-once delivery and the demo replays the same file more
than once, so "the same alert twice must not become two alerts" is a property
the pipeline has to hold, not a nicety.
"""

from __future__ import annotations

import json

import pytest

from triage.ingest.worker import IngestStats, IngestWorker, decode_payloads
from triage.store.memory import InMemoryAlertStore


def payload(source: str, event: dict) -> str:
    return json.dumps({"source": source, "event": event})


@pytest.fixture
def payloads(sysmon_event, okta_event) -> list[str]:
    return [payload("sysmon", sysmon_event), payload("okta", okta_event)]


class TestIdempotency:
    async def test_replaying_the_same_batch_indexes_nothing_new(self, payloads):
        store = InMemoryAlertStore()
        worker = IngestWorker(store)

        first = await worker.handle_payloads(payloads)
        assert first.indexed == 2
        assert first.duplicates == 0

        second = await worker.handle_payloads(payloads)
        assert second.indexed == 0
        assert second.duplicates == 2
        assert await store.count() == 2

    async def test_a_duplicate_does_not_overwrite_the_original(self, sysmon_event):
        store = InMemoryAlertStore()
        worker = IngestWorker(store)
        await worker.handle_payloads([payload("sysmon", sysmon_event)])

        alert_id = next(iter(store.docs))
        original = dict(store.docs[alert_id])

        # Same native id, different content: a corrected or tampered re-send.
        mutated = dict(sysmon_event)
        mutated["CommandLine"] = "powershell.exe -enc TOTALLY-DIFFERENT"
        result = await worker.handle_payloads([payload("sysmon", mutated)])

        assert result.duplicates == 1
        assert result.indexed == 0
        assert store.docs[alert_id] == original

    async def test_duplicates_inside_one_batch_are_counted_once(self, sysmon_event):
        store = InMemoryAlertStore()
        worker = IngestWorker(store)
        line = payload("sysmon", sysmon_event)

        stats = await worker.handle_payloads([line, line, line])
        assert stats.received == 3
        assert stats.indexed == 1
        assert stats.duplicates == 2
        assert await store.count() == 1

    async def test_ten_replays_leave_the_store_stable(self, payloads):
        store = InMemoryAlertStore()
        worker = IngestWorker(store)
        for _ in range(10):
            await worker.handle_payloads(payloads)
        assert await store.count() == 2


class TestQuarantine:
    async def test_a_malformed_line_does_not_stop_the_batch(self, sysmon_event):
        store = InMemoryAlertStore()
        quarantined = []
        worker = IngestWorker(store, on_quarantine=quarantined.append)

        stats = await worker.handle_payloads(
            [
                payload("sysmon", sysmon_event),
                "{not json at all",
                json.dumps({"source": "unknown-product", "event": {}}),
            ]
        )

        assert stats.received == 3
        assert stats.normalized == 1
        assert stats.quarantined == 2
        assert stats.indexed == 1
        assert len(quarantined) == 2
        assert all(q.error for q in quarantined)

    async def test_quarantined_payload_is_kept_for_triage(self):
        store = InMemoryAlertStore()
        quarantined = []
        worker = IngestWorker(store, on_quarantine=quarantined.append)
        await worker.handle_payloads(["{not json at all"])
        assert quarantined[0].payload == "{not json at all"

    async def test_a_huge_payload_is_truncated(self):
        store = InMemoryAlertStore()
        quarantined = []
        worker = IngestWorker(store, on_quarantine=quarantined.append)
        await worker.handle_payloads(["x" * 50_000])
        assert len(quarantined[0].payload) <= 2000

    def test_decode_payloads_never_raises(self):
        alerts, bad = decode_payloads([b"\xff\xfe not utf8 or json", "{}", "[]"])
        assert alerts == []
        assert len(bad) == 3

    async def test_an_empty_batch_is_a_no_op(self):
        store = InMemoryAlertStore()
        stats = await IngestWorker(store).handle_payloads([])
        assert stats == IngestStats()
        assert await store.count() == 0


class TestStats:
    def test_stats_add_up(self):
        a = IngestStats(received=2, normalized=2, indexed=2)
        b = IngestStats(received=3, normalized=2, quarantined=1, duplicates=2, errors=["x"])
        total = a + b
        assert total.received == 5
        assert total.normalized == 4
        assert total.quarantined == 1
        assert total.duplicates == 2
        assert total.errors == ["x"]

    def test_as_dict_covers_the_reported_counters(self):
        assert set(IngestStats().as_dict()) == {
            "received",
            "normalized",
            "quarantined",
            "indexed",
            "duplicates",
            "failed",
        }


class TestWorkerLoop:
    async def test_offsets_commit_only_after_a_successful_write(self, payloads):
        """run() must ensure the index, write, then commit - in that order."""
        calls: list[str] = []

        class RecordingStore(InMemoryAlertStore):
            async def ensure_index(self):
                calls.append("ensure_index")
                await super().ensure_index()

            async def index_alerts(self, alerts):
                calls.append("index")
                return await super().index_alerts(alerts)

        class FakeConsumer:
            def __init__(self):
                self.commits = 0

            async def batches(self):
                yield payloads

            async def commit(self):
                calls.append("commit")
                self.commits += 1

        store = RecordingStore()
        consumer = FakeConsumer()
        totals = await IngestWorker(store).run(consumer)

        assert calls == ["ensure_index", "index", "commit"]
        assert consumer.commits == 1
        assert totals.indexed == 2

    async def test_max_batches_stops_the_loop(self, payloads):
        class EndlessConsumer:
            async def batches(self):
                while True:
                    yield payloads

            async def commit(self):
                return None

        totals = await IngestWorker(InMemoryAlertStore()).run(EndlessConsumer(), max_batches=3)
        # First batch indexes, the next two are duplicates.
        assert totals.received == 6
        assert totals.indexed == 2
        assert totals.duplicates == 4
