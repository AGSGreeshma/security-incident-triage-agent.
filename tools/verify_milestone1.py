#!/usr/bin/env python3
"""End-to-end check of milestone 1 against the running stack.

Milestone 1 is done when alerts flow into OpenSearch. This proves that for
real, rather than trusting unit tests:

  1. Redpanda and OpenSearch are reachable.
  2. Replaying the dataset lands every alert in the ``alerts`` index.
  3. Replaying it a second time adds nothing (idempotency on the real store).
  4. Every ground-truth alert id is retrievable from the index.

Run the stack first:  docker compose up -d
Then:                 python tools/verify_milestone1.py
"""

from __future__ import annotations

import argparse
import asyncio
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))
sys.path.insert(0, str(REPO_ROOT))

from replay import load_envelopes, plan_schedule, replay_to_redpanda  # noqa: E402
from triage.config import get_settings  # noqa: E402
from triage.normalize import normalize_envelope  # noqa: E402
from triage.schemas.ground_truth import GroundTruth  # noqa: E402
from triage.store.opensearch import OpenSearchAlertStore  # noqa: E402

OK = "PASS"
BAD = "FAIL"


class Checks:
    def __init__(self) -> None:
        self.rows: list[tuple[str, str, str]] = []

    def add(self, name: str, passed: bool, detail: str = "") -> bool:
        self.rows.append((OK if passed else BAD, name, detail))
        print(f"[{OK if passed else BAD}] {name}" + (f" - {detail}" if detail else ""))
        return passed

    @property
    def failed(self) -> int:
        return sum(1 for status, _n, _d in self.rows if status == BAD)

    def summary(self) -> None:
        total = len(self.rows)
        print(f"\n{total - self.failed}/{total} checks passed")
        if self.failed:
            print("\nfailed:")
            for status, name, detail in self.rows:
                if status == BAD:
                    print(f"  - {name}: {detail}")


async def wait_for_count(
    store: OpenSearchAlertStore, target: int, timeout: float = 90.0
) -> int:
    """Poll until the index holds ``target`` docs or time runs out."""
    deadline = time.monotonic() + timeout
    count = await store.count()
    while count < target and time.monotonic() < deadline:
        await asyncio.sleep(2.0)
        count = await store.count()
        print(f"    ... {count}/{target} indexed")
    return count


async def run(args: argparse.Namespace) -> int:
    settings = get_settings()
    checks = Checks()

    dataset_path = Path(args.file)
    truth_path = Path(args.ground_truth)
    if not dataset_path.exists():
        print(f"dataset not found: {dataset_path}\nrun: python tools/generate_dataset.py")
        return 2

    envelopes = load_envelopes(dataset_path)
    expected_ids = {normalize_envelope(e).id for e in envelopes}
    checks.add("dataset has 50+ alerts", len(envelopes) >= 50, f"{len(envelopes)} alerts")

    store = OpenSearchAlertStore(
        args.opensearch_url or settings.opensearch_url,
        args.index or settings.opensearch_alerts_index,
        refresh=True,
    )

    try:
        # 1. reachability
        try:
            await store.ensure_index()
            checks.add("OpenSearch reachable and index present", True, store.index)
        except Exception as exc:  # noqa: BLE001
            checks.add(
                "OpenSearch reachable and index present",
                False,
                f"{type(exc).__name__}: {exc}",
            )
            checks.summary()
            return 1

        before = await store.count()
        print(f"    index holds {before} documents before replay")

        # 2. first replay
        schedule = plan_schedule(
            envelopes, speed=args.speed, rebase=False, max_gap=args.max_gap
        )
        bootstrap = args.bootstrap or settings.redpanda_bootstrap
        topic = args.topic or settings.alerts_topic
        try:
            sent = await replay_to_redpanda(
                schedule, bootstrap=bootstrap, topic=topic, progress_every=25
            )
            checks.add("replayed into Redpanda", True, f"{sum(sent.values())} alerts -> {topic}")
        except Exception as exc:  # noqa: BLE001
            checks.add("replayed into Redpanda", False, f"{type(exc).__name__}: {exc}")
            checks.summary()
            return 1

        target = max(before, len(envelopes))
        count = await wait_for_count(store, target, timeout=args.timeout)
        checks.add(
            "alerts reached OpenSearch",
            count >= len(envelopes),
            f"{count} documents indexed",
        )

        # 3. idempotency on the real store
        await replay_to_redpanda(schedule, bootstrap=bootstrap, topic=topic, progress_every=1000)
        await asyncio.sleep(args.settle)
        after = await store.count()
        checks.add(
            "second replay added nothing (idempotent)",
            after == count,
            f"{count} -> {after} documents",
        )

        # 4. ground-truth ids are all retrievable
        if truth_path.exists():
            truth = GroundTruth.load(truth_path)
            labelled = set(truth.incident_for_alert()) | set(truth.unclustered_alert_ids)
            missing = [a for a in sorted(labelled) if await store.get(a) is None]
            checks.add(
                "every ground-truth alert id is in the index",
                not missing,
                f"{len(labelled) - len(missing)}/{len(labelled)} found"
                + (f", missing e.g. {missing[:3]}" if missing else ""),
            )
        else:
            checks.add("ground truth file present", False, f"not found: {truth_path}")

        # 5. documents match the normalized contract
        sample_id = sorted(expected_ids)[0]
        doc = await store.get(sample_id)
        checks.add(
            "indexed document matches the Alert contract",
            bool(doc) and {"id", "ts", "source", "rule", "raw"} <= set(doc or {}),
            f"sample {sample_id}",
        )
    finally:
        await store.close()

    checks.summary()
    return 1 if checks.failed else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify milestone 1 end to end.")
    parser.add_argument("--file", default="data/alerts.ndjson")
    parser.add_argument("--ground-truth", default="data/ground_truth.json")
    parser.add_argument("--speed", type=float, default=1e9, help="replay as fast as possible")
    parser.add_argument("--max-gap", type=float, default=0.0)
    parser.add_argument("--timeout", type=float, default=90.0, help="seconds to wait for indexing")
    parser.add_argument("--settle", type=float, default=5.0, help="seconds to wait after replay 2")
    parser.add_argument("--bootstrap", default=None)
    parser.add_argument("--topic", default=None)
    parser.add_argument("--opensearch-url", default=None)
    parser.add_argument("--index", default=None)
    args = parser.parse_args(argv)
    return asyncio.run(run(args))


if __name__ == "__main__":
    raise SystemExit(main())
