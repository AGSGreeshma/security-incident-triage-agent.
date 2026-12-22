#!/usr/bin/env python
"""Measure correlation against the labelled ground truth.

    python tools/correlation_quality.py
    python tools/correlation_quality.py --json
    python tools/correlation_quality.py --window 600 --degree-cap 4

Why pairwise metrics rather than accuracy: clustering has no fixed label set,
so "how many did you get right" is not defined. Pairwise asks the question an
analyst cares about - *for every pair of alerts, did we put them together, and
should we have?* - and separates the two ways of being wrong:

  precision  of the pairs we grouped, how many belong together
             (low precision = wrongly MERGED, the expensive error)
  recall     of the pairs that belong together, how many we grouped
             (low recall  = wrongly SPLIT, the cheaper error)

The adjusted Rand index is reported alongside because it corrects for the
agreement you would get by chance; on a dataset this size, with mostly
singletons, raw pairwise scores flatter a clustering more than ARI does.

Singletons are excluded from the pair counts - a pair needs two members - but
the report states how many alerts the ground truth leaves unclustered, because
a correlator that merges those would lose precision and must be visible.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from itertools import combinations
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT / "src") not in sys.path:  # pragma: no cover - script bootstrap
    sys.path.insert(0, str(REPO_ROOT / "src"))

from triage.correlate.entities import CorrelationPolicy  # noqa: E402
from triage.correlate.partition import PartitionResult, partition  # noqa: E402
from triage.normalize import normalize_line  # noqa: E402
from triage.schemas.alert import Alert  # noqa: E402
from triage.schemas.ground_truth import GroundTruth  # noqa: E402

DEFAULT_ALERTS = REPO_ROOT / "data" / "alerts.ndjson"
DEFAULT_GROUND_TRUTH = REPO_ROOT / "data" / "ground_truth.json"


# --------------------------------------------------------------------------
# Metrics
# --------------------------------------------------------------------------


def _pairs(groups: dict[str, set[str]]) -> set[frozenset[str]]:
    """Every co-membership pair implied by a grouping."""
    found: set[frozenset[str]] = set()
    for members in groups.values():
        for left, right in combinations(sorted(members), 2):
            found.add(frozenset((left, right)))
    return found


def _comb2(value: int) -> int:
    return value * (value - 1) // 2


def adjusted_rand_index(truth: dict[str, str], predicted: dict[str, str]) -> float:
    """ARI over the alerts both groupings label. 1.0 is identical."""
    shared = sorted(set(truth) & set(predicted))
    if len(shared) < 2:
        return 1.0

    contingency: dict[tuple[str, str], int] = defaultdict(int)
    truth_totals: dict[str, int] = defaultdict(int)
    predicted_totals: dict[str, int] = defaultdict(int)
    for alert_id in shared:
        t, p = truth[alert_id], predicted[alert_id]
        contingency[(t, p)] += 1
        truth_totals[t] += 1
        predicted_totals[p] += 1

    sum_ij = sum(_comb2(count) for count in contingency.values())
    sum_i = sum(_comb2(count) for count in truth_totals.values())
    sum_j = sum(_comb2(count) for count in predicted_totals.values())
    total = _comb2(len(shared))

    expected = (sum_i * sum_j) / total if total else 0.0
    maximum = 0.5 * (sum_i + sum_j)
    if maximum == expected:
        return 1.0
    return (sum_ij - expected) / (maximum - expected)


@dataclass
class QualityReport:
    alert_count: int = 0
    truth_incident_count: int = 0
    predicted_incident_count: int = 0
    predicted_multi_alert_count: int = 0
    unclustered_in_truth: int = 0
    true_pairs: int = 0
    predicted_pairs: int = 0
    shared_pairs: int = 0
    precision: float = 0.0
    recall: float = 0.0
    f1: float = 0.0
    ari: float = 0.0
    #: Pairs we grouped that the truth says are unrelated.
    wrongly_merged: list[tuple[str, str]] = field(default_factory=list)
    #: Pairs the truth groups that we left apart.
    wrongly_split: list[tuple[str, str]] = field(default_factory=list)
    #: truth incident id -> how its alerts landed across our incidents.
    truth_breakdown: dict[str, dict[str, int]] = field(default_factory=dict)
    #: our incident id -> which truth incidents its alerts came from.
    merged_incidents: dict[str, list[str]] = field(default_factory=dict)
    suppressed_entities: dict[str, str] = field(default_factory=dict)
    exact_matches: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        """No wrong merges. A split is survivable; a merge is not."""
        return not self.wrongly_merged

    def to_dict(self) -> dict[str, object]:
        return {
            "alert_count": self.alert_count,
            "truth_incident_count": self.truth_incident_count,
            "predicted_incident_count": self.predicted_incident_count,
            "predicted_multi_alert_count": self.predicted_multi_alert_count,
            "unclustered_in_truth": self.unclustered_in_truth,
            "pairs": {
                "true": self.true_pairs,
                "predicted": self.predicted_pairs,
                "shared": self.shared_pairs,
            },
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1": round(self.f1, 4),
            "adjusted_rand_index": round(self.ari, 4),
            "wrongly_merged": [list(pair) for pair in self.wrongly_merged],
            "wrongly_split_count": len(self.wrongly_split),
            "exact_matches": self.exact_matches,
            "truth_breakdown": self.truth_breakdown,
            "merged_incidents": self.merged_incidents,
            "suppressed_entities": self.suppressed_entities,
            "ok": self.ok,
        }


def evaluate(
    alerts: list[Alert],
    ground_truth: GroundTruth,
    result: PartitionResult,
) -> QualityReport:
    """Compare a partition against the labels."""
    truth_for = ground_truth.incident_for_alert()
    unclustered = set(ground_truth.unclustered_alert_ids)

    predicted_for: dict[str, str] = {}
    predicted_groups: dict[str, set[str]] = {}
    for index, component in enumerate(result.components):
        name = f"P{index:03d}"
        predicted_groups[name] = set(component)
        for alert_id in component:
            predicted_for[alert_id] = name

    truth_groups = {inc.id: set(inc.alert_ids) for inc in ground_truth.incidents}

    true_pairs = _pairs(truth_groups)
    predicted_pairs = _pairs(predicted_groups)
    shared = true_pairs & predicted_pairs

    precision = len(shared) / len(predicted_pairs) if predicted_pairs else 1.0
    recall = len(shared) / len(true_pairs) if true_pairs else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

    # For ARI, a truth-unclustered alert is its own singleton cluster: the
    # ground truth asserts it belongs with nothing, which is a real claim.
    truth_labels = dict(truth_for)
    for alert_id in unclustered:
        truth_labels[alert_id] = f"SINGLE-{alert_id}"

    breakdown: dict[str, dict[str, int]] = {}
    for truth_id, members in truth_groups.items():
        spread: dict[str, int] = defaultdict(int)
        for alert_id in members:
            spread[predicted_for.get(alert_id, "MISSING")] += 1
        breakdown[truth_id] = dict(sorted(spread.items(), key=lambda kv: -kv[1]))

    merged: dict[str, list[str]] = {}
    for name, members in predicted_groups.items():
        origins = sorted({truth_for.get(a, "UNCLUSTERED") for a in members})
        real = [o for o in origins if o != "UNCLUSTERED"]
        if len(real) > 1 or (real and "UNCLUSTERED" in origins and len(members) > 1):
            merged[name] = origins

    exact = [
        truth_id
        for truth_id, members in truth_groups.items()
        if any(members == group for group in predicted_groups.values())
    ]

    return QualityReport(
        alert_count=len(alerts),
        truth_incident_count=len(truth_groups),
        predicted_incident_count=len(predicted_groups),
        predicted_multi_alert_count=sum(1 for g in predicted_groups.values() if len(g) > 1),
        unclustered_in_truth=len(unclustered),
        true_pairs=len(true_pairs),
        predicted_pairs=len(predicted_pairs),
        shared_pairs=len(shared),
        precision=precision,
        recall=recall,
        f1=f1,
        ari=adjusted_rand_index(truth_labels, predicted_for),
        wrongly_merged=sorted(tuple(sorted(pair)) for pair in (predicted_pairs - true_pairs)),
        wrongly_split=sorted(tuple(sorted(pair)) for pair in (true_pairs - predicted_pairs)),
        truth_breakdown=breakdown,
        merged_incidents=merged,
        suppressed_entities={k: v.value for k, v in sorted(result.suppressed.items())},
        exact_matches=sorted(exact),
    )


# --------------------------------------------------------------------------
# Reporting
# --------------------------------------------------------------------------


def render(report: QualityReport, *, verbose: bool = False) -> str:
    lines: list[str] = []
    add = lines.append

    add("=" * 74)
    add("CORRELATION QUALITY")
    add("=" * 74)
    add(f"alerts                  : {report.alert_count}")
    add(
        f"incidents (truth)       : {report.truth_incident_count} clustered "
        f"+ {report.unclustered_in_truth} unclustered"
    )
    add(
        f"incidents (ours)        : {report.predicted_incident_count} total, "
        f"{report.predicted_multi_alert_count} with more than one alert"
    )
    add("")
    add(f"pairwise precision      : {report.precision:.4f}   (wrong merges cost this)")
    add(f"pairwise recall         : {report.recall:.4f}   (wrong splits cost this)")
    add(f"pairwise F1             : {report.f1:.4f}")
    add(f"adjusted Rand index     : {report.ari:.4f}")
    add(
        f"pairs                   : {report.shared_pairs} agreed / "
        f"{report.predicted_pairs} ours / {report.true_pairs} truth"
    )
    add("")

    add("-" * 74)
    add("GROUND TRUTH -> OUR INCIDENTS")
    add("-" * 74)
    for truth_id, spread in sorted(report.truth_breakdown.items()):
        total = sum(spread.values())
        verdict = "EXACT" if truth_id in report.exact_matches else "SPLIT"
        if len(spread) == 1 and verdict != "EXACT":
            verdict = "CONTAINED"
        add(f"{truth_id}  ({total} alerts)  {verdict}")
        for name, count in spread.items():
            add(f"    {name}: {count} alert(s)")
    add("")

    add("-" * 74)
    add("ERRORS")
    add("-" * 74)
    if report.wrongly_merged:
        add(f"wrongly MERGED pairs    : {len(report.wrongly_merged)}   <-- the expensive error")
        for left, right in report.wrongly_merged[:20]:
            add(f"    {left}  +  {right}")
        if len(report.wrongly_merged) > 20:
            add(f"    ... and {len(report.wrongly_merged) - 20} more")
    else:
        add("wrongly MERGED pairs    : 0")
    add(f"wrongly SPLIT pairs     : {len(report.wrongly_split)}")
    if report.wrongly_split and verbose:
        for left, right in report.wrongly_split[:20]:
            add(f"    {left}  |  {right}")
        if len(report.wrongly_split) > 20:
            add(f"    ... and {len(report.wrongly_split) - 20} more")
    if report.merged_incidents:
        add("")
        add("our incidents drawing from more than one truth incident:")
        for name, origins in sorted(report.merged_incidents.items()):
            add(f"    {name}: {', '.join(origins)}")
    add("")

    if report.suppressed_entities:
        add("-" * 74)
        add("ENTITIES NOT USED FOR LINKING")
        add("-" * 74)
        for key, reason in report.suppressed_entities.items():
            add(f"    {key:<55} {reason}")
        add("")

    add("=" * 74)
    add(
        f"VERDICT: {'PASS' if report.ok else 'FAIL'} - "
        f"{'no wrongly merged alerts' if report.ok else 'alerts were wrongly merged'}"
    )
    add("=" * 74)
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--alerts", default=str(DEFAULT_ALERTS))
    parser.add_argument("--ground-truth", default=str(DEFAULT_GROUND_TRUTH))
    parser.add_argument("--window", type=int, help="link window in seconds")
    parser.add_argument("--degree-cap", type=int, help="max alerts an entity may link across")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--verbose", action="store_true", help="list wrongly split pairs too")
    parser.add_argument(
        "--expect-incidents",
        type=int,
        help="fail unless exactly this many multi-alert incidents are produced",
    )
    args = parser.parse_args(argv)

    alerts = [
        normalize_line(line)
        for line in Path(args.alerts).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    ground_truth = GroundTruth.load(args.ground_truth)

    overrides: dict[str, int] = {}
    if args.window is not None:
        overrides["window_seconds"] = args.window
    if args.degree_cap is not None:
        overrides["degree_cap"] = args.degree_cap
    policy = CorrelationPolicy(**overrides)

    report = evaluate(alerts, ground_truth, partition(alerts, policy))

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(render(report, verbose=args.verbose))

    if not report.ok:
        return 1
    if args.expect_incidents is not None and (
        report.predicted_multi_alert_count != args.expect_incidents
    ):
        print(
            f"\nexpected {args.expect_incidents} multi-alert incident(s), "
            f"got {report.predicted_multi_alert_count}",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
