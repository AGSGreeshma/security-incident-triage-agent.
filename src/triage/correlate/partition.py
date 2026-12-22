"""The correlation algorithm, as a pure function of the alert set.

``partition()`` takes alerts and a policy and returns connected components. It
reads no clock, no database and no configuration beyond the policy it is
handed, and it groups its inputs before it touches them. Those three facts are
what make the milestone's hard requirements true *by construction* rather than
by testing:

* **Idempotent** - same alerts in, same components out. Calling it twice is
  indistinguishable from calling it once.
* **Order-independent** - the first step is a group-by on entity, which
  discards arrival order. Out-of-order replay cannot produce a different
  answer because the order never enters the computation.

The incremental engine in ``engine.py`` maintains the same partition as alerts
stream in, and is checked against this function.

**Linking rule.** For each entity that policy permits, sort the alerts holding
it by ``(ts, id)`` and link *consecutive* pairs no further apart than the
window. Chaining, not all-pairs: an intrusion that runs for six hours in
ten-minute steps is one story, while two alerts six hours apart with nothing
between them are not. All-pairs within a window would also make the result
depend on where you put the window's origin, which is not a property an
investigator can reason about.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import timedelta

from triage.correlate.entities import (
    CorrelationPolicy,
    Entity,
    SuppressionReason,
    degrees,
    entity_index,
    extract_entities,
)
from triage.correlate.unionfind import UnionFind
from triage.schemas.alert import Alert


@dataclass(frozen=True, slots=True)
class Link:
    """One edge: two alerts joined through one entity."""

    left: str
    right: str
    entity: str
    gap_seconds: float


@dataclass(slots=True)
class PartitionResult:
    """Components plus the reasoning behind them."""

    #: Each component as a sorted list of alert ids; the list of components is
    #: itself sorted, so two results compare directly.
    components: list[list[str]] = field(default_factory=list)
    #: Entity key -> how many distinct alerts hold it.
    degrees: dict[str, int] = field(default_factory=dict)
    #: Entity key -> why it was not used for linking.
    suppressed: dict[str, SuppressionReason] = field(default_factory=dict)
    #: Every edge drawn, for explaining a grouping.
    links: list[Link] = field(default_factory=list)

    @property
    def signature(self) -> frozenset[frozenset[str]]:
        """Order-free identity of the grouping, for comparing two runs."""
        return frozenset(frozenset(component) for component in self.components)

    def component_for(self, alert_id: str) -> list[str]:
        for component in self.components:
            if alert_id in component:
                return component
        raise KeyError(alert_id)


def partition(
    alerts: Iterable[Alert],
    policy: CorrelationPolicy | None = None,
    *,
    known_degrees: Mapping[str, int] | None = None,
) -> PartitionResult:
    """Group alerts into connected components of the entity graph.

    ``known_degrees`` lets a caller supply degrees measured over a larger
    corpus than ``alerts``. The incremental engine needs it: when it
    re-partitions one neighbourhood it must still apply the degree cap as the
    whole corpus sees it, or a hub would look harmless inside a small slice.
    """
    policy = policy or CorrelationPolicy()
    window = timedelta(seconds=policy.window_seconds)
    alert_list = list(alerts)
    by_id = {alert.id: alert for alert in alert_list}

    # Every alert is a component of one even if it links to nothing.
    finder = UnionFind(by_id)

    index = entity_index(alert_list)
    degree_map = degrees(index)
    if known_degrees:
        degree_map = {
            entity: max(local, known_degrees.get(entity.key, 0))
            for entity, local in degree_map.items()
        }

    suppressed: dict[str, SuppressionReason] = {}
    links: list[Link] = []

    # Sorted so the link list - and the merge order recorded alongside it - is
    # reproducible. The components would be identical either way.
    for entity in sorted(index, key=lambda e: e.key):
        alert_ids = index[entity]
        reason = policy.suppression_for(entity, degree_map[entity])
        if reason is not None:
            suppressed[entity.key] = reason
            continue
        if len(alert_ids) < 2:
            continue
        members = sorted((by_id[aid] for aid in alert_ids), key=lambda a: (a.ts, a.id))
        for earlier, later in zip(members, members[1:], strict=False):
            gap = later.ts - earlier.ts
            if gap <= window:
                finder.union(earlier.id, later.id)
                links.append(
                    Link(
                        left=earlier.id,
                        right=later.id,
                        entity=entity.key,
                        gap_seconds=gap.total_seconds(),
                    )
                )

    return PartitionResult(
        components=finder.components(),
        degrees={entity.key: value for entity, value in degree_map.items()},
        suppressed=suppressed,
        links=links,
    )


def linking_entities(
    alerts: Sequence[Alert],
    result: PartitionResult,
) -> frozenset[Entity]:
    """Entities that actually drew an edge among these alerts."""
    ids = {alert.id for alert in alerts}
    used = {link.entity for link in result.links if link.left in ids and link.right in ids}
    return frozenset(Entity.parse(key) for key in used)


def entities_of(alerts: Iterable[Alert]) -> frozenset[Entity]:
    """Every entity carried by a set of alerts, linking or not."""
    found: set[Entity] = set()
    for alert in alerts:
        found |= extract_entities(alert)
    return frozenset(found)


def explain(
    result: PartitionResult,
    left: str,
    right: str,
    by_id: Mapping[str, Alert] | None = None,
) -> list[Link]:
    """The edges joining two alerts, for answering 'why are these together?'.

    Returns the links on one path, not necessarily the shortest; an empty list
    means they are not connected.
    """
    adjacency: dict[str, list[Link]] = {}
    for link in result.links:
        adjacency.setdefault(link.left, []).append(link)
        adjacency.setdefault(link.right, []).append(link)

    seen = {left}
    queue: list[tuple[str, list[Link]]] = [(left, [])]
    while queue:
        node, path = queue.pop(0)
        if node == right:
            return path
        for link in adjacency.get(node, []):
            nxt = link.right if link.left == node else link.left
            if nxt not in seen:
                seen.add(nxt)
                queue.append((nxt, [*path, link]))
    return []
