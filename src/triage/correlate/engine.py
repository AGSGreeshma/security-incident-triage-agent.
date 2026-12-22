"""Incident assembly and the incremental correlation engine.

``assemble_incidents`` turns a partition into incident records. The engine
keeps that result up to date as alerts arrive one at a time, and is required
to agree with a full rebuild - there is a test that replays the dataset
alert-by-alert, in order and shuffled, and compares against the batch answer.

How the incremental path stays honest about the degree cap: when a new alert
pushes an entity past the cap, that entity stops linking, which can mean a
grouping made earlier should no longer hold. Rather than leave the stale merge
in place - a wrong merge, the error the brief says to avoid - the engine
re-partitions the affected neighbourhood and splits the incident if the
evidence no longer supports it. The neighbourhood is provably closed: every
alert reachable through an entity on the new alert is inside it (see
``_neighbourhood``), so a local recomputation gives the same answer as a global
one at a fraction of the cost.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from datetime import UTC, datetime

from triage.correlate.entities import (
    CorrelationPolicy,
    Entity,
    SuppressionReason,
    extract_entities,
)
from triage.correlate.models import (
    IgnoredEntity,
    Incident,
    IncidentStatus,
    TechniqueRef,
    incident_id_for,
)
from triage.correlate.partition import PartitionResult, entities_of, partition
from triage.correlate.techniques import TechniqueResolver
from triage.correlate.timeline import build_timeline
from triage.logging import get_logger
from triage.schemas.alert import Alert, Severity

log = get_logger(__name__)


def _seed_of(alerts: Sequence[Alert]) -> str:
    """The alert an incident is named after: earliest, ties broken by id."""
    return min(alerts, key=lambda a: (a.ts, a.id)).id


def _techniques_for(
    alerts: Iterable[Alert],
    resolver: TechniqueResolver | None,
) -> list[TechniqueRef]:
    ids: list[str] = []
    for alert in alerts:
        for technique in alert.mitre_techniques:
            if technique not in ids:
                ids.append(technique)
    ids.sort()
    if resolver is None:
        return [TechniqueRef(technique_id=tid) for tid in ids]
    return [resolver.resolve(tid) for tid in ids]


def assemble_incident(
    alerts: Sequence[Alert],
    *,
    incident_id: str | None = None,
    seed_alert_id: str | None = None,
    merged_ids: Sequence[str] = (),
    suppressed: Mapping[str, SuppressionReason] | None = None,
    degrees: Mapping[str, int] | None = None,
    linking: Iterable[Entity] = (),
    resolver: TechniqueResolver | None = None,
    created_at: datetime | None = None,
    status: IncidentStatus = IncidentStatus.OPEN,
) -> Incident:
    """Build one incident record from its alerts."""
    if not alerts:
        raise ValueError("an incident needs at least one alert")
    seed = seed_alert_id or _seed_of(alerts)
    suppressed = suppressed or {}
    degrees = degrees or {}

    present = entities_of(alerts)
    linking_keys = sorted(entity.key for entity in linking)
    ignored = [
        IgnoredEntity(
            key=entity.key,
            reason=suppressed[entity.key],
            degree=degrees.get(entity.key, 0),
        )
        for entity in sorted(present, key=lambda e: e.key)
        if entity.key in suppressed
    ]

    return Incident(
        id=incident_id or incident_id_for(seed),
        seed_alert_id=seed,
        status=status,
        alert_ids=sorted(alert.id for alert in alerts),
        merged_ids=sorted(set(merged_ids)),
        entities=linking_keys,
        ignored_entities=ignored,
        first_seen=min(alert.ts for alert in alerts),
        last_seen=max(alert.ts for alert in alerts),
        max_severity=max((alert.severity for alert in alerts), default=Severity.LOW),
        techniques=_techniques_for(alerts, resolver),
        timeline=build_timeline(alerts),
        created_at=created_at,
        updated_at=None,
    )


def assemble_incidents(
    alerts: Iterable[Alert],
    result: PartitionResult,
    *,
    resolver: TechniqueResolver | None = None,
) -> list[Incident]:
    """Build every incident in a partition, ids derived from each seed."""
    by_id = {alert.id: alert for alert in alerts}
    incidents: list[Incident] = []
    for component in result.components:
        members = [by_id[aid] for aid in component]
        member_ids = set(component)
        linking = {
            Entity.parse(link.entity)
            for link in result.links
            if link.left in member_ids and link.right in member_ids
        }
        incidents.append(
            assemble_incident(
                members,
                suppressed=result.suppressed,
                degrees=result.degrees,
                linking=linking,
                resolver=resolver,
            )
        )
    return sorted(incidents, key=lambda inc: (inc.first_seen or datetime.min, inc.id))


class CorrelationEngine:
    """Maintains the incident partition as alerts arrive.

    Holds the alert corpus in memory. At the scale this system is built for
    (one replayed dataset, or a shift's worth of alerts) that is the simpler
    and more verifiable choice; the rebuild CLI exists for anything larger and
    for recovering state after a restart.
    """

    def __init__(
        self,
        policy: CorrelationPolicy | None = None,
        *,
        resolver: TechniqueResolver | None = None,
        clock: object | None = None,
    ) -> None:
        self.policy = policy or CorrelationPolicy()
        self.resolver = resolver
        self._clock = clock
        self._alerts: dict[str, Alert] = {}
        self._incidents: dict[str, Incident] = {}
        #: alert id -> current incident id
        self._owner: dict[str, str] = {}
        #: entity key -> alert ids holding it, over the whole corpus
        self._index: dict[str, set[str]] = {}
        #: absorbed id -> surviving id, so an old citation still resolves
        self._aliases: dict[str, str] = {}
        self.merges: list[tuple[str, str]] = []
        self.splits: list[tuple[str, list[str]]] = []
        #: Incidents that stopped existing - absorbed by a merge, or left with
        #: no alerts by a rebuild. A caller that persists incidents must delete
        #: these, or their rows outlive the grouping they described.
        self.removed_ids: list[str] = []

    # -- state ------------------------------------------------------------

    def _now(self) -> datetime:
        if self._clock is not None:
            return self._clock()  # type: ignore[operator]
        return datetime.now(UTC)

    @property
    def alert_count(self) -> int:
        return len(self._alerts)

    def has_alert(self, alert_id: str) -> bool:
        return alert_id in self._alerts

    def incidents(self) -> list[Incident]:
        """Current incidents, ordered by first_seen then id."""
        return sorted(
            self._incidents.values(),
            key=lambda inc: (inc.first_seen or datetime.min.replace(tzinfo=UTC), inc.id),
        )

    def incident_for_alert(self, alert_id: str) -> Incident | None:
        incident_id = self._owner.get(alert_id)
        return self._incidents.get(incident_id) if incident_id else None

    def resolve_id(self, incident_id: str) -> str:
        """Follow merges to the id an absorbed incident now lives under."""
        seen: set[str] = set()
        current = incident_id
        while current in self._aliases and current not in seen:
            seen.add(current)
            current = self._aliases[current]
        return current

    def degrees(self) -> dict[str, int]:
        return {key: len(ids) for key, ids in self._index.items()}

    # -- ingestion --------------------------------------------------------

    def add(self, alert: Alert) -> Incident:
        """Add one alert and return the incident it belongs to.

        Re-adding an alert already present is a no-op, which is what makes a
        replayed stream safe.
        """
        existing = self._incidents.get(self._owner.get(alert.id, ""))
        if alert.id in self._alerts:
            if existing is None:  # pragma: no cover - defensive
                raise RuntimeError(f"alert {alert.id} has no incident")
            return existing

        self._alerts[alert.id] = alert
        entities = extract_entities(alert)
        for entity in entities:
            self._index.setdefault(entity.key, set()).add(alert.id)

        affected = self._neighbourhood(alert, entities)
        self._repartition(affected | {alert.id})

        incident = self.incident_for_alert(alert.id)
        if incident is None:  # pragma: no cover - defensive
            raise RuntimeError(f"alert {alert.id} was not assigned an incident")
        return incident

    def add_many(self, alerts: Iterable[Alert]) -> list[Incident]:
        for alert in alerts:
            self.add(alert)
        return self.incidents()

    def load(self, incidents: Iterable[Incident]) -> None:
        """Seed state from stored incidents so a rebuild can preserve their ids.

        Alert membership comes from the corpus passed to ``rebuild``, not from
        here; what this restores is the id, seed and status of each incident so
        a component that still corresponds to one keeps its identity. Without
        it a rebuild mints fresh ids and orphans whatever cited the old ones.
        """
        for incident in incidents:
            self._incidents[incident.id] = incident.model_copy(deep=True)
            for alert_id in incident.alert_ids:
                self._owner[alert_id] = incident.id
            for merged_id in incident.merged_ids:
                self._aliases[merged_id] = incident.id

    def rebuild(self, alerts: Iterable[Alert] | None = None) -> list[Incident]:
        """Recompute every incident from scratch.

        Existing ids are preserved where a component still corresponds to one,
        so a rebuild does not invalidate anything that cited an incident.
        """
        if alerts is not None:
            self._alerts = {alert.id: alert for alert in alerts}
            self._index = {}
            for alert in self._alerts.values():
                for entity in extract_entities(alert):
                    self._index.setdefault(entity.key, set()).add(alert.id)
            # Forget alerts the new corpus does not contain, and any incident
            # left holding none of them. Without this a replaced corpus keeps
            # the previous run's incidents alongside the new ones.
            self._owner = {
                alert_id: incident_id
                for alert_id, incident_id in self._owner.items()
                if alert_id in self._alerts
            }
            live = set(self._owner.values())
            for incident_id in set(self._incidents) - live:
                self.removed_ids.append(incident_id)
            self._incidents = {
                incident_id: incident
                for incident_id, incident in self._incidents.items()
                if incident_id in live
            }
        self._repartition(set(self._alerts))
        return self.incidents()

    # -- the work ---------------------------------------------------------

    def _neighbourhood(self, alert: Alert, entities: frozenset[Entity]) -> set[str]:
        """Alert ids whose grouping the new alert could change.

        Closed under the relation that matters: for any entity E on the new
        alert, every alert holding E is included, and so is every alert in
        their incidents. An entity not on the new alert cannot gain or lose an
        edge, and its already-linked alerts share an incident with one of these
        - so nothing outside this set can move.
        """
        touched: set[str] = set()
        for entity in entities:
            touched |= self._index.get(entity.key, set())
        touched.discard(alert.id)

        incident_ids = {self._owner[aid] for aid in touched if aid in self._owner}
        members: set[str] = set(touched)
        for incident_id in incident_ids:
            incident = self._incidents.get(incident_id)
            if incident is not None:
                members.update(incident.alert_ids)
        return members

    def _repartition(self, alert_ids: set[str]) -> None:
        """Recompute the grouping for a closed set of alerts and store it."""
        members = [self._alerts[aid] for aid in sorted(alert_ids) if aid in self._alerts]
        if not members:
            return

        result = partition(members, self.policy, known_degrees=self.degrees())
        previous_ids = {self._owner[aid] for aid in alert_ids if aid in self._owner}

        for component in result.components:
            self._apply_component(component, result)

        # An incident whose alerts all moved elsewhere is gone.
        for incident_id in previous_ids:
            incident = self._incidents.get(incident_id)
            if incident is None:
                continue
            if not any(self._owner.get(aid) == incident_id for aid in incident.alert_ids):
                del self._incidents[incident_id]
                self.removed_ids.append(incident_id)

    def _apply_component(self, component: Sequence[str], result: PartitionResult) -> None:
        members = [self._alerts[aid] for aid in component]
        member_ids = set(component)
        linking = {
            Entity.parse(link.entity)
            for link in result.links
            if link.left in member_ids and link.right in member_ids
        }

        # Which existing incidents claim alerts in this component?
        claimants: list[Incident] = []
        for incident_id in {self._owner[aid] for aid in component if aid in self._owner}:
            incident = self._incidents.get(incident_id)
            if incident is not None:
                claimants.append(incident)
        claimants.sort(key=lambda inc: (inc.first_seen or datetime.min.replace(tzinfo=UTC), inc.id))

        survivor = self._choose_survivor(claimants, members, component)
        merged = set(survivor.merged_ids)
        for other in claimants:
            if other.id == survivor.id:
                continue
            if other.alert_ids and set(other.alert_ids) <= member_ids:
                # Fully absorbed: its id must keep resolving.
                merged.update({other.id, *other.merged_ids})
                self._aliases[other.id] = survivor.id
                self.merges.append((survivor.id, other.id))
                self.removed_ids.append(other.id)
                log.info(
                    "incident_merged",
                    survivor=survivor.id,
                    absorbed=other.id,
                    alerts=len(member_ids),
                )
            else:
                # Partially claimed: the incident is splitting. Alerts outside
                # this component are handled by their own component pass.
                outside = sorted(set(other.alert_ids) - member_ids)
                self.splits.append((other.id, outside))
                log.warning(
                    "incident_split",
                    incident=other.id,
                    kept_here=len(member_ids & set(other.alert_ids)),
                    moved_out=len(outside),
                    reason="evidence no longer supports the grouping",
                )
        merged.discard(survivor.id)

        rebuilt = assemble_incident(
            members,
            incident_id=survivor.id,
            seed_alert_id=survivor.seed_alert_id
            if survivor.seed_alert_id in member_ids
            else _seed_of(members),
            merged_ids=sorted(merged),
            suppressed=result.suppressed,
            degrees=result.degrees,
            linking=linking,
            resolver=self.resolver,
            created_at=survivor.created_at or self._now(),
            status=survivor.status,
        )
        rebuilt.updated_at = self._now()

        self._incidents[rebuilt.id] = rebuilt
        for alert_id in component:
            self._owner[alert_id] = rebuilt.id

    def _choose_survivor(
        self,
        claimants: Sequence[Incident],
        members: Sequence[Alert],
        component: Sequence[str],
    ) -> Incident:
        """Pick which id this component keeps.

        An incident whose seed alert is in the component keeps its id - that is
        what makes the id survive a merge. Among several, the oldest wins.
        Where none qualifies the component is new, or is the remainder of a
        split, and gets an id from its own earliest alert.
        """
        member_ids = set(component)
        for incident in claimants:
            if incident.seed_alert_id in member_ids:
                return incident
        seed = _seed_of(members)
        return Incident(id=incident_id_for(seed), seed_alert_id=seed)
