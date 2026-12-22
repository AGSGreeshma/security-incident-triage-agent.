"""Incident and timeline records.

These are the milestone-3 output contract. Milestone 4 reads them, milestone 5
hashes them into the audit chain, so they are structured and closed
(``extra="forbid"``) rather than loose dicts.

SECURITY: every string that reaches a timeline entry is copied from an
allow-listed ``Alert`` field. ``Alert.raw`` and ``Alert.message`` are never
read here - see ``timeline.py`` for why ``message`` is excluded too.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from triage.correlate.entities import Entity, SuppressionReason
from triage.schemas.alert import Severity

INCIDENT_ID_PREFIX = "INC"
INCIDENT_ID_HEX = 12


def incident_id_for(seed_alert_id: str) -> str:
    """Stable incident id derived from the alert that opened it.

    Derived from a *seed* rather than from the member set, so the id does not
    change when alerts join. A merge keeps one of the two ids and records the
    other; see ``Incident.absorb``.
    """
    if not seed_alert_id:
        raise ValueError("seed_alert_id is required")
    digest = hashlib.sha256(seed_alert_id.encode()).hexdigest()[:INCIDENT_ID_HEX]
    return f"{INCIDENT_ID_PREFIX}-{digest}"


class IncidentStatus(StrEnum):
    OPEN = "open"
    TRIAGED = "triaged"
    CONTAINED = "contained"
    CLOSED = "closed"


class TechniqueRef(BaseModel):
    """An ATT&CK technique with the tactics it belongs to."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    technique_id: str
    name: str | None = None
    tactics: tuple[str, ...] = ()

    @field_validator("technique_id")
    @classmethod
    def _upper(cls, value: str) -> str:
        return value.strip().upper()


class IgnoredEntity(BaseModel):
    """An entity present on an incident's alerts that was not used to link.

    Recorded so an incident can say what it declined to correlate through.
    Without this an under-connected incident looks the same as a quiet one.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    key: str
    reason: SuppressionReason
    degree: int = Field(ge=0, description="Distinct alerts holding this entity")


class TimelineEvent(BaseModel):
    """One alert's place in an incident's story.

    Carries no free text. ``summary`` is assembled from the allow-listed
    fields on this model and nothing else.
    """

    model_config = ConfigDict(extra="forbid")

    ordinal: int = Field(ge=0)
    alert_id: str = Field(min_length=1, description="Citation: which alert said this")
    ts: datetime
    source: str
    rule: str
    severity: Severity
    host: str | None = None
    user: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    domain: str | None = None
    techniques: tuple[str, ...] = ()
    #: True when another event shares this one's second from a different
    #: source, so their relative order is an artefact of the tie-break.
    order_ambiguous: bool = False
    summary: str = ""


class Incident(BaseModel):
    """A set of alerts that share a story, plus its timeline."""

    model_config = ConfigDict(extra="forbid")

    id: str
    seed_alert_id: str = Field(min_length=1)
    status: IncidentStatus = IncidentStatus.OPEN
    alert_ids: list[str] = Field(default_factory=list)
    #: Ids this incident absorbed. An old id must stay resolvable: anything
    #: that cited it (an audit entry, an analyst's note) still has to land.
    merged_ids: list[str] = Field(default_factory=list)
    entities: list[str] = Field(default_factory=list, description="Entity keys used to link")
    ignored_entities: list[IgnoredEntity] = Field(default_factory=list)
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    max_severity: Severity = Severity.LOW
    techniques: list[TechniqueRef] = Field(default_factory=list)
    timeline: list[TimelineEvent] = Field(default_factory=list)
    created_at: datetime | None = None
    updated_at: datetime | None = None

    @model_validator(mode="after")
    def _consistent(self) -> Incident:
        if self.id in self.merged_ids:
            raise ValueError(f"{self.id} cannot have absorbed itself")
        if len(set(self.alert_ids)) != len(self.alert_ids):
            raise ValueError(f"{self.id}: duplicate alert ids")
        return self

    @property
    def alert_count(self) -> int:
        return len(self.alert_ids)

    @property
    def tactics(self) -> tuple[str, ...]:
        """Distinct tactics across the incident's techniques, ordered."""
        seen: list[str] = []
        for technique in self.techniques:
            for tactic in technique.tactics:
                if tactic not in seen:
                    seen.append(tactic)
        return tuple(seen)

    def all_ids(self) -> frozenset[str]:
        """Every id this incident answers to, current and absorbed."""
        return frozenset({self.id, *self.merged_ids})

    def absorb(self, other: Incident) -> None:
        """Take another incident's alerts, recording its id as merged."""
        if other.id == self.id:
            raise ValueError("an incident cannot absorb itself")
        merged = {*self.merged_ids, other.id, *other.merged_ids}
        merged.discard(self.id)
        self.merged_ids = sorted(merged)
        self.alert_ids = sorted({*self.alert_ids, *other.alert_ids})


def summarize_entities(entities: Iterable[Entity]) -> list[str]:
    """Entity keys in a stable, readable order."""
    return sorted(entity.key for entity in entities)
