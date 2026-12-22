"""Alert correlation: entity graph -> incidents with timelines.

Deterministic code only. No LLM calls in this package.
"""

from triage.correlate.engine import CorrelationEngine, assemble_incident, assemble_incidents
from triage.correlate.entities import (
    CorrelationPolicy,
    Entity,
    EntityKind,
    SuppressionReason,
    extract_entities,
)
from triage.correlate.models import (
    IgnoredEntity,
    Incident,
    IncidentStatus,
    TechniqueRef,
    TimelineEvent,
    incident_id_for,
)
from triage.correlate.partition import PartitionResult, partition
from triage.correlate.timeline import build_timeline, render_timeline

__all__ = [
    "CorrelationEngine",
    "CorrelationPolicy",
    "Entity",
    "EntityKind",
    "IgnoredEntity",
    "Incident",
    "IncidentStatus",
    "PartitionResult",
    "SuppressionReason",
    "TechniqueRef",
    "TimelineEvent",
    "assemble_incident",
    "assemble_incidents",
    "build_timeline",
    "extract_entities",
    "incident_id_for",
    "partition",
    "render_timeline",
]
