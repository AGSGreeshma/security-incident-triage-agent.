"""Labelled ground truth for the generated dataset.

Consumed by ``evals/run.py`` in milestone 4: severity agreement, false-positive
rate (a benign cluster that gets escalated is a false positive) and correlation
grouping accuracy.
"""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime
from enum import StrEnum
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, model_validator

from triage.schemas.alert import Severity


class Disposition(StrEnum):
    """What a correct analyst does with the incident."""

    ESCALATE = "escalate"
    AUTO_CLOSE = "auto_close"


class GroundTruthEntities(BaseModel):
    model_config = ConfigDict(extra="forbid")

    hosts: list[str] = Field(default_factory=list)
    users: list[str] = Field(default_factory=list)
    ips: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)
    hashes: list[str] = Field(default_factory=list)


class GroundTruthIncident(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    name: str
    narrative: str
    alert_ids: list[str] = Field(min_length=1)
    expected_severity: Severity
    expected_disposition: Disposition
    entities: GroundTruthEntities = Field(default_factory=GroundTruthEntities)
    mitre_techniques: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _no_duplicate_alerts(self) -> GroundTruthIncident:
        dupes = [a for a, n in Counter(self.alert_ids).items() if n > 1]
        if dupes:
            raise ValueError(f"{self.id}: duplicate alert ids {dupes}")
        return self


class GroundTruth(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: int = 1
    generated_at: datetime
    base_time: datetime
    seed: int
    alert_count: int
    incidents: list[GroundTruthIncident]
    unclustered_alert_ids: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _alerts_belong_to_one_incident(self) -> GroundTruth:
        owner: dict[str, str] = {}
        for incident in self.incidents:
            for alert_id in incident.alert_ids:
                if alert_id in owner:
                    raise ValueError(
                        f"alert {alert_id} claimed by {owner[alert_id]} and {incident.id}"
                    )
                owner[alert_id] = incident.id
        overlap = set(owner) & set(self.unclustered_alert_ids)
        if overlap:
            raise ValueError(f"alerts both clustered and unclustered: {sorted(overlap)}")
        total = len(owner) + len(self.unclustered_alert_ids)
        if total != self.alert_count:
            raise ValueError(f"alert_count {self.alert_count} != {total} labelled alerts")
        return self

    def incident_for_alert(self) -> dict[str, str]:
        """alert id -> ground-truth incident id."""
        return {a: i.id for i in self.incidents for a in i.alert_ids}

    @classmethod
    def load(cls, path: str | Path) -> GroundTruth:
        return cls.model_validate_json(Path(path).read_text(encoding="utf-8"))

    def dump(self, path: str | Path) -> None:
        text = json.dumps(json.loads(self.model_dump_json()), indent=2, sort_keys=False)
        Path(path).write_text(text + "\n", encoding="utf-8")
