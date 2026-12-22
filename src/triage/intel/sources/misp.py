"""MISP attribute search.

A hit in MISP means an analyst somewhere published this indicator, which is a
stronger signal than an automated score - so the event's `threat_level_id`
drives the verdict, tempered by `to_ids` (an attribute with `to_ids=false` is
context, not something anyone wanted detected on).

`Event.info` is an analyst's free-text headline. It is exactly the kind of
field that would carry an injection into a prompt, and it is never read here.
Only tags survive, and only after being forced into the label charset.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any

from triage.intel.models import Enrichment, EnrichmentTarget, TargetType, Verdict
from triage.intel.sources.base import IntelSource, as_int, as_mapping
from triage.intel.transport import FetchOutcome, Request

TECHNIQUE_IN_TAG = re.compile(r"T\d{4}(?:\.\d{3})?")

#: MISP threat levels: 1 High, 2 Medium, 3 Low, 4 Undefined.
LEVEL_SCORES = {1: 0.9, 2: 0.65, 3: 0.4, 4: 0.3}
MAX_ATTRIBUTES = 50


def normalize_tag(tag: str) -> str:
    """MISP tags use ':' and '=' and quotes; the label charset allows none."""
    text = tag.strip().lower().replace('"', "").replace("'", "")
    text = text.replace(":", "-").replace("=", "-").replace(" ", "-")
    return re.sub(r"-{2,}", "-", text).strip("-")


class MISPSource(IntelSource):
    name = "misp"
    supports = frozenset(
        {TargetType.IP, TargetType.DOMAIN, TargetType.MD5, TargetType.SHA1, TargetType.SHA256}
    )

    def __init__(self, base_url: str = "", api_key: str = "") -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key

    def configured(self) -> bool:
        # Without MISP_URL this source runs from fixtures only; the service
        # decides that, so "configured" here means "reachable over the network".
        return bool(self.base_url and self.api_key)

    def build_request(self, target: EnrichmentTarget) -> Request:
        return Request(
            url=f"{self.base_url}/attributes/restSearch/returnFormat:json/value:{target.value}",
            headers={
                "Authorization": self.api_key,
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
        )

    def parse(self, target: EnrichmentTarget, outcome: FetchOutcome) -> Enrichment:
        if not outcome.found or outcome.payload is None:
            return self._empty(target, outcome)

        response = as_mapping(as_mapping(outcome.payload).get("response"))
        attributes = response.get("Attribute")
        if not isinstance(attributes, list) or not attributes:
            return self._empty(target, outcome, note="no_match")

        best_level = 4
        any_to_ids = False
        labels: list[str] = []
        techniques: list[str] = []
        event_ids: set[str] = set()

        for item in attributes[:MAX_ATTRIBUTES]:
            attribute = as_mapping(item)
            if bool(attribute.get("to_ids")):
                any_to_ids = True
            category = attribute.get("category")
            if isinstance(category, str):
                labels.append(normalize_tag(category))

            event = as_mapping(attribute.get("Event"))
            # NOTE: event["info"] is analyst free text and is deliberately
            # never read. Do not add it.
            event_id = event.get("id")
            if event_id is not None:
                event_ids.add(str(event_id))
            level = as_int(event.get("threat_level_id"), default=4)
            if 1 <= level <= 4:
                best_level = min(best_level, level)

            for tag in self._tags(attribute) + self._tags(event):
                normalized = normalize_tag(tag)
                if normalized:
                    labels.append(normalized)
                for match in TECHNIQUE_IN_TAG.findall(tag):
                    if match not in techniques:
                        techniques.append(match)

        score = LEVEL_SCORES.get(best_level, 0.3)
        if not any_to_ids:
            # Context only, nobody asked for detection on it.
            score = min(score, 0.4)
            verdict = Verdict.SUSPICIOUS
        elif best_level == 1:
            verdict = Verdict.MALICIOUS
        else:
            verdict = Verdict.SUSPICIOUS

        return Enrichment(
            indicator=target.value,
            indicator_type=target.type,
            verdict=verdict,
            score=round(score, 3),
            source=self.name,
            fetched_at=datetime.now(tz=UTC),
            cached=False,
            raw_ref=self._raw_ref(target, outcome.payload),
            labels=labels,
            attack_techniques=techniques,
            stats={
                "attributes": len(attributes),
                "events": len(event_ids),
                "threat_level": best_level,
                "to_ids": int(any_to_ids),
            },
        )

    @staticmethod
    def _tags(container: dict[str, Any]) -> list[str]:
        tags = container.get("Tag")
        if not isinstance(tags, list):
            return []
        out: list[str] = []
        for tag in tags:
            name = as_mapping(tag).get("name")
            if isinstance(name, str):
                out.append(name)
        return out
