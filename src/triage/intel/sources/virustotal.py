"""VirusTotal v3.

Scoring note: the raw engine count is not a probability. 3 of 70 engines
flagging something is common for packed-but-legitimate software, while 5+ is a
strong signal. So the score saturates at 12 weighted detections rather than
dividing by the engine total, which would make a genuine detection look tiny.

Everything VirusTotal returns is untrusted - anyone can upload a file and
choose its name - so only counters and charset-bounded labels survive parsing.
"""

from __future__ import annotations

from datetime import UTC, datetime

from triage.intel.models import Enrichment, EnrichmentTarget, TargetType, Verdict
from triage.intel.sources.base import (
    IntelSource,
    as_int,
    as_mapping,
    epoch_to_datetime,
)
from triage.intel.transport import FetchOutcome, Request

API_ROOT = "https://www.virustotal.com/api/v3"

#: Weighted detections at which the score reaches 1.0.
SATURATION = 12.0
MALICIOUS_ENGINE_THRESHOLD = 5
SUSPICIOUS_ENGINE_THRESHOLD = 1
SUSPICIOUS_ONLY_THRESHOLD = 3


class VirusTotalSource(IntelSource):
    name = "virustotal"
    supports = frozenset(
        {TargetType.IP, TargetType.DOMAIN, TargetType.MD5, TargetType.SHA1, TargetType.SHA256}
    )

    def __init__(self, api_key: str = "", *, api_root: str = API_ROOT) -> None:
        self.api_key = api_key
        self.api_root = api_root.rstrip("/")

    def configured(self) -> bool:
        return bool(self.api_key)

    def build_request(self, target: EnrichmentTarget) -> Request:
        if target.type is TargetType.IP:
            path = f"ip_addresses/{target.value}"
        elif target.type is TargetType.DOMAIN:
            path = f"domains/{target.value}"
        else:
            path = f"files/{target.value}"
        return Request(
            url=f"{self.api_root}/{path}",
            headers={"x-apikey": self.api_key, "accept": "application/json"},
        )

    def parse(self, target: EnrichmentTarget, outcome: FetchOutcome) -> Enrichment:
        if not outcome.found or outcome.payload is None:
            return self._empty(target, outcome)

        attributes = as_mapping(as_mapping(outcome.payload).get("data")).get("attributes")
        attributes = as_mapping(attributes)
        stats = as_mapping(attributes.get("last_analysis_stats"))

        malicious = as_int(stats.get("malicious"))
        suspicious = as_int(stats.get("suspicious"))
        harmless = as_int(stats.get("harmless"))
        undetected = as_int(stats.get("undetected"))
        analysed = malicious + suspicious + harmless + undetected

        if analysed == 0:
            return self._empty(target, outcome, note="not_analysed")

        weighted = malicious + 0.5 * suspicious
        score = min(1.0, weighted / SATURATION)

        if malicious >= MALICIOUS_ENGINE_THRESHOLD:
            verdict = Verdict.MALICIOUS
        elif malicious >= SUSPICIOUS_ENGINE_THRESHOLD or suspicious >= SUSPICIOUS_ONLY_THRESHOLD:
            verdict = Verdict.SUSPICIOUS
        else:
            verdict = Verdict.BENIGN

        labels: list[str] = list(attributes.get("tags") or [])
        classification = as_mapping(attributes.get("popular_threat_classification"))
        suggested = classification.get("suggested_threat_label")
        if isinstance(suggested, str):
            labels.append(suggested)
        reputation = as_int(attributes.get("reputation"))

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
            stats={
                "malicious": malicious,
                "suspicious": suspicious,
                "harmless": harmless,
                "undetected": undetected,
                "engines": analysed,
                "reputation": reputation,
            },
            first_seen=epoch_to_datetime(
                attributes.get("first_submission_date") or attributes.get("creation_date")
            ),
            last_seen=epoch_to_datetime(
                attributes.get("last_analysis_date") or attributes.get("last_modification_date")
            ),
        )
