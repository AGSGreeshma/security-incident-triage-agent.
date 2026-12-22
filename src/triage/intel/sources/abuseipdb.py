"""AbuseIPDB v2. IP addresses only.

`abuseConfidenceScore` is already a 0-100 confidence, so it maps straight onto
our 0-1 score. The one adjustment: a whitelisted address (a known good
resolver, a CDN) is forced to benign regardless of report count, because
popular infrastructure collects spurious reports.
"""

from __future__ import annotations

from datetime import UTC, datetime

from triage.intel.models import Enrichment, EnrichmentTarget, TargetType, Verdict
from triage.intel.sources.base import IntelSource, as_int, as_mapping
from triage.intel.transport import FetchOutcome, Request

API_URL = "https://api.abuseipdb.com/api/v2/check"
DEFAULT_MAX_AGE_DAYS = 90

MALICIOUS_CONFIDENCE = 75
SUSPICIOUS_CONFIDENCE = 25


class AbuseIPDBSource(IntelSource):
    name = "abuseipdb"
    supports = frozenset({TargetType.IP})

    def __init__(
        self, api_key: str = "", *, api_url: str = API_URL, max_age_days: int = DEFAULT_MAX_AGE_DAYS
    ) -> None:
        self.api_key = api_key
        self.api_url = api_url
        self.max_age_days = max_age_days

    def configured(self) -> bool:
        return bool(self.api_key)

    def build_request(self, target: EnrichmentTarget) -> Request:
        return Request(
            url=self.api_url,
            params={"ipAddress": target.value, "maxAgeInDays": self.max_age_days},
            headers={"Key": self.api_key, "Accept": "application/json"},
        )

    def parse(self, target: EnrichmentTarget, outcome: FetchOutcome) -> Enrichment:
        if not outcome.found or outcome.payload is None:
            return self._empty(target, outcome)

        data = as_mapping(as_mapping(outcome.payload).get("data"))
        if not data:
            return self._empty(target, outcome, note="no_data")

        confidence = max(0, min(100, as_int(data.get("abuseConfidenceScore"))))
        total_reports = as_int(data.get("totalReports"))
        distinct_users = as_int(data.get("numDistinctUsers"))
        whitelisted = bool(data.get("isWhitelisted"))

        score = confidence / 100.0
        if whitelisted:
            verdict = Verdict.BENIGN
            score = 0.0
        elif confidence >= MALICIOUS_CONFIDENCE:
            verdict = Verdict.MALICIOUS
        elif confidence >= SUSPICIOUS_CONFIDENCE:
            verdict = Verdict.SUSPICIOUS
        else:
            verdict = Verdict.BENIGN

        labels: list[str] = []
        usage = data.get("usageType")
        if isinstance(usage, str):
            labels.append(usage)
        country = data.get("countryCode")
        if isinstance(country, str) and len(country) == 2:
            labels.append(f"cc-{country}")
        if whitelisted:
            labels.append("whitelisted")
        if bool(data.get("isTor")):
            labels.append("tor")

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
                "abuse_confidence": confidence,
                "total_reports": total_reports,
                "distinct_reporters": distinct_users,
            },
        )
