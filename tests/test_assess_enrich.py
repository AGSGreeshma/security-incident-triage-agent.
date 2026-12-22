"""Which indicators get enriched, and what happens when enrichment fails.

Selection is deterministic on purpose: the same incident must produce the same
call sequence and therefore the same cache keys, or two runs of the same
incident would differ in cost and in what they could cite.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta

import pytest

from triage.assess.enrich import (
    ENRICHABLE_KINDS,
    MAX_INDICATORS,
    EnrichmentOutcome,
    NullEnricher,
    ServiceEnricher,
    enrich_incident,
    indicators_for,
)
from triage.correlate.engine import assemble_incidents
from triage.correlate.entities import CorrelationPolicy, EntityKind
from triage.correlate.partition import partition
from triage.intel.models import EnrichmentBundle, EnrichmentTarget, TargetType
from triage.schemas.alert import Alert, Severity

BASE = datetime(2026, 3, 14, 9, 0, 0, tzinfo=UTC)
SHA256 = "9f2a1c4e7b8d3056a1f4c9e2b7d80356419f2a1c4e7b8d3056a1f4c9e2b7d803"


def alert(alert_id: str, offset: float = 0.0, **fields: object) -> Alert:
    payload: dict[str, object] = {
        "id": alert_id,
        "ts": BASE + timedelta(seconds=offset),
        "source": "sysmon",
        "rule": "a rule",
        "severity": Severity.HIGH,
        "host": "ws-fin-07",
    }
    payload.update(fields)
    return Alert(**payload)  # type: ignore[arg-type]


def make_incident(alerts: list[Alert]):
    return assemble_incidents(alerts, partition(alerts, CorrelationPolicy()))[0]


class TestSelection:
    def test_a_public_ip_is_selected(self) -> None:
        alerts = [alert("a1", dst_ip="185.220.101.47"), alert("a2", 10.0)]
        targets = indicators_for(make_incident(alerts), alerts)
        assert "185.220.101.47" in [t.value for t in targets]

    def test_a_private_ip_is_not(self) -> None:
        # No public feed knows anything about 10.4.2.17. Asking spends a call
        # and a cache entry to learn nothing.
        alerts = [alert("a1", dst_ip="10.4.2.17"), alert("a2", 10.0)]
        targets = indicators_for(make_incident(alerts), alerts)
        assert targets == []

    def test_a_domain_is_selected(self) -> None:
        alerts = [alert("a1", domain="cdn-sync-update.net"), alert("a2", 10.0)]
        values = [t.value for t in indicators_for(make_incident(alerts), alerts)]
        assert "cdn-sync-update.net" in values

    def test_a_hash_is_selected_with_the_right_type(self) -> None:
        alerts = [alert("a1", hashes={"sha256": SHA256}), alert("a2", 10.0)]
        targets = indicators_for(make_incident(alerts), alerts)
        assert any(t.type is TargetType.SHA256 and t.value == SHA256 for t in targets)

    def test_hosts_and_users_are_not_enrichable(self) -> None:
        assert EntityKind.HOST not in ENRICHABLE_KINDS
        assert EntityKind.USER not in ENRICHABLE_KINDS

    def test_a_denylisted_indicator_is_skipped(self) -> None:
        # An indicator correlation dismissed as noise must not come back as
        # evidence through the intel path.
        alerts = [alert("a1", dst_ip="8.8.8.8"), alert("a2", 10.0)]
        targets = indicators_for(make_incident(alerts), alerts, deny={"ip:8.8.8.8"})
        assert targets == []

    def test_only_this_incidents_alerts_contribute(self) -> None:
        mine = [alert("a1", dst_ip="185.220.101.47"), alert("a2", 10.0)]
        stranger = alert("z9", 10.0, host="elsewhere", dst_ip="1.2.3.4")
        targets = indicators_for(make_incident(mine), [*mine, stranger])
        assert "1.2.3.4" not in [t.value for t in targets]

    def test_duplicate_indicators_are_looked_up_once(self) -> None:
        alerts = [
            alert("a1", dst_ip="185.220.101.47"),
            alert("a2", 10.0, dst_ip="185.220.101.47"),
            alert("a3", 20.0, dst_ip="185.220.101.47"),
        ]
        targets = indicators_for(make_incident(alerts), alerts)
        assert [t.value for t in targets].count("185.220.101.47") == 1


class TestDeterminism:
    def test_the_order_does_not_depend_on_alert_order(self) -> None:
        alerts = [
            alert("a1", dst_ip="185.220.101.47"),
            alert("a2", 10.0, domain="cdn-sync-update.net"),
            alert("a3", 20.0, hashes={"sha256": SHA256}),
        ]
        incident = make_incident(alerts)
        forward = indicators_for(incident, alerts)
        backward = indicators_for(incident, list(reversed(alerts)))
        assert [t.value for t in forward] == [t.value for t in backward]

    def test_domains_come_before_ips_which_come_before_hashes(self) -> None:
        alerts = [
            alert("a1", dst_ip="185.220.101.47"),
            alert("a2", 10.0, domain="cdn-sync-update.net"),
            alert("a3", 20.0, hashes={"sha256": SHA256}),
        ]
        kinds = [t.type for t in indicators_for(make_incident(alerts), alerts)]
        assert kinds == [TargetType.DOMAIN, TargetType.IP, TargetType.SHA256]

    def test_the_selection_is_capped(self) -> None:
        alerts = [
            alert(f"a{i}", float(i), domain=f"host{i:03d}.example.com")
            for i in range(MAX_INDICATORS + 10)
        ]
        # Link them all through one host so they form a single incident.
        alerts = [a.model_copy(update={"host": "ws-fin-07"}) for a in alerts]
        targets = indicators_for(make_incident(alerts), alerts)
        assert len(targets) == MAX_INDICATORS

    def test_a_lower_limit_is_respected(self) -> None:
        alerts = [
            alert("a1", dst_ip="185.220.101.47"),
            alert("a2", 10.0, dst_ip="104.21.5.9"),
        ]
        assert len(indicators_for(make_incident(alerts), alerts, limit=1)) == 1


class TestFetching:
    async def test_no_targets_means_no_calls(self) -> None:
        class Counting:
            calls = 0

            async def lookup(self, target: EnrichmentTarget) -> EnrichmentBundle:
                Counting.calls += 1
                raise AssertionError("should not be called")

        outcome = await enrich_incident(Counting(), [])
        assert outcome == EnrichmentOutcome()
        assert Counting.calls == 0

    async def test_every_target_is_looked_up(self) -> None:
        seen: list[str] = []

        class Recorder:
            async def lookup(self, target: EnrichmentTarget) -> EnrichmentBundle:
                seen.append(target.value)
                return EnrichmentBundle(
                    indicator=target.value,
                    indicator_type=target.type,
                    fetched_at=BASE,
                    sources_ok=["virustotal"],
                )

        targets = [
            EnrichmentTarget.parse(TargetType.IP, "185.220.101.47"),
            EnrichmentTarget.parse(TargetType.DOMAIN, "cdn-sync-update.net"),
        ]
        outcome = await enrich_incident(Recorder(), targets)
        assert sorted(seen) == ["185.220.101.47", "cdn-sync-update.net"]
        assert len(outcome.bundles) == 2

    async def test_a_lookup_that_raises_is_recorded_not_propagated(self) -> None:
        class Broken:
            async def lookup(self, target: EnrichmentTarget) -> EnrichmentBundle:
                raise RuntimeError("the intel service fell over")

        target = EnrichmentTarget.parse(TargetType.IP, "185.220.101.47")
        outcome = await enrich_incident(Broken(), [target])
        assert outcome.errored == ("185.220.101.47",)
        assert outcome.complete is False

    async def test_one_broken_lookup_does_not_lose_the_others(self) -> None:
        class Flaky:
            async def lookup(self, target: EnrichmentTarget) -> EnrichmentBundle:
                if target.type is TargetType.IP:
                    raise RuntimeError("boom")
                return EnrichmentBundle(
                    indicator=target.value,
                    indicator_type=target.type,
                    fetched_at=BASE,
                    sources_ok=["virustotal"],
                )

        targets = [
            EnrichmentTarget.parse(TargetType.IP, "185.220.101.47"),
            EnrichmentTarget.parse(TargetType.DOMAIN, "cdn-sync-update.net"),
        ]
        outcome = await enrich_incident(Flaky(), targets)
        assert len(outcome.bundles) == 1
        assert outcome.errored == ("185.220.101.47",)

    async def test_the_concurrency_cap_is_honoured(self) -> None:
        active = 0
        peak = 0

        class Slow:
            async def lookup(self, target: EnrichmentTarget) -> EnrichmentBundle:
                nonlocal active, peak
                active += 1
                peak = max(peak, active)
                await asyncio.sleep(0)
                active -= 1
                return EnrichmentBundle(
                    indicator=target.value,
                    indicator_type=target.type,
                    fetched_at=BASE,
                    sources_ok=["virustotal"],
                )

        targets = [
            EnrichmentTarget.parse(TargetType.DOMAIN, f"h{i}.example.com") for i in range(8)
        ]
        await enrich_incident(Slow(), targets, concurrency=2)
        assert peak <= 2


class TestNullEnricher:
    async def test_it_reports_incomplete_not_clean(self) -> None:
        # "Nobody checked" must not read as "nothing found".
        target = EnrichmentTarget.parse(TargetType.IP, "185.220.101.47")
        bundle = await NullEnricher().lookup(target)
        assert bundle.complete is False
        assert bundle.confidence_penalty == pytest.approx(0.5)

    async def test_it_offers_nothing_citable(self) -> None:
        target = EnrichmentTarget.parse(TargetType.IP, "185.220.101.47")
        assert (await NullEnricher().lookup(target)).citations == []


class TestOutcome:
    def test_an_empty_outcome_is_complete(self) -> None:
        assert EnrichmentOutcome().complete is True

    def test_citations_are_deduplicated_and_ordered(self) -> None:
        from triage.intel.models import Enrichment, Verdict

        def b(ref: str, source: str) -> EnrichmentBundle:
            record = Enrichment(
                indicator="185.220.101.47",
                indicator_type=TargetType.IP,
                verdict=Verdict.MALICIOUS,
                score=0.9,
                source=source,
                fetched_at=BASE,
                raw_ref=ref,
            )
            return EnrichmentBundle.assemble(
                EnrichmentTarget.parse(TargetType.IP, "185.220.101.47"), [record]
            )

        outcome = EnrichmentOutcome(bundles=(b("r1", "virustotal"), b("r1", "misp")))
        assert outcome.citations == ["r1"]


class TestServiceEnricher:
    async def test_it_delegates_to_the_service(self) -> None:
        class FakeService:
            def __init__(self) -> None:
                self.seen: list[str] = []

            async def lookup(self, target: EnrichmentTarget) -> EnrichmentBundle:
                self.seen.append(target.value)
                return EnrichmentBundle(
                    indicator=target.value,
                    indicator_type=target.type,
                    fetched_at=BASE,
                    sources_ok=["virustotal"],
                )

        service = FakeService()
        target = EnrichmentTarget.parse(TargetType.IP, "185.220.101.47")
        await ServiceEnricher(service).lookup(target)
        assert service.seen == ["185.220.101.47"]
