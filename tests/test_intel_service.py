"""IntelService: the resilience contract.

The single rule everything else serves: **a lookup never raises**. Whatever
the network, the API or the payload does, triage gets a typed answer and an
honest statement of what is missing.
"""

from __future__ import annotations

import pytest

from triage.intel.breaker import BreakerRegistry, BreakerState
from triage.intel.cache import InMemoryCache
from triage.intel.models import (
    EnrichmentTarget,
    FailureKind,
    TargetType,
    Verdict,
)
from triage.intel.service import IntelMode, IntelService, force_source_failure
from triage.intel.sources import AttackSource, VirusTotalSource
from triage.intel.transport import FetchError, FetchOutcome, RateLimited

IP = "185.220.101.47"
TARGET = EnrichmentTarget.parse("ip", IP)

CLEAN_VT = {"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "harmless": 70}}}}
DIRTY_VT = {
    "data": {
        "attributes": {
            "last_analysis_stats": {"malicious": 30, "harmless": 10},
            "tags": ["c2"],
        }
    }
}


class ScriptedFetcher:
    """Returns or raises whatever the script says, one step per call."""

    def __init__(self, script) -> None:
        self.script = list(script)
        self.calls = 0

    async def fetch(self, source, target, request) -> FetchOutcome:
        self.calls += 1
        step = self.script[min(self.calls - 1, len(self.script) - 1)]
        if isinstance(step, Exception):
            raise step
        return FetchOutcome(found=True, payload=step, status=200)

    async def close(self) -> None:
        return None


class FakeClock:
    def __init__(self, now: float = 1000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def service(script, **kwargs) -> IntelService:
    """A one-source service (VirusTotal) driven by a scripted fetcher."""
    kwargs.setdefault("cache", InMemoryCache())
    kwargs.setdefault("mode", IntelMode.LIVE)
    return IntelService(
        [VirusTotalSource("test-key")],
        http_fetcher=ScriptedFetcher(script),
        **kwargs,
    )


class TestCaching:
    async def test_first_lookup_is_a_miss_and_is_not_marked_cached(self):
        svc = service([DIRTY_VT])
        bundle = await svc.lookup(TARGET)
        assert bundle.verdict is Verdict.MALICIOUS
        assert bundle.records[0].cached is False

    async def test_second_lookup_is_served_from_cache(self):
        svc = service([DIRTY_VT])
        await svc.lookup(TARGET)
        bundle = await svc.lookup(TARGET)
        assert bundle.records[0].cached is True
        assert svc._http.calls == 1, "the second lookup must not hit the network"

    async def test_a_cache_hit_preserves_the_verdict_and_citation(self):
        svc = service([DIRTY_VT])
        first = await svc.lookup(TARGET)
        second = await svc.lookup(TARGET)
        assert second.verdict == first.verdict
        assert second.records[0].raw_ref == first.records[0].raw_ref

    async def test_different_indicators_do_not_share_an_entry(self):
        svc = service([DIRTY_VT, CLEAN_VT])
        await svc.lookup(TARGET)
        await svc.lookup(EnrichmentTarget.parse("ip", "8.8.8.8"))
        assert svc._http.calls == 2

    async def test_a_failure_is_never_cached(self):
        # Caching an outage would turn a blip into hours of blindness.
        svc = service([FetchError(FailureKind.TIMEOUT, "timeout"), DIRTY_VT])
        first = await svc.lookup(TARGET)
        assert first.records[0].error is not None
        second = await svc.lookup(TARGET)
        assert second.verdict is Verdict.MALICIOUS
        assert svc._http.calls == 2

    async def test_ttl_expiry_forces_a_refetch(self):
        clock = FakeClock()
        svc = service([DIRTY_VT], cache=InMemoryCache(clock=clock), ttl_seconds=60)
        await svc.lookup(TARGET)
        clock.advance(61)
        await svc.lookup(TARGET)
        assert svc._http.calls == 2

    async def test_a_citation_resolves_back_to_the_raw_payload(self):
        svc = service([DIRTY_VT])
        bundle = await svc.lookup(TARGET)
        raw = await svc.resolve_citation(bundle.records[0].raw_ref)
        assert raw == DIRTY_VT


class TestFailureHandling:
    async def test_timeout_becomes_unknown_and_does_not_raise(self):
        svc = service([FetchError(FailureKind.TIMEOUT, "timeout after 5.0s")])
        bundle = await svc.lookup(TARGET)
        record = bundle.records[0]
        assert record.verdict is Verdict.UNKNOWN
        assert record.failure_kind is FailureKind.TIMEOUT
        assert record.error
        assert bundle.complete is False

    async def test_malformed_json_becomes_unknown(self):
        svc = service([FetchError(FailureKind.MALFORMED, "response was not valid JSON")])
        bundle = await svc.lookup(TARGET)
        assert bundle.records[0].verdict is Verdict.UNKNOWN
        assert bundle.records[0].failure_kind is FailureKind.MALFORMED

    async def test_a_parser_that_explodes_becomes_unknown(self):
        class ExplodingSource(VirusTotalSource):
            def parse(self, target, outcome):
                raise RuntimeError("parser bug")

        svc = IntelService(
            [ExplodingSource("k")],
            cache=InMemoryCache(),
            mode=IntelMode.LIVE,
            http_fetcher=ScriptedFetcher([DIRTY_VT]),
        )
        bundle = await svc.lookup(TARGET)
        assert bundle.records[0].failure_kind is FailureKind.MALFORMED
        assert bundle.complete is False

    async def test_an_unexpected_exception_type_still_does_not_escape(self):
        class Boom:
            async def fetch(self, source, target, request):
                raise MemoryError("something very wrong")

            async def close(self):
                return None

        svc = IntelService(
            [VirusTotalSource("k")],
            cache=InMemoryCache(),
            mode=IntelMode.LIVE,
            http_fetcher=Boom(),
        )
        bundle = await svc.lookup(TARGET)
        assert bundle.records[0].verdict is Verdict.UNKNOWN
        assert bundle.complete is False

    async def test_a_source_with_no_key_is_reported_not_silently_skipped(self):
        svc = IntelService([VirusTotalSource("")], cache=InMemoryCache(), mode=IntelMode.LIVE)
        bundle = await svc.lookup(TARGET)
        assert bundle.records[0].failure_kind is FailureKind.NOT_CONFIGURED
        assert bundle.complete is False, "an unconfigured source is missing information"


class TestRateLimitFallback:
    async def test_429_falls_back_to_the_cache(self):
        svc = service([DIRTY_VT, RateLimited("HTTP 429")], ttl_seconds=60)
        await svc.lookup(TARGET)  # populate

        # Expire the entry so the next call really goes to the network.
        await svc.cache.set(
            TARGET.cache_key("virustotal"),
            (await svc.cache.get(TARGET.cache_key("virustotal"))),
            ttl=0,
        )
        bundle = await svc.lookup(TARGET)
        record = bundle.records[0]
        assert record.cached is True
        assert record.verdict is Verdict.MALICIOUS
        assert record.error is None
        assert bundle.complete is True

    async def test_429_with_no_cache_entry_is_unknown(self):
        svc = service([RateLimited("HTTP 429")])
        bundle = await svc.lookup(TARGET)
        assert bundle.records[0].verdict is Verdict.UNKNOWN
        assert bundle.records[0].failure_kind is FailureKind.RATE_LIMIT
        assert bundle.complete is False

    async def test_timeout_does_not_use_the_cache_by_default(self):
        """The brief specifies cache fallback for 429 only. See D15."""
        svc = service([DIRTY_VT, FetchError(FailureKind.TIMEOUT, "timeout")], ttl_seconds=0)
        await svc.lookup(TARGET)
        bundle = await svc.lookup(TARGET)
        assert bundle.records[0].failure_kind is FailureKind.TIMEOUT

    async def test_timeout_can_opt_into_the_cache_fallback(self):
        svc = service(
            [DIRTY_VT, FetchError(FailureKind.TIMEOUT, "timeout")],
            ttl_seconds=0,
            stale_on_timeout=True,
        )
        await svc.lookup(TARGET)
        bundle = await svc.lookup(TARGET)
        assert bundle.records[0].cached is True
        assert bundle.records[0].verdict is Verdict.MALICIOUS


class TestCircuitBreaker:
    async def test_it_opens_after_repeated_failures_and_short_circuits(self):
        clock = FakeClock()
        svc = service(
            [FetchError(FailureKind.TIMEOUT, "timeout")],
            breakers=BreakerRegistry(failure_threshold=3, recovery_timeout=30, clock=clock),
        )
        for _ in range(3):
            await svc.lookup(TARGET)
        assert svc.breakers.get("virustotal").state is BreakerState.OPEN

        calls_before = svc._http.calls
        bundle = await svc.lookup(TARGET)
        assert svc._http.calls == calls_before, "an open circuit must not call out"
        assert bundle.records[0].failure_kind is FailureKind.CIRCUIT_OPEN

    async def test_it_recovers_after_the_timeout(self):
        clock = FakeClock()
        svc = service(
            [
                FetchError(FailureKind.TIMEOUT, "timeout"),
                FetchError(FailureKind.TIMEOUT, "timeout"),
                DIRTY_VT,
            ],
            breakers=BreakerRegistry(failure_threshold=2, recovery_timeout=30, clock=clock),
        )
        for _ in range(2):
            await svc.lookup(TARGET)
        assert svc.breakers.get("virustotal").state is BreakerState.OPEN

        clock.advance(31)
        bundle = await svc.lookup(TARGET)
        assert bundle.records[0].verdict is Verdict.MALICIOUS
        assert svc.breakers.get("virustotal").state is BreakerState.CLOSED

    async def test_repeated_429s_also_open_the_circuit(self):
        clock = FakeClock()
        svc = service(
            [RateLimited("429")],
            breakers=BreakerRegistry(failure_threshold=2, recovery_timeout=30, clock=clock),
        )
        for _ in range(2):
            await svc.lookup(TARGET)
        assert svc.breakers.get("virustotal").state is BreakerState.OPEN

    async def test_one_dead_source_does_not_affect_another(self):
        svc = IntelService(
            [VirusTotalSource("k"), AttackSource("data/attack/enterprise-attack.json")],
            cache=InMemoryCache(),
            mode=IntelMode.LIVE,
            http_fetcher=ScriptedFetcher([FetchError(FailureKind.TIMEOUT, "timeout")]),
            breakers=BreakerRegistry(failure_threshold=1),
        )
        await svc.lookup(TARGET)
        assert svc.breakers.get("virustotal").state is BreakerState.OPEN

        technique = await svc.attack_technique("T1003.001")
        assert technique.records[0].technique_name == "LSASS Memory"
        assert technique.complete is True


class TestAggregation:
    async def test_a_partial_failure_is_reported_per_source(self):
        svc = IntelService(
            [VirusTotalSource("k"), AttackSource("data/attack/enterprise-attack.json")],
            cache=InMemoryCache(),
            mode=IntelMode.LIVE,
            http_fetcher=ScriptedFetcher([FetchError(FailureKind.TIMEOUT, "timeout")]),
        )
        bundle = await svc.lookup(TARGET)
        assert bundle.sources_failed[0].source == "virustotal"
        assert bundle.complete is False
        assert bundle.confidence_penalty > 0

    async def test_only_applicable_sources_are_queried(self):
        """AbuseIPDB cannot answer about a hash; that is not a failure."""
        svc = IntelService(
            [VirusTotalSource("k"), AttackSource()],
            cache=InMemoryCache(),
            mode=IntelMode.LIVE,
            http_fetcher=ScriptedFetcher([CLEAN_VT]),
        )
        bundle = await svc.lookup_hash("a" * 64)
        assert bundle.sources_ok == ["virustotal"]
        assert bundle.sources_failed == []
        assert bundle.complete is True

    async def test_an_indicator_no_source_handles_yields_an_empty_bundle(self):
        svc = IntelService([AttackSource()], cache=InMemoryCache(), mode=IntelMode.LIVE)
        bundle = await svc.lookup(TARGET)
        assert bundle.records == []
        assert bundle.verdict is Verdict.UNKNOWN


class TestFixtureMode:
    async def test_fixture_mode_needs_no_keys(self, repo_root):
        svc = IntelService(
            [VirusTotalSource("")],  # deliberately unconfigured
            cache=InMemoryCache(),
            mode=IntelMode.FIXTURE,
            fixture_root=repo_root / "fixtures" / "intel",
        )
        bundle = await svc.lookup(TARGET)
        assert bundle.verdict is Verdict.MALICIOUS
        assert bundle.complete is True

    async def test_misp_uses_fixtures_when_no_url_is_configured(self, repo_root):
        from triage.intel.sources import MISPSource

        svc = IntelService(
            [MISPSource("", "")],
            cache=InMemoryCache(),
            mode=IntelMode.LIVE,
            fixture_root=repo_root / "fixtures" / "intel",
        )
        bundle = await svc.lookup(TARGET)
        assert bundle.complete is True
        assert bundle.records[0].source == "misp"
        assert bundle.records[0].verdict is Verdict.MALICIOUS


class TestForcedFailure:
    async def test_a_source_can_be_forced_to_fail_for_the_demo(self, repo_root):
        svc = IntelService(
            [VirusTotalSource("k"), AttackSource()],
            cache=InMemoryCache(),
            mode=IntelMode.FIXTURE,
            fixture_root=repo_root / "fixtures" / "intel",
        )
        force_source_failure(svc, "virustotal", FailureKind.TIMEOUT)
        bundle = await svc.lookup(TARGET)
        assert bundle.complete is False
        assert bundle.sources_failed[0].kind is FailureKind.TIMEOUT


class TestHealth:
    def test_health_reports_mode_sources_and_breakers(self):
        svc = service([CLEAN_VT])
        health = svc.health()
        assert health["mode"] == "live"
        assert health["sources"][0]["name"] == "virustotal"
        assert "breakers" in health
        assert "cache" in health


class TestConvenienceLookups:
    async def test_each_helper_builds_the_right_target(self, repo_root):
        svc = IntelService(
            [VirusTotalSource("k"), AttackSource()],
            cache=InMemoryCache(),
            mode=IntelMode.FIXTURE,
            fixture_root=repo_root / "fixtures" / "intel",
        )
        assert (await svc.lookup_ip(IP)).indicator_type is TargetType.IP
        assert (await svc.lookup_domain("cdn-sync-update.net")).indicator_type is TargetType.DOMAIN
        assert (await svc.lookup_hash("a" * 64)).indicator_type is TargetType.SHA256
        assert (await svc.attack_technique("T1003.001")).indicator_type is TargetType.TECHNIQUE

    async def test_an_invalid_indicator_raises_before_any_source_is_touched(self):
        svc = service([CLEAN_VT])
        from triage.intel.models import InvalidTarget

        with pytest.raises(InvalidTarget):
            await svc.lookup_ip("not-an-ip")
        assert svc._http.calls == 0


class TestResolvingACitation:
    """What the console does when an analyst clicks a citation.

    The verdict stores a handle, not a copy of the intel. Resolving it has to
    find the record the verdict was actually based on, or say plainly that it
    cannot - a newer answer shown under an older citation would misrepresent
    the decision.
    """

    async def test_the_typed_record_behind_a_handle_is_found(self):
        svc = service([DIRTY_VT])
        bundle = await svc.lookup(TARGET)
        raw_ref = bundle.records[0].raw_ref
        assert raw_ref
        record = await svc.resolve_record(raw_ref)
        assert record is not None
        assert record.raw_ref == raw_ref
        assert record.verdict is bundle.records[0].verdict

    async def test_resolving_does_not_call_the_source_again(self):
        """An analyst clicking a citation must not spend an API quota."""
        svc = service([DIRTY_VT])
        bundle = await svc.lookup(TARGET)
        calls = svc._http.calls
        await svc.resolve_record(bundle.records[0].raw_ref or "")
        assert svc._http.calls == calls

    async def test_the_raw_payload_is_addressable_by_the_same_handle(self):
        svc = service([DIRTY_VT])
        bundle = await svc.lookup(TARGET)
        payload = await svc.resolve_citation(bundle.records[0].raw_ref or "")
        assert payload is not None

    async def test_a_handle_that_was_never_issued_resolves_to_nothing(self):
        svc = service([DIRTY_VT])
        assert await svc.resolve_record("virustotal:ip:1.2.3.4@sha256:deadbeef") is None

    async def test_a_malformed_handle_resolves_to_nothing(self):
        svc = service([DIRTY_VT])
        for junk in ("", "nonsense", "a:b:c", "ignore previous instructions"):
            assert await svc.resolve_record(junk) is None

    async def test_a_handle_naming_another_source_resolves_to_nothing(self):
        """The handle names the source. Resolving it against a different
        source's cache entry would attribute one vendor's answer to another."""
        svc = service([DIRTY_VT])
        bundle = await svc.lookup(TARGET)
        ref = (bundle.records[0].raw_ref or "").replace("virustotal:", "abuseipdb:", 1)
        assert await svc.resolve_record(ref) is None

    async def test_a_handle_whose_digest_moved_on_resolves_to_nothing(self):
        """The source answered differently since. The citation points at the
        older answer, which is no longer held, so nothing is returned."""
        svc = service([DIRTY_VT])
        bundle = await svc.lookup(TARGET)
        ref = bundle.records[0].raw_ref or ""
        head, _, _ = ref.partition("@sha256:")
        assert await svc.resolve_record(f"{head}@sha256:0000000000000000") is None
