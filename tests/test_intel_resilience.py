"""Cache, circuit breaker and HTTP transport: the failure machinery.

The service-level behaviour these feed into is covered in
tests/test_intel_service.py; this file pins the pieces individually.
"""

from __future__ import annotations

import httpx
import pytest

from triage.intel.breaker import BreakerRegistry, BreakerState, CircuitBreaker
from triage.intel.cache import (
    InMemoryCache,
    NullCache,
    digest_from_raw_ref,
    load_raw,
    store_raw,
)
from triage.intel.models import EnrichmentTarget, FailureKind
from triage.intel.transport import (
    FetchError,
    FixtureFetcher,
    HttpFetcher,
    RateLimited,
    Request,
    fixture_filename,
    redact,
    safe_request_summary,
)

TARGET = EnrichmentTarget.parse("ip", "185.220.101.47")


class FakeClock:
    def __init__(self, now: float = 1000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


# ---------------------------------------------------------------- cache


class TestCache:
    async def test_miss_then_hit(self):
        cache = InMemoryCache()
        assert await cache.get("k") is None
        await cache.set("k", {"v": 1}, ttl=60)
        assert await cache.get("k") == {"v": 1}
        assert cache.misses == 1
        assert cache.hits == 1

    async def test_entries_expire(self):
        clock = FakeClock()
        cache = InMemoryCache(clock=clock)
        await cache.set("k", {"v": 1}, ttl=60)
        clock.advance(59)
        assert await cache.get("k") == {"v": 1}
        clock.advance(2)
        assert await cache.get("k") is None

    async def test_stale_read_ignores_expiry(self):
        """The degradation path: expired beats nothing when a source is down."""
        clock = FakeClock()
        cache = InMemoryCache(clock=clock)
        await cache.set("k", {"v": 1}, ttl=60)
        clock.advance(600)
        assert await cache.get("k") is None
        assert await cache.get_stale("k") == {"v": 1}

    async def test_stale_read_of_an_absent_key_is_none(self):
        assert await InMemoryCache().get_stale("nope") is None

    async def test_entries_are_copied_not_aliased(self):
        cache = InMemoryCache()
        value = {"nested": {"n": 1}}
        await cache.set("k", value, ttl=60)
        value["nested"]["n"] = 99
        assert (await cache.get("k"))["nested"]["n"] == 1

    async def test_delete(self):
        cache = InMemoryCache()
        await cache.set("k", {"v": 1}, ttl=60)
        await cache.delete("k")
        assert await cache.get("k") is None

    async def test_null_cache_never_stores(self):
        cache = NullCache()
        await cache.set("k", {"v": 1}, ttl=60)
        assert await cache.get("k") is None


class TestRawCitations:
    async def test_raw_payload_round_trips_by_digest(self):
        cache = InMemoryCache()
        await store_raw(cache, "abc123", {"data": "original"})
        assert await load_raw(cache, "abc123") == {"data": "original"}

    async def test_missing_digest_resolves_to_none(self):
        assert await load_raw(InMemoryCache(), "nope") is None

    def test_digest_extracted_from_a_citation_handle(self):
        assert digest_from_raw_ref("virustotal:ip:1.1.1.1@sha256:deadbeef") == "deadbeef"

    def test_a_handle_without_a_digest_yields_none(self):
        assert digest_from_raw_ref("no-digest-here") is None


# -------------------------------------------------------------- breaker


class TestCircuitBreaker:
    def test_starts_closed_and_allows(self):
        breaker = CircuitBreaker("vt")
        assert breaker.state is BreakerState.CLOSED
        assert breaker.allow() is True

    def test_opens_at_the_threshold(self):
        breaker = CircuitBreaker("vt", failure_threshold=3)
        for _ in range(2):
            breaker.record_failure()
        assert breaker.state is BreakerState.CLOSED
        breaker.record_failure()
        assert breaker.state is BreakerState.OPEN
        assert breaker.allow() is False

    def test_a_success_resets_the_failure_count(self):
        breaker = CircuitBreaker("vt", failure_threshold=3)
        breaker.record_failure()
        breaker.record_failure()
        breaker.record_success()
        breaker.record_failure()
        assert breaker.state is BreakerState.CLOSED

    def test_recovers_to_half_open_after_the_timeout(self):
        clock = FakeClock()
        breaker = CircuitBreaker("vt", failure_threshold=1, recovery_timeout=30, clock=clock)
        breaker.record_failure()
        assert breaker.state is BreakerState.OPEN
        clock.advance(29)
        assert breaker.state is BreakerState.OPEN
        clock.advance(2)
        assert breaker.state is BreakerState.HALF_OPEN

    def test_half_open_admits_exactly_one_probe(self):
        clock = FakeClock()
        breaker = CircuitBreaker("vt", failure_threshold=1, recovery_timeout=1, clock=clock)
        breaker.record_failure()
        clock.advance(2)
        assert breaker.allow() is True
        assert breaker.allow() is False

    def test_a_successful_probe_closes_the_circuit(self):
        clock = FakeClock()
        breaker = CircuitBreaker("vt", failure_threshold=1, recovery_timeout=1, clock=clock)
        breaker.record_failure()
        clock.advance(2)
        breaker.allow()
        breaker.record_success()
        assert breaker.state is BreakerState.CLOSED
        assert breaker.allow() is True

    def test_a_failed_probe_reopens_for_a_full_timeout(self):
        clock = FakeClock()
        breaker = CircuitBreaker("vt", failure_threshold=1, recovery_timeout=10, clock=clock)
        breaker.record_failure()
        clock.advance(11)
        breaker.allow()
        breaker.record_failure()
        assert breaker.state is BreakerState.OPEN
        clock.advance(5)
        assert breaker.state is BreakerState.OPEN
        clock.advance(6)
        assert breaker.state is BreakerState.HALF_OPEN

    def test_threshold_must_be_positive(self):
        with pytest.raises(ValueError):
            CircuitBreaker("vt", failure_threshold=0)

    def test_registry_gives_one_breaker_per_source(self):
        registry = BreakerRegistry()
        assert registry.get("vt") is registry.get("vt")
        assert registry.get("vt") is not registry.get("abuseipdb")

    def test_registry_isolates_failures_between_sources(self):
        registry = BreakerRegistry(failure_threshold=1)
        registry.get("vt").record_failure()
        assert registry.get("vt").state is BreakerState.OPEN
        assert registry.get("abuseipdb").state is BreakerState.CLOSED


# ------------------------------------------------------------ transport


def mock_fetcher(handler, **kwargs) -> HttpFetcher:
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    kwargs.setdefault("sleep", _no_sleep)
    return HttpFetcher(client=client, **kwargs)


async def _no_sleep(_seconds: float) -> None:
    return None


class TestHttpFetcher:
    async def test_successful_json(self):
        fetcher = mock_fetcher(lambda r: httpx.Response(200, json={"ok": True}))
        outcome = await fetcher.fetch("vt", TARGET, Request(url="https://example.test/x"))
        assert outcome.found is True
        assert outcome.payload == {"ok": True}

    async def test_404_is_an_answer_not_a_failure(self):
        fetcher = mock_fetcher(lambda r: httpx.Response(404))
        outcome = await fetcher.fetch("vt", TARGET, Request(url="https://example.test/x"))
        assert outcome.found is False
        assert outcome.status == 404

    async def test_timeout_raises_after_retrying_once(self):
        calls = {"n": 0}

        def handler(request):
            calls["n"] += 1
            raise httpx.ReadTimeout("too slow", request=request)

        fetcher = mock_fetcher(handler, retries=1)
        with pytest.raises(FetchError) as exc:
            await fetcher.fetch("vt", TARGET, Request(url="https://example.test/x"))
        assert exc.value.kind is FailureKind.TIMEOUT
        assert calls["n"] == 2

    async def test_a_retry_that_succeeds_returns_the_result(self):
        calls = {"n": 0}

        def handler(request):
            calls["n"] += 1
            if calls["n"] == 1:
                raise httpx.ConnectError("boom", request=request)
            return httpx.Response(200, json={"recovered": True})

        fetcher = mock_fetcher(handler, retries=1)
        outcome = await fetcher.fetch("vt", TARGET, Request(url="https://example.test/x"))
        assert outcome.payload == {"recovered": True}
        assert calls["n"] == 2

    async def test_429_is_never_retried(self):
        calls = {"n": 0}

        def handler(request):
            calls["n"] += 1
            return httpx.Response(429)

        fetcher = mock_fetcher(handler, retries=3)
        with pytest.raises(RateLimited):
            await fetcher.fetch("vt", TARGET, Request(url="https://example.test/x"))
        assert calls["n"] == 1, "hammering a rate limiter is how you get banned"

    async def test_malformed_json_is_not_retried(self):
        calls = {"n": 0}

        def handler(request):
            calls["n"] += 1
            return httpx.Response(200, text="<html>not json</html>")

        fetcher = mock_fetcher(handler, retries=2)
        with pytest.raises(FetchError) as exc:
            await fetcher.fetch("vt", TARGET, Request(url="https://example.test/x"))
        assert exc.value.kind is FailureKind.MALFORMED
        assert calls["n"] == 1, "a retry cannot fix bad JSON"

    async def test_5xx_is_retried(self):
        calls = {"n": 0}

        def handler(request):
            calls["n"] += 1
            return httpx.Response(503)

        fetcher = mock_fetcher(handler, retries=1)
        with pytest.raises(FetchError) as exc:
            await fetcher.fetch("vt", TARGET, Request(url="https://example.test/x"))
        assert exc.value.kind is FailureKind.HTTP_ERROR
        assert calls["n"] == 2

    async def test_401_does_not_echo_the_response_body(self):
        # Some APIs reflect the supplied key back in the error body.
        fetcher = mock_fetcher(
            lambda r: httpx.Response(401, json={"error": "bad key sk-secret-123"}), retries=0
        )
        with pytest.raises(FetchError) as exc:
            await fetcher.fetch("vt", TARGET, Request(url="https://example.test/x"))
        assert "sk-secret-123" not in str(exc.value)
        assert exc.value.detail == "HTTP 401"

    async def test_headers_and_params_are_sent(self):
        seen = {}

        def handler(request):
            seen["key"] = request.headers.get("x-apikey")
            seen["url"] = str(request.url)
            return httpx.Response(200, json={})

        fetcher = mock_fetcher(handler)
        await fetcher.fetch(
            "vt",
            TARGET,
            Request(url="https://example.test/x", params={"q": "1"}, headers={"x-apikey": "k"}),
        )
        assert seen["key"] == "k"
        assert "q=1" in seen["url"]


class TestRedaction:
    def test_sensitive_params_are_redacted(self):
        assert redact({"apikey": "secret", "ip": "1.1.1.1"}) == {
            "apikey": "***redacted***",
            "ip": "1.1.1.1",
        }

    def test_sensitive_headers_are_redacted_case_insensitively(self):
        assert redact({"X-ApiKey": "secret"})["X-ApiKey"] == "***redacted***"
        assert redact({"Authorization": "Bearer x"})["Authorization"] == "***redacted***"

    def test_redaction_recurses(self):
        assert redact({"outer": {"token": "s"}})["outer"]["token"] == "***redacted***"

    def test_request_summary_carries_no_credentials(self):
        summary = safe_request_summary(
            Request(
                url="https://api.example/x",
                params={"key": "SECRET-KEY"},
                headers={"Key": "SECRET-KEY"},
            )
        )
        assert "SECRET-KEY" not in str(summary)
        assert summary["url"] == "https://api.example/x"


class TestFixtureFetcher:
    def test_filename_is_filesystem_safe(self):
        name = fixture_filename(EnrichmentTarget.parse("domain", "cdn-sync-update.net"))
        assert name == "domain__cdn-sync-update.net.json"
        assert "/" not in name

    async def test_reads_a_bare_payload(self, tmp_path):
        path = tmp_path / "vt" / fixture_filename(TARGET)
        path.parent.mkdir(parents=True)
        path.write_text('{"data": 1}', encoding="utf-8")
        outcome = await FixtureFetcher(tmp_path).fetch("vt", TARGET, Request(url=""))
        assert outcome.payload == {"data": 1}

    async def test_a_missing_fixture_is_a_404_not_an_error(self, tmp_path):
        outcome = await FixtureFetcher(tmp_path).fetch("vt", TARGET, Request(url=""))
        assert outcome.found is False

    async def test_strict_mode_raises_on_a_missing_fixture(self, tmp_path):
        with pytest.raises(FetchError):
            await FixtureFetcher(tmp_path, strict=True).fetch("vt", TARGET, Request(url=""))

    @pytest.mark.parametrize(
        ("status", "expected"),
        [(429, RateLimited), (500, FetchError), (408, FetchError), (403, FetchError)],
    )
    async def test_a_fixture_can_stage_a_failure(self, tmp_path, status, expected):
        path = tmp_path / "vt" / fixture_filename(TARGET)
        path.parent.mkdir(parents=True)
        path.write_text(f'{{"status": {status}, "payload": null}}', encoding="utf-8")
        with pytest.raises(expected):
            await FixtureFetcher(tmp_path).fetch("vt", TARGET, Request(url=""))

    async def test_a_corrupt_fixture_is_reported_as_malformed(self, tmp_path):
        path = tmp_path / "vt" / fixture_filename(TARGET)
        path.parent.mkdir(parents=True)
        path.write_text("{not json", encoding="utf-8")
        with pytest.raises(FetchError) as exc:
            await FixtureFetcher(tmp_path).fetch("vt", TARGET, Request(url=""))
        assert exc.value.kind is FailureKind.MALFORMED
