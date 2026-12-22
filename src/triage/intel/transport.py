"""How intel sources actually reach their data: HTTP, or recorded fixtures.

Sources never touch httpx directly. They describe a `Request` and hand it to a
fetcher, which is either `HttpFetcher` (5s timeout, one retry with backoff) or
`FixtureFetcher` (replays `fixtures/intel/`). That split is what makes
`INTEL_MODE=fixture` work with no keys and no network, and it is why the tests
can exercise timeouts and 429s without a real server.

A 404 is not a failure. "VirusTotal has never seen this hash" is a real
answer, and a useful one, so it comes back as `found=False` rather than an
exception. Only genuine faults raise.

Nothing here ever logs a key: `redact()` scrubs sensitive params and headers,
and the raw request is never logged at all.
"""

from __future__ import annotations

import asyncio
import json
import random
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

import httpx

from triage.intel.models import EnrichmentTarget, FailureKind
from triage.logging import get_logger

log = get_logger(__name__)

DEFAULT_TIMEOUT_SECONDS = 5.0
DEFAULT_RETRIES = 1
BACKOFF_BASE_SECONDS = 0.25

#: Query parameters and headers whose values must never be logged.
SENSITIVE_PARAMS = frozenset({"key", "apikey", "api_key", "token", "auth", "access_key"})
SENSITIVE_HEADERS = frozenset({"x-apikey", "authorization", "api-key", "x-api-key", "key"})
REDACTED = "***redacted***"


class FetchError(Exception):
    """A source could not be reached or did not answer usefully."""

    def __init__(self, kind: FailureKind, detail: str) -> None:
        super().__init__(detail)
        self.kind = kind
        self.detail = detail


class RateLimited(FetchError):
    def __init__(self, detail: str = "rate limited") -> None:
        super().__init__(FailureKind.RATE_LIMIT, detail)


@dataclass(slots=True)
class Request:
    url: str
    params: dict[str, Any] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)


@dataclass(slots=True)
class FetchOutcome:
    """`found=False` means the source answered, and has no record."""

    found: bool
    payload: Any = None
    status: int = 200


def redact(value: Any) -> Any:
    """Scrub secrets from anything about to be logged."""
    if isinstance(value, dict):
        out: dict[Any, Any] = {}
        for key, item in value.items():
            name = str(key).strip().lower()
            if name in SENSITIVE_PARAMS or name in SENSITIVE_HEADERS:
                out[key] = REDACTED
            else:
                out[key] = redact(item)
        return out
    if isinstance(value, list):
        return [redact(v) for v in value]
    return value


def safe_request_summary(request: Request) -> dict[str, Any]:
    """A loggable description of a request, with no credentials in it."""
    return {
        "url": request.url,
        "params": redact(dict(request.params)),
        "headers": redact(dict(request.headers)),
    }


@runtime_checkable
class Fetcher(Protocol):
    async def fetch(
        self, source: str, target: EnrichmentTarget, request: Request
    ) -> FetchOutcome: ...

    async def close(self) -> None: ...


class HttpFetcher:
    """Real HTTP, with a hard timeout and exactly one retry.

    Retries only what is worth retrying - a timeout, a transport error or a 5xx.
    A 429 is never retried: hammering a rate limiter is how you get banned, and
    the caller has a better move available (fall back to the cache).
    """

    def __init__(
        self,
        *,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        retries: int = DEFAULT_RETRIES,
        client: httpx.AsyncClient | None = None,
        sleep=asyncio.sleep,
        rng: random.Random | None = None,
    ) -> None:
        self.timeout = timeout
        self.retries = retries
        self._client = client
        self._owns_client = client is None
        self._sleep = sleep
        self._rng = rng or random.Random()

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(timeout=self.timeout)
        return self._client

    async def fetch(self, source: str, target: EnrichmentTarget, request: Request) -> FetchOutcome:
        attempts = self.retries + 1
        last: FetchError | None = None

        for attempt in range(1, attempts + 1):
            try:
                return await self._attempt(source, request)
            except RateLimited:
                raise  # never retried
            except FetchError as exc:
                last = exc
                if exc.kind is FailureKind.MALFORMED:
                    raise  # a retry will not fix bad JSON
                if attempt < attempts:
                    delay = BACKOFF_BASE_SECONDS * (2 ** (attempt - 1))
                    delay += self._rng.uniform(0, BACKOFF_BASE_SECONDS)
                    log.warning(
                        "intel_retry",
                        source=source,
                        attempt=attempt,
                        kind=exc.kind.value,
                        delay_s=round(delay, 3),
                    )
                    await self._sleep(delay)

        raise last or FetchError(FailureKind.TRANSPORT, "request failed")

    async def _attempt(self, source: str, request: Request) -> FetchOutcome:
        try:
            response = await self._get_client().get(
                request.url,
                params=request.params or None,
                headers=request.headers or None,
                timeout=self.timeout,
            )
        except httpx.TimeoutException as exc:
            raise FetchError(FailureKind.TIMEOUT, f"timeout after {self.timeout}s") from exc
        except httpx.HTTPError as exc:
            raise FetchError(FailureKind.TRANSPORT, type(exc).__name__) from exc

        if response.status_code == 429:
            raise RateLimited("HTTP 429 from " + source)
        if response.status_code == 404:
            return FetchOutcome(found=False, payload=None, status=404)
        if response.status_code >= 500:
            raise FetchError(FailureKind.HTTP_ERROR, f"HTTP {response.status_code}")
        if response.status_code >= 400:
            # 401/403 means the key is wrong. Say so without quoting the body,
            # which some APIs echo the key into.
            raise FetchError(FailureKind.HTTP_ERROR, f"HTTP {response.status_code}")

        try:
            payload = response.json()
        except (json.JSONDecodeError, ValueError) as exc:
            raise FetchError(FailureKind.MALFORMED, "response was not valid JSON") from exc
        return FetchOutcome(found=True, payload=payload, status=response.status_code)

    async def close(self) -> None:
        if self._client is not None and self._owns_client:
            await self._client.aclose()
            self._client = None


def fixture_filename(target: EnrichmentTarget) -> str:
    """Filesystem-safe name for an indicator."""
    safe = "".join(c if c.isalnum() or c in "._-" else "_" for c in target.value)
    return f"{target.type.value}__{safe}.json"


class FixtureFetcher:
    """Replays recorded responses from `fixtures/intel/<source>/`.

    A fixture may be a bare payload, or `{"status": 200, "payload": {...}}`.
    The wrapped form lets a fixture reproduce a 429 or a 500, which is how the
    demo's "intel API is failing" path is staged without touching the network.
    """

    def __init__(self, root: str | Path, *, strict: bool = False) -> None:
        self.root = Path(root)
        self.strict = strict
        self.reads = 0
        self.misses = 0

    def path_for(self, source: str, target: EnrichmentTarget) -> Path:
        return self.root / source / fixture_filename(target)

    async def fetch(self, source: str, target: EnrichmentTarget, request: Request) -> FetchOutcome:
        path = self.path_for(source, target)
        if not path.exists():
            self.misses += 1
            if self.strict:
                raise FetchError(FailureKind.NOT_CONFIGURED, f"no fixture for {source}/{target}")
            # Not recorded: the honest answer is "this source has no record".
            return FetchOutcome(found=False, payload=None, status=404)

        self.reads += 1
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise FetchError(FailureKind.MALFORMED, f"corrupt fixture {path.name}") from exc

        if isinstance(data, dict) and "status" in data and "payload" in data:
            status = int(data["status"])
            if status == 429:
                raise RateLimited(f"fixture 429 from {source}")
            if status == 404:
                return FetchOutcome(found=False, payload=None, status=404)
            if status >= 500:
                raise FetchError(FailureKind.HTTP_ERROR, f"fixture HTTP {status}")
            if status == 408:
                raise FetchError(FailureKind.TIMEOUT, "fixture timeout")
            if status >= 400:
                raise FetchError(FailureKind.HTTP_ERROR, f"fixture HTTP {status}")
            return FetchOutcome(found=True, payload=data["payload"], status=status)

        return FetchOutcome(found=True, payload=data, status=200)

    async def close(self) -> None:
        return None


class FailingFetcher:
    """Always fails. Used by tests and by the live failure-path demo."""

    def __init__(
        self, kind: FailureKind = FailureKind.TIMEOUT, detail: str = "forced failure"
    ) -> None:
        self.kind = kind
        self.detail = detail
        self.calls = 0

    async def fetch(self, source: str, target: EnrichmentTarget, request: Request) -> FetchOutcome:
        self.calls += 1
        if self.kind is FailureKind.RATE_LIMIT:
            raise RateLimited(self.detail)
        raise FetchError(self.kind, self.detail)

    async def close(self) -> None:
        return None
