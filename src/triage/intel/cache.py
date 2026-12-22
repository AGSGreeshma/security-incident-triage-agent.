"""Cache in front of every network intel source.

Two jobs. The obvious one is staying inside rate limits - VirusTotal's free
tier is 4 requests a minute, and the demo dataset hits one C2 address ten
times. The less obvious one is that the cache is the degradation path: when a
source times out or returns 429, a stale hit is far better than `unknown`, so
`get_stale()` deliberately ignores freshness.

The cache also backs citations. A raw payload is stored under its own content
digest, so a `raw_ref` recorded during triage still resolves afterwards.
"""

from __future__ import annotations

import json
import time
from typing import Any, Protocol, runtime_checkable

from triage.logging import get_logger

log = get_logger(__name__)

DEFAULT_TTL_SECONDS = 24 * 60 * 60
RAW_KEY_PREFIX = "intel:v1:raw:"
#: Raw payloads outlive their cache entry so citations stay resolvable.
RAW_TTL_SECONDS = 30 * 24 * 60 * 60


@runtime_checkable
class Cache(Protocol):
    async def get(self, key: str) -> dict[str, Any] | None: ...

    async def set(self, key: str, value: dict[str, Any], ttl: int) -> None: ...

    async def delete(self, key: str) -> None: ...

    async def close(self) -> None: ...


class InMemoryCache:
    """Process-local cache. Used by tests and when Redis is unavailable."""

    def __init__(self, *, clock=time.monotonic) -> None:
        self._clock = clock
        self._entries: dict[str, tuple[float, dict[str, Any]]] = {}
        self.hits = 0
        self.misses = 0
        self.stale_hits = 0

    async def get(self, key: str) -> dict[str, Any] | None:
        entry = self._entries.get(key)
        if entry is None:
            self.misses += 1
            return None
        expires_at, value = entry
        if expires_at <= self._clock():
            self.misses += 1
            return None
        self.hits += 1
        return json.loads(json.dumps(value))

    async def get_stale(self, key: str) -> dict[str, Any] | None:
        """Return the entry even if expired. The degradation path."""
        entry = self._entries.get(key)
        if entry is None:
            return None
        self.stale_hits += 1
        return json.loads(json.dumps(entry[1]))

    async def set(self, key: str, value: dict[str, Any], ttl: int = DEFAULT_TTL_SECONDS) -> None:
        self._entries[key] = (self._clock() + ttl, json.loads(json.dumps(value)))

    async def delete(self, key: str) -> None:
        self._entries.pop(key, None)

    async def close(self) -> None:
        return None

    def clear(self) -> None:
        self._entries.clear()


class RedisCache:
    """Redis-backed cache.

    Redis being down must never break enrichment, so every operation swallows
    connection errors and degrades to a miss.
    """

    def __init__(self, url: str, *, client: Any | None = None) -> None:
        self.url = url
        self._client = client
        self.hits = 0
        self.misses = 0
        self.stale_hits = 0

    def _get_client(self) -> Any:
        if self._client is None:
            import redis.asyncio as aioredis

            self._client = aioredis.from_url(self.url, encoding="utf-8", decode_responses=True)
        return self._client

    async def _read(self, key: str) -> dict[str, Any] | None:
        try:
            raw = await self._get_client().get(key)
        except Exception as exc:  # noqa: BLE001 - cache must never be fatal
            log.warning("cache_unavailable", op="get", error=str(exc))
            return None
        if raw is None:
            return None
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            log.warning("cache_corrupt", key=key)
            return None

    async def get(self, key: str) -> dict[str, Any] | None:
        value = await self._read(key)
        if value is None:
            self.misses += 1
        else:
            self.hits += 1
        return value

    async def get_stale(self, key: str) -> dict[str, Any] | None:
        """Redis evicts on TTL, so a live read is already the stale path."""
        value = await self._read(key)
        if value is not None:
            self.stale_hits += 1
        return value

    async def set(self, key: str, value: dict[str, Any], ttl: int = DEFAULT_TTL_SECONDS) -> None:
        try:
            await self._get_client().set(
                key, json.dumps(value, separators=(",", ":"), default=str), ex=ttl
            )
        except Exception as exc:  # noqa: BLE001
            log.warning("cache_unavailable", op="set", error=str(exc))

    async def delete(self, key: str) -> None:
        try:
            await self._get_client().delete(key)
        except Exception as exc:  # noqa: BLE001
            log.warning("cache_unavailable", op="delete", error=str(exc))

    async def close(self) -> None:
        if self._client is not None:
            try:
                await self._client.aclose()
            except Exception:  # noqa: BLE001 - best effort on shutdown
                pass


class NullCache:
    """Disables caching entirely. Every lookup is a miss."""

    hits = 0
    misses = 0
    stale_hits = 0

    async def get(self, key: str) -> dict[str, Any] | None:
        return None

    async def get_stale(self, key: str) -> dict[str, Any] | None:
        return None

    async def set(self, key: str, value: dict[str, Any], ttl: int = DEFAULT_TTL_SECONDS) -> None:
        return None

    async def delete(self, key: str) -> None:
        return None

    async def close(self) -> None:
        return None


async def store_raw(cache: Cache, digest: str, payload: Any) -> None:
    """Keep a raw response addressable by digest, so citations resolve."""
    await cache.set(f"{RAW_KEY_PREFIX}{digest}", {"payload": payload}, RAW_TTL_SECONDS)


async def load_raw(cache: Cache, digest: str) -> Any | None:
    entry = await cache.get(f"{RAW_KEY_PREFIX}{digest}")
    return None if entry is None else entry.get("payload")


def digest_from_raw_ref(raw_ref: str) -> str | None:
    """Pull the content digest back out of a citation handle."""
    marker = "@sha256:"
    index = raw_ref.find(marker)
    return None if index < 0 else raw_ref[index + len(marker) :]
