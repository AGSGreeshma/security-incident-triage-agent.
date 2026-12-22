"""Postgres connection handling.

psycopg 3, async. Imported lazily so the rest of the system - tests, the intel
server, the replay tool - runs without a database driver installed or a
database reachable.
"""

from __future__ import annotations

import asyncio
import sys
from collections.abc import AsyncIterator, Coroutine
from contextlib import asynccontextmanager
from typing import Any

from triage.logging import get_logger

log = get_logger(__name__)


def configure_event_loop() -> None:
    """Make asyncio usable with psycopg on Windows.

    Python's default loop on Windows is ProactorEventLoop, and psycopg's async
    mode refuses to run on it:

        InterfaceError: Psycopg cannot use the 'ProactorEventLoop' to run in
        async mode.

    Selecting the selector loop fixes it, and costs nothing elsewhere - aiokafka
    and opensearch-py both run on it. No-op off Windows.
    """
    if sys.platform == "win32":
        policy = getattr(asyncio, "WindowsSelectorEventLoopPolicy", None)
        if policy is not None:
            asyncio.set_event_loop_policy(policy())


def run[T](coro: Coroutine[Any, Any, T]) -> T:
    """``asyncio.run`` with a loop psycopg can use."""
    configure_event_loop()
    return asyncio.run(coro)


class DatabaseUnavailable(RuntimeError):
    """Postgres could not be reached, or the driver is not installed."""


def normalize_dsn(url: str) -> str:
    """Turn a SQLAlchemy-style URL into one libpq accepts.

    ``.env`` ships ``postgresql+psycopg://`` because that is what the audit
    layer's ORM-shaped config wants; psycopg itself rejects the ``+driver``
    suffix. Normalising here keeps one URL in the environment.
    """
    text = url.strip()
    for prefix, replacement in (
        ("postgresql+psycopg://", "postgresql://"),
        ("postgresql+psycopg2://", "postgresql://"),
        ("postgres://", "postgresql://"),
    ):
        if text.startswith(prefix):
            return replacement + text[len(prefix) :]
    return text


@asynccontextmanager
async def connect(url: str, *, autocommit: bool = True) -> AsyncIterator[Any]:
    """Open one connection. Raises DatabaseUnavailable rather than leaking psycopg."""
    try:
        import psycopg
    except ModuleNotFoundError as exc:  # pragma: no cover - environment dependent
        raise DatabaseUnavailable(
            "psycopg is not installed; install the project with its dependencies"
        ) from exc

    dsn = normalize_dsn(url)
    try:
        conn = await psycopg.AsyncConnection.connect(dsn, autocommit=autocommit)
    except psycopg.Error as exc:
        raise DatabaseUnavailable(f"cannot reach Postgres: {type(exc).__name__}") from exc

    try:
        yield conn
    finally:
        await conn.close()


async def reachable(url: str) -> bool:
    """True when a trivial query succeeds. Used by health checks and the CLI."""
    try:
        async with connect(url) as conn:
            async with conn.cursor() as cur:
                await cur.execute("SELECT 1")
                await cur.fetchone()
        return True
    except DatabaseUnavailable:
        return False
