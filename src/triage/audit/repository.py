"""Audit persistence: append, read, verify, checkpoint.

``append`` is the only write. It reads the head and inserts the next entry
inside one transaction, holding a transaction-scoped advisory lock so two
writers cannot both build on the same head. The lock is belt; ``UNIQUE
(prev_hash)`` is braces - if the lock were somehow skipped, the second insert
would violate the no-fork constraint rather than quietly producing two chains.

There is no ``update`` and no ``delete``, and not because they were forgotten.
A correction to an audit log is a new entry saying what was wrong, never an
edit to the entry that was wrong.
"""

from __future__ import annotations

import asyncio
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any, Protocol, runtime_checkable

from triage.audit.chain import (
    GENESIS_PREV_HASH,
    Verification,
    entry_hash,
    hash_payload,
    verify_chain,
)
from triage.audit.models import AuditEntry, Checkpoint, EventKind, build_payload
from triage.db.pool import connect
from triage.logging import get_logger

log = get_logger(__name__)

#: A fixed, arbitrary key for the advisory lock that serialises appends.
#: Transaction-scoped, so it is released on commit or rollback without any
#: cleanup path to get wrong.
APPEND_LOCK_KEY = 0x7A17_AED17  # "triaged audit", loosely

#: The actor recorded for the genesis entry. Not a service identity: nothing
#: chose to write it, the chain simply has to start somewhere.
GENESIS_ACTOR = "system"


@runtime_checkable
class AuditLog(Protocol):
    """Append and read. Note the absence of anything else."""

    async def append(
        self,
        kind: EventKind,
        actor: str,
        payload: Mapping[str, Any],
        *,
        incident_id: str | None = None,
        plan_hash: str | None = None,
        ts: datetime | None = None,
    ) -> AuditEntry: ...

    async def head(self) -> AuditEntry | None: ...

    async def entries(
        self, *, limit: int = 200, offset: int = 0, incident_id: str | None = None
    ) -> list[AuditEntry]: ...

    async def count(self) -> int: ...

    async def verify(self, *, checkpoint: Checkpoint | None = None) -> Verification: ...

    async def save_checkpoint(self, note: str = "") -> Checkpoint: ...

    async def latest_checkpoint(self) -> Checkpoint | None: ...

    async def close(self) -> None: ...


def _build_entry(
    *,
    seq: int,
    kind: EventKind,
    actor: str,
    payload: Mapping[str, Any],
    prev_hash: str,
    incident_id: str | None,
    plan_hash: str | None,
    ts: datetime | None,
) -> AuditEntry:
    """Assemble and hash one entry. Shared by both repositories."""
    checked = build_payload(payload)
    moment = (ts or datetime.now(tz=UTC)).astimezone(UTC)
    payload_digest = hash_payload(checked)
    return AuditEntry(
        seq=seq,
        ts=moment,
        kind=kind,
        actor=actor,
        incident_id=incident_id,
        plan_hash=plan_hash,
        payload=checked,
        payload_hash=payload_digest,
        prev_hash=prev_hash,
        hash=entry_hash(
            seq=seq,
            ts=moment,
            kind=kind.value,
            actor=actor,
            payload_hash=payload_digest,
            prev_hash=prev_hash,
            incident_id=incident_id,
            plan_hash=plan_hash,
        ),
    )


class InMemoryAuditLog:
    """Test double with the same chain rules as the database.

    Holds the same invariants the schema does - one genesis, no forks,
    contiguous sequence - so a test that passes here means something about the
    real thing. It cannot model the append-only *enforcement*, because that is
    a property of Postgres; those tests run against the database.
    """

    def __init__(self) -> None:
        self._entries: list[AuditEntry] = []
        self._checkpoints: list[Checkpoint] = []
        self._lock = asyncio.Lock()

    async def append(
        self,
        kind: EventKind,
        actor: str,
        payload: Mapping[str, Any],
        *,
        incident_id: str | None = None,
        plan_hash: str | None = None,
        ts: datetime | None = None,
    ) -> AuditEntry:
        async with self._lock:
            if not self._entries:
                await self._genesis_locked()
            previous = self._entries[-1]
            entry = _build_entry(
                seq=previous.seq + 1,
                kind=kind,
                actor=actor,
                payload=payload,
                prev_hash=previous.hash,
                incident_id=incident_id,
                plan_hash=plan_hash,
                ts=ts,
            )
            self._entries.append(entry)
            return entry

    async def _genesis_locked(self) -> AuditEntry:
        entry = _build_entry(
            seq=0,
            kind=EventKind.GENESIS,
            actor=GENESIS_ACTOR,
            payload={"chain": "triage-audit", "version": 1},
            prev_hash=GENESIS_PREV_HASH,
            incident_id=None,
            plan_hash=None,
            ts=None,
        )
        self._entries.append(entry)
        return entry

    async def ensure_genesis(self) -> AuditEntry:
        async with self._lock:
            if self._entries:
                return self._entries[0]
            return await self._genesis_locked()

    async def head(self) -> AuditEntry | None:
        return self._entries[-1] if self._entries else None

    async def entries(
        self, *, limit: int = 200, offset: int = 0, incident_id: str | None = None
    ) -> list[AuditEntry]:
        rows = self._entries
        if incident_id is not None:
            rows = [e for e in rows if e.incident_id == incident_id]
        return list(rows[offset : offset + limit])

    async def all_entries(self) -> list[AuditEntry]:
        return list(self._entries)

    async def count(self) -> int:
        return len(self._entries)

    async def verify(self, *, checkpoint: Checkpoint | None = None) -> Verification:
        payload = checkpoint.as_dict() if checkpoint else None
        if payload is None:
            stored = await self.latest_checkpoint()
            payload = stored.as_dict() if stored else None
        return verify_chain([e.for_verification() for e in self._entries], checkpoint=payload)

    async def save_checkpoint(self, note: str = "") -> Checkpoint:
        current = await self.head()
        if current is None:
            raise ValueError("cannot checkpoint an empty chain")
        checkpoint = Checkpoint(
            seq=current.seq,
            head_hash=current.hash,
            entry_count=len(self._entries),
            exported_at=datetime.now(tz=UTC),
            note=note,
        )
        self._checkpoints.append(checkpoint)
        return checkpoint

    async def latest_checkpoint(self) -> Checkpoint | None:
        return self._checkpoints[-1] if self._checkpoints else None

    async def close(self) -> None:
        return None

    # -- test hooks ---------------------------------------------------------
    #
    # Tampering is what the chain exists to detect, so the double has to be
    # able to do it. These are deliberately ugly names.

    def _tamper_payload(self, seq: int, payload: Mapping[str, Any]) -> None:
        self._entries[seq] = self._entries[seq].model_copy(update={"payload": dict(payload)})

    def _tamper_delete(self, seq: int) -> None:
        del self._entries[seq]

    def _tamper_truncate(self, keep: int) -> None:
        del self._entries[keep:]

    def _tamper_swap(self, a: int, b: int) -> None:
        self._entries[a], self._entries[b] = self._entries[b], self._entries[a]


_SELECT = """
    SELECT seq, ts, kind, actor, incident_id, plan_hash,
           payload, payload_hash, prev_hash, hash
    FROM audit_log
"""


def _row_to_entry(row: Sequence[Any]) -> AuditEntry:
    return AuditEntry(
        seq=int(row[0]),
        ts=row[1],
        kind=EventKind(row[2]),
        actor=row[3],
        incident_id=row[4],
        plan_hash=row[5],
        payload=row[6] or {},
        payload_hash=row[7],
        prev_hash=row[8],
        hash=row[9],
    )


class PostgresAuditLog:
    """The real thing. One connection, opened on first use."""

    def __init__(self, url: str) -> None:
        self.url = url
        self._ctx: Any | None = None
        self._conn: Any | None = None
        self._open_lock = asyncio.Lock()

    async def _connection(self) -> Any:
        if self._conn is None:
            async with self._open_lock:
                if self._conn is None:
                    self._ctx = connect(self.url, autocommit=True)
                    self._conn = await self._ctx.__aenter__()
        return self._conn

    async def close(self) -> None:
        if self._ctx is not None:
            await self._ctx.__aexit__(None, None, None)
            self._ctx = None
            self._conn = None

    async def append(
        self,
        kind: EventKind,
        actor: str,
        payload: Mapping[str, Any],
        *,
        incident_id: str | None = None,
        plan_hash: str | None = None,
        ts: datetime | None = None,
    ) -> AuditEntry:
        """Append one entry. Safe under concurrent writers."""
        from psycopg.types.json import Jsonb

        conn = await self._connection()
        async with conn.transaction(), conn.cursor() as cur:
            # Serialise appends. Transaction-scoped, so there is no release
            # path to leak: commit or rollback both drop it.
            await cur.execute("SELECT pg_advisory_xact_lock(%s)", (APPEND_LOCK_KEY,))

            await cur.execute("SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1")
            row = await cur.fetchone()
            if row is None:
                genesis = _build_entry(
                    seq=0,
                    kind=EventKind.GENESIS,
                    actor=GENESIS_ACTOR,
                    payload={"chain": "triage-audit", "version": 1},
                    prev_hash=GENESIS_PREV_HASH,
                    incident_id=None,
                    plan_hash=None,
                    ts=None,
                )
                await self._insert(cur, genesis, Jsonb)
                previous_seq, previous_hash = genesis.seq, genesis.hash
            else:
                previous_seq, previous_hash = int(row[0]), str(row[1])

            entry = _build_entry(
                seq=previous_seq + 1,
                kind=kind,
                actor=actor,
                payload=payload,
                prev_hash=previous_hash,
                incident_id=incident_id,
                plan_hash=plan_hash,
                ts=ts,
            )
            await self._insert(cur, entry, Jsonb)
        return entry

    @staticmethod
    async def _insert(cur: Any, entry: AuditEntry, jsonb: Any) -> None:
        await cur.execute(
            """
            INSERT INTO audit_log
                (seq, ts, kind, actor, incident_id, plan_hash,
                 payload, payload_hash, prev_hash, hash)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                entry.seq,
                entry.ts,
                entry.kind.value,
                entry.actor,
                entry.incident_id,
                entry.plan_hash,
                jsonb(entry.payload),
                entry.payload_hash,
                entry.prev_hash,
                entry.hash,
            ),
        )

    async def ensure_genesis(self) -> AuditEntry:
        current = await self.first()
        if current is not None:
            return current
        # append() writes the genesis entry when the log is empty, so the
        # cheapest way to guarantee one is to append the fact that we looked.
        await self.append(
            EventKind.CHECKPOINT_EXPORTED,
            GENESIS_ACTOR,
            {"reason": "chain initialised"},
        )
        found = await self.first()
        assert found is not None  # noqa: S101 - just written
        return found

    async def first(self) -> AuditEntry | None:
        conn = await self._connection()
        async with conn.cursor() as cur:
            await cur.execute(_SELECT + " ORDER BY seq ASC LIMIT 1")
            row = await cur.fetchone()
        return _row_to_entry(row) if row else None

    async def head(self) -> AuditEntry | None:
        conn = await self._connection()
        async with conn.cursor() as cur:
            await cur.execute(_SELECT + " ORDER BY seq DESC LIMIT 1")
            row = await cur.fetchone()
        return _row_to_entry(row) if row else None

    async def entries(
        self, *, limit: int = 200, offset: int = 0, incident_id: str | None = None
    ) -> list[AuditEntry]:
        conn = await self._connection()
        async with conn.cursor() as cur:
            if incident_id is None:
                await cur.execute(
                    _SELECT + " ORDER BY seq ASC OFFSET %s LIMIT %s", (offset, limit)
                )
            else:
                await cur.execute(
                    _SELECT + " WHERE incident_id = %s ORDER BY seq ASC OFFSET %s LIMIT %s",
                    (incident_id, offset, limit),
                )
            rows = await cur.fetchall()
        return [_row_to_entry(r) for r in rows]

    async def entries_for_plan(self, plan_hash: str) -> list[AuditEntry]:
        conn = await self._connection()
        async with conn.cursor() as cur:
            await cur.execute(_SELECT + " WHERE plan_hash = %s ORDER BY seq ASC", (plan_hash,))
            rows = await cur.fetchall()
        return [_row_to_entry(r) for r in rows]

    async def count(self) -> int:
        conn = await self._connection()
        async with conn.cursor() as cur:
            await cur.execute("SELECT count(*) FROM audit_log")
            row = await cur.fetchone()
        return int(row[0]) if row else 0

    async def verify(self, *, checkpoint: Checkpoint | None = None) -> Verification:
        """Walk the whole chain.

        Reads every entry. That is the point - a sampled verification would
        miss the one edited row, which is the only row that matters. At the
        volumes this system produces it is a cheap scan; a log large enough
        for that to hurt wants incremental verification from the last
        checkpoint, which the checkpoint table already makes possible.
        """
        reference = checkpoint or await self.latest_checkpoint()
        conn = await self._connection()
        async with conn.cursor() as cur:
            await cur.execute(_SELECT + " ORDER BY seq ASC")
            rows = await cur.fetchall()
        entries = [_row_to_entry(r).for_verification() for r in rows]
        return verify_chain(entries, checkpoint=reference.as_dict() if reference else None)

    async def save_checkpoint(self, note: str = "") -> Checkpoint:
        current = await self.head()
        if current is None:
            raise ValueError("cannot checkpoint an empty chain")
        total = await self.count()
        conn = await self._connection()
        async with conn.cursor() as cur:
            await cur.execute(
                """
                INSERT INTO audit_checkpoints (seq, head_hash, entry_count, note)
                VALUES (%s, %s, %s, %s)
                RETURNING exported_at
                """,
                (current.seq, current.hash, total, note),
            )
            row = await cur.fetchone()
        return Checkpoint(
            seq=current.seq,
            head_hash=current.hash,
            entry_count=total,
            exported_at=row[0],
            note=note,
        )

    async def latest_checkpoint(self) -> Checkpoint | None:
        conn = await self._connection()
        async with conn.cursor() as cur:
            await cur.execute(
                """
                SELECT seq, head_hash, entry_count, exported_at, note
                FROM audit_checkpoints ORDER BY seq DESC, id DESC LIMIT 1
                """
            )
            row = await cur.fetchone()
        if row is None:
            return None
        return Checkpoint(
            seq=int(row[0]),
            head_hash=row[1],
            entry_count=int(row[2]),
            exported_at=row[3],
            note=row[4] or "",
        )


def audit_log_for(url: str | None) -> AuditLog:
    """Postgres when a URL is given, otherwise the in-memory double."""
    if not url:
        return InMemoryAuditLog()
    return PostgresAuditLog(url)
