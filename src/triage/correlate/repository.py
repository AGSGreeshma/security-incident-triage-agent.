"""Incident persistence.

``save`` is a full replace of one incident's rows inside a transaction: the
incident, its alerts, entities, techniques, timeline and merge redirects all
land together or not at all. A half-written incident - alerts stored but no
timeline - would read as a real, empty-looking incident, and milestone 5 will
hash these rows into the audit chain.

Alert membership is exclusive, enforced by a UNIQUE on ``incident_alerts``.
When correlation moves an alert between incidents the old row must go first,
which is why ``save`` clears membership for the incident's alerts before
inserting.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from datetime import UTC, datetime
from typing import Any, Protocol, runtime_checkable

from triage.correlate.entities import SuppressionReason
from triage.correlate.models import (
    IgnoredEntity,
    Incident,
    IncidentStatus,
    TechniqueRef,
    TimelineEvent,
)
from triage.db.pool import connect
from triage.logging import get_logger
from triage.schemas.alert import Severity

log = get_logger(__name__)


@runtime_checkable
class IncidentRepository(Protocol):
    """Read/write contract for incidents."""

    async def save(self, incident: Incident) -> None: ...

    async def save_many(self, incidents: Sequence[Incident]) -> int: ...

    async def get(self, incident_id: str) -> Incident | None: ...

    async def list_incidents(self, *, limit: int = 100) -> list[Incident]: ...

    async def incident_for_alert(self, alert_id: str) -> Incident | None: ...

    async def delete_many(self, incident_ids: Sequence[str]) -> int: ...

    async def count(self) -> int: ...

    async def clear(self) -> None: ...

    async def close(self) -> None: ...


class InMemoryIncidentRepository:
    """Test double with the same exclusivity rules as the database."""

    def __init__(self) -> None:
        self._incidents: dict[str, Incident] = {}
        self._alert_owner: dict[str, str] = {}
        self._aliases: dict[str, str] = {}

    async def save(self, incident: Incident) -> None:
        stored = incident.model_copy(deep=True)
        stored.updated_at = stored.updated_at or datetime.now(UTC)
        # Drop membership this incident no longer claims, then claim its own.
        for alert_id, owner in list(self._alert_owner.items()):
            if owner == stored.id and alert_id not in stored.alert_ids:
                del self._alert_owner[alert_id]
        for alert_id in stored.alert_ids:
            previous = self._alert_owner.get(alert_id)
            if previous is not None and previous != stored.id:
                other = self._incidents.get(previous)
                if other is not None and alert_id in other.alert_ids:
                    other.alert_ids = [a for a in other.alert_ids if a != alert_id]
            self._alert_owner[alert_id] = stored.id
        for merged in stored.merged_ids:
            self._aliases[merged] = stored.id
            self._incidents.pop(merged, None)
        self._incidents[stored.id] = stored

    async def save_many(self, incidents: Sequence[Incident]) -> int:
        for incident in incidents:
            await self.save(incident)
        return len(incidents)

    async def get(self, incident_id: str) -> Incident | None:
        resolved = self._aliases.get(incident_id, incident_id)
        found = self._incidents.get(resolved)
        return found.model_copy(deep=True) if found else None

    async def list_incidents(self, *, limit: int = 100) -> list[Incident]:
        ordered = sorted(
            self._incidents.values(),
            key=lambda inc: (inc.last_seen or datetime.min.replace(tzinfo=UTC), inc.id),
            reverse=True,
        )
        return [inc.model_copy(deep=True) for inc in ordered[:limit]]

    async def incident_for_alert(self, alert_id: str) -> Incident | None:
        owner = self._alert_owner.get(alert_id)
        return await self.get(owner) if owner else None

    async def delete_many(self, incident_ids: Sequence[str]) -> int:
        removed = 0
        for incident_id in incident_ids:
            if self._incidents.pop(incident_id, None) is not None:
                removed += 1
            for alert_id, owner in list(self._alert_owner.items()):
                if owner == incident_id:
                    del self._alert_owner[alert_id]
        return removed

    async def count(self) -> int:
        return len(self._incidents)

    async def clear(self) -> None:
        self._incidents.clear()
        self._alert_owner.clear()
        self._aliases.clear()

    async def close(self) -> None:
        return None


class PostgresIncidentRepository:
    """Incidents in Postgres. One connection, opened on first use."""

    def __init__(self, url: str) -> None:
        self.url = url
        self._ctx: Any | None = None
        self._conn: Any | None = None

    async def _connection(self) -> Any:
        if self._conn is None:
            self._ctx = connect(self.url, autocommit=True)
            self._conn = await self._ctx.__aenter__()
        return self._conn

    async def close(self) -> None:
        if self._ctx is not None:
            await self._ctx.__aexit__(None, None, None)
            self._ctx = None
            self._conn = None

    async def save(self, incident: Incident) -> None:
        await self.save_many([incident])

    async def save_many(self, incidents: Sequence[Incident]) -> int:
        if not incidents:
            return 0
        conn = await self._connection()
        async with conn.transaction():
            for incident in incidents:
                await self._save_one(conn, incident)
        return len(incidents)

    async def _save_one(self, conn: Any, incident: Incident) -> None:
        now = datetime.now(UTC)
        async with conn.cursor() as cur:
            await cur.execute(
                """
                INSERT INTO incidents
                    (id, seed_alert_id, status, first_seen, last_seen,
                     max_severity, alert_count, created_at, updated_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (id) DO UPDATE SET
                    seed_alert_id = EXCLUDED.seed_alert_id,
                    status        = EXCLUDED.status,
                    first_seen    = EXCLUDED.first_seen,
                    last_seen     = EXCLUDED.last_seen,
                    max_severity  = EXCLUDED.max_severity,
                    alert_count   = EXCLUDED.alert_count,
                    updated_at    = EXCLUDED.updated_at
                """,
                (
                    incident.id,
                    incident.seed_alert_id,
                    incident.status.value,
                    incident.first_seen,
                    incident.last_seen,
                    incident.max_severity.value,
                    incident.alert_count,
                    incident.created_at or now,
                    incident.updated_at or now,
                ),
            )

            # Membership is exclusive: release anything this incident used to
            # own, and take anything another incident still claims.
            await cur.execute(
                "DELETE FROM incident_alerts WHERE incident_id = %s",
                (incident.id,),
            )
            if incident.alert_ids:
                await cur.execute(
                    "DELETE FROM incident_alerts WHERE alert_id = ANY(%s)",
                    (list(incident.alert_ids),),
                )
                await cur.executemany(
                    "INSERT INTO incident_alerts (incident_id, alert_id) VALUES (%s, %s)",
                    [(incident.id, alert_id) for alert_id in incident.alert_ids],
                )

            await cur.execute(
                "DELETE FROM incident_entities WHERE incident_id = %s",
                (incident.id,),
            )
            rows = [(incident.id, key, True, None, 0) for key in incident.entities]
            rows += [
                (incident.id, item.key, False, item.reason.value, item.degree)
                for item in incident.ignored_entities
            ]
            if rows:
                await cur.executemany(
                    "INSERT INTO incident_entities "
                    "(incident_id, entity_key, used, reason, degree) "
                    "VALUES (%s, %s, %s, %s, %s) "
                    "ON CONFLICT (incident_id, entity_key) DO NOTHING",
                    rows,
                )

            await cur.execute(
                "DELETE FROM incident_techniques WHERE incident_id = %s",
                (incident.id,),
            )
            if incident.techniques:
                await cur.executemany(
                    "INSERT INTO incident_techniques "
                    "(incident_id, technique_id, name, tactics) VALUES (%s, %s, %s, %s)",
                    [
                        (incident.id, t.technique_id, t.name, list(t.tactics))
                        for t in incident.techniques
                    ],
                )

            await cur.execute(
                "DELETE FROM incident_timeline WHERE incident_id = %s",
                (incident.id,),
            )
            if incident.timeline:
                await cur.executemany(
                    """
                    INSERT INTO incident_timeline
                        (incident_id, ordinal, alert_id, ts, source, rule, severity,
                         host, user_name, src_ip, dst_ip, domain, techniques,
                         order_ambiguous, summary)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    [
                        (
                            incident.id,
                            event.ordinal,
                            event.alert_id,
                            event.ts,
                            event.source,
                            event.rule,
                            event.severity.value,
                            event.host,
                            event.user,
                            event.src_ip,
                            event.dst_ip,
                            event.domain,
                            list(event.techniques),
                            event.order_ambiguous,
                            event.summary,
                        )
                        for event in incident.timeline
                    ],
                )

            for merged_id in incident.merged_ids:
                # The absorbed incident's own rows go; the redirect stays.
                await cur.execute("DELETE FROM incidents WHERE id = %s", (merged_id,))
                await cur.execute(
                    "INSERT INTO incident_merges (merged_id, incident_id) VALUES (%s, %s) "
                    "ON CONFLICT (merged_id) DO UPDATE SET incident_id = EXCLUDED.incident_id",
                    (merged_id, incident.id),
                )

    async def get(self, incident_id: str) -> Incident | None:
        conn = await self._connection()
        async with conn.cursor() as cur:
            await cur.execute(
                """
                SELECT id, seed_alert_id, status, first_seen, last_seen,
                       max_severity, created_at, updated_at
                FROM incidents WHERE id = %s
                """,
                (incident_id,),
            )
            row = await cur.fetchone()
            if row is None:
                await cur.execute(
                    "SELECT incident_id FROM incident_merges WHERE merged_id = %s",
                    (incident_id,),
                )
                redirect = await cur.fetchone()
                if redirect is None:
                    return None
                return await self.get(str(redirect[0]))
            return await self._hydrate(cur, row)

    async def list_incidents(self, *, limit: int = 100) -> list[Incident]:
        conn = await self._connection()
        async with conn.cursor() as cur:
            await cur.execute(
                """
                SELECT id, seed_alert_id, status, first_seen, last_seen,
                       max_severity, created_at, updated_at
                FROM incidents ORDER BY last_seen DESC NULLS LAST, id LIMIT %s
                """,
                (limit,),
            )
            rows = await cur.fetchall()
            return [await self._hydrate(cur, row) for row in rows]

    async def incident_for_alert(self, alert_id: str) -> Incident | None:
        conn = await self._connection()
        async with conn.cursor() as cur:
            await cur.execute(
                "SELECT incident_id FROM incident_alerts WHERE alert_id = %s",
                (alert_id,),
            )
            row = await cur.fetchone()
        return await self.get(str(row[0])) if row else None

    async def delete_many(self, incident_ids: Sequence[str]) -> int:
        """Remove incidents that no longer exist.

        Their ``incident_merges`` redirects go with them (ON DELETE CASCADE),
        which is correct: an id is only a redirect while the target lives. An
        id absorbed by a merge is recorded on the survivor, not here.
        """
        if not incident_ids:
            return 0
        conn = await self._connection()
        async with conn.cursor() as cur:
            await cur.execute(
                "DELETE FROM incidents WHERE id = ANY(%s)",
                (list(incident_ids),),
            )
            return int(cur.rowcount or 0)

    async def count(self) -> int:
        conn = await self._connection()
        async with conn.cursor() as cur:
            await cur.execute("SELECT count(*) FROM incidents")
            row = await cur.fetchone()
        return int(row[0]) if row else 0

    async def clear(self) -> None:
        """Wipe incident state. Used by ``rebuild --fresh``."""
        conn = await self._connection()
        async with conn.cursor() as cur:
            await cur.execute("TRUNCATE incidents, incident_merges CASCADE")

    async def _hydrate(self, cur: Any, row: Sequence[Any]) -> Incident:
        incident_id = str(row[0])

        await cur.execute(
            "SELECT alert_id FROM incident_alerts WHERE incident_id = %s ORDER BY alert_id",
            (incident_id,),
        )
        alert_ids = [str(r[0]) for r in await cur.fetchall()]

        await cur.execute(
            "SELECT merged_id FROM incident_merges WHERE incident_id = %s ORDER BY merged_id",
            (incident_id,),
        )
        merged_ids = [str(r[0]) for r in await cur.fetchall()]

        await cur.execute(
            "SELECT entity_key, used, reason, degree FROM incident_entities "
            "WHERE incident_id = %s ORDER BY entity_key",
            (incident_id,),
        )
        entity_rows = await cur.fetchall()
        entities = [str(r[0]) for r in entity_rows if r[1]]
        ignored = [
            IgnoredEntity(
                key=str(r[0]),
                reason=SuppressionReason(str(r[2])),
                degree=int(r[3]),
            )
            for r in entity_rows
            if not r[1] and r[2]
        ]

        await cur.execute(
            "SELECT technique_id, name, tactics FROM incident_techniques "
            "WHERE incident_id = %s ORDER BY technique_id",
            (incident_id,),
        )
        techniques = [
            TechniqueRef(technique_id=str(r[0]), name=r[1], tactics=tuple(r[2] or ()))
            for r in await cur.fetchall()
        ]

        await cur.execute(
            """
            SELECT ordinal, alert_id, ts, source, rule, severity, host, user_name,
                   src_ip, dst_ip, domain, techniques, order_ambiguous, summary
            FROM incident_timeline WHERE incident_id = %s ORDER BY ordinal
            """,
            (incident_id,),
        )
        timeline = [
            TimelineEvent(
                ordinal=int(r[0]),
                alert_id=str(r[1]),
                ts=r[2],
                source=str(r[3]),
                rule=str(r[4]),
                severity=Severity(str(r[5])),
                host=r[6],
                user=r[7],
                src_ip=r[8],
                dst_ip=r[9],
                domain=r[10],
                techniques=tuple(r[11] or ()),
                order_ambiguous=bool(r[12]),
                summary=str(r[13]),
            )
            for r in await cur.fetchall()
        ]

        return Incident(
            id=incident_id,
            seed_alert_id=str(row[1]),
            status=IncidentStatus(str(row[2])),
            alert_ids=alert_ids,
            merged_ids=merged_ids,
            entities=entities,
            ignored_entities=ignored,
            first_seen=row[3],
            last_seen=row[4],
            max_severity=Severity(str(row[5])),
            techniques=techniques,
            timeline=timeline,
            created_at=row[6],
            updated_at=row[7],
        )


def repository_for(url: str | None) -> IncidentRepository:
    """Postgres when a URL is given, otherwise the in-memory double."""
    if not url:
        return InMemoryIncidentRepository()
    return PostgresIncidentRepository(url)


async def save_all(repo: IncidentRepository, incidents: Iterable[Incident]) -> int:
    return await repo.save_many(list(incidents))
