"""OpenSearch alert store.

Writes use the bulk ``create`` op, not ``index``. That is what makes ingest
idempotent: a repeated alert id comes back as HTTP 409 and is counted as a
duplicate instead of overwriting the original document. An alert that has
already been triaged can never be silently rewritten by a replay.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Sequence
from datetime import UTC, datetime
from typing import Any

from opensearchpy import AsyncOpenSearch
from opensearchpy.exceptions import NotFoundError, RequestError
from pydantic import ValidationError

from triage.logging import get_logger
from triage.schemas.alert import Alert
from triage.store.base import HourBucket, IngestResult

log = get_logger(__name__)

ALERTS_INDEX_BODY: dict[str, Any] = {
    "settings": {
        "index": {
            "number_of_shards": 1,
            "number_of_replicas": 0,
            "refresh_interval": "1s",
        }
    },
    "mappings": {
        # strict: an unexpected top-level field is a bug, not a new column.
        "dynamic": "strict",
        "properties": {
            "id": {"type": "keyword"},
            "ts": {"type": "date"},
            "source": {"type": "keyword"},
            "rule": {"type": "keyword", "fields": {"text": {"type": "text"}}},
            "rule_id": {"type": "keyword"},
            "severity": {"type": "keyword"},
            "message": {"type": "text"},
            "host": {"type": "keyword"},
            "user": {"type": "keyword"},
            "src_ip": {"type": "ip"},
            "dst_ip": {"type": "ip"},
            "domain": {"type": "keyword"},
            "hashes": {
                "type": "object",
                "dynamic": False,
                "properties": {
                    "md5": {"type": "keyword"},
                    "sha1": {"type": "keyword"},
                    "sha256": {"type": "keyword"},
                },
            },
            "mitre_techniques": {"type": "keyword"},
            # UNTRUSTED source event: stored in _source, never indexed, so a
            # hostile log field cannot poison the mapping or the query path.
            "raw": {"type": "object", "enabled": False},
        },
    },
}


class OpenSearchAlertStore:
    def __init__(
        self,
        url: str,
        index: str = "alerts",
        *,
        client: AsyncOpenSearch | None = None,
        refresh: bool = False,
    ) -> None:
        self.index = index
        self.refresh = refresh
        self._client = client or AsyncOpenSearch(
            hosts=[url],
            verify_certs=False,
            ssl_show_warn=False,
            max_retries=3,
            retry_on_timeout=True,
            timeout=30,
        )

    async def ensure_index(self) -> None:
        if await self._client.indices.exists(index=self.index):
            return
        try:
            await self._client.indices.create(index=self.index, body=ALERTS_INDEX_BODY)
            log.info("created_index", index=self.index)
        except RequestError as exc:
            if exc.error != "resource_already_exists_exception":
                raise
            log.debug("index_already_exists", index=self.index)

    async def index_alerts(self, alerts: Sequence[Alert]) -> IngestResult:
        if not alerts:
            return IngestResult()

        body: list[dict[str, Any]] = []
        for alert in alerts:
            body.append({"create": {"_index": self.index, "_id": alert.id}})
            body.append(alert.model_dump(mode="json"))

        response = await self._client.bulk(body=body, refresh="true" if self.refresh else "false")

        result = IngestResult()
        for item in response.get("items", []):
            op = item.get("create", {})
            status = int(op.get("status", 500))
            if 200 <= status < 300:
                result.indexed += 1
            elif status == 409:
                result.duplicates += 1
            else:
                result.failed += 1
                reason = op.get("error", {}).get("reason", "unknown error")
                result.errors.append(f"{op.get('_id')}: {status} {reason}")
        return result

    async def get(self, alert_id: str) -> dict | None:
        try:
            doc = await self._client.get(index=self.index, id=alert_id)
        except NotFoundError:
            return None
        return doc.get("_source")

    async def iter_alerts(self, *, page_size: int = 500) -> AsyncIterator[Alert]:
        """Every alert in the index, oldest first.

        Paged with search_after rather than scroll: no server-side cursor to
        leak if the consumer stops early, and the sort key (ts, id) is the same
        total order the correlator uses, so a rebuild sees alerts in a
        reproducible sequence. A document the current Alert contract rejects is
        logged and skipped - one bad document must not abort a rebuild.
        """
        await self._client.indices.refresh(index=self.index)
        sort = [{"ts": "asc"}, {"id": "asc"}]
        search_after: list[Any] | None = None
        while True:
            body: dict[str, Any] = {"size": page_size, "sort": sort, "query": {"match_all": {}}}
            if search_after is not None:
                body["search_after"] = search_after
            response = await self._client.search(index=self.index, body=body)
            hits = response.get("hits", {}).get("hits", [])
            if not hits:
                return
            for hit in hits:
                try:
                    yield Alert.model_validate(hit["_source"])
                except ValidationError as exc:
                    log.warning(
                        "stored_alert_rejected",
                        alert_id=hit.get("_id"),
                        error=str(exc).splitlines()[0],
                    )
            search_after = hits[-1].get("sort")
            if search_after is None or len(hits) < page_size:
                return

    async def count(self) -> int:
        await self._client.indices.refresh(index=self.index)
        response = await self._client.count(index=self.index)
        return int(response.get("count", 0))

    async def hourly_counts(self) -> list[HourBucket]:
        """Alerts per hour, bucketed on ``ts`` - the alert's own clock.

        ``size: 0`` so no documents come back: this is an aggregation, and an
        alert's ``raw`` field is untrusted source data that has no business
        being shipped around for a dashboard count.
        """
        await self._client.indices.refresh(index=self.index)
        response = await self._client.search(
            index=self.index,
            body={
                "size": 0,
                "aggs": {
                    "per_hour": {
                        "date_histogram": {
                            "field": "ts",
                            "fixed_interval": "1h",
                            "min_doc_count": 1,
                            "time_zone": "UTC",
                        }
                    }
                },
            },
        )
        buckets = response.get("aggregations", {}).get("per_hour", {}).get("buckets", [])
        out: list[HourBucket] = []
        for bucket in buckets:
            millis = bucket.get("key")
            if millis is None:  # pragma: no cover - OpenSearch always sends it
                continue
            out.append(
                HourBucket(
                    hour=datetime.fromtimestamp(int(millis) / 1000, tz=UTC),
                    alerts=int(bucket.get("doc_count", 0)),
                )
            )
        return out

    async def close(self) -> None:
        await self._client.close()
