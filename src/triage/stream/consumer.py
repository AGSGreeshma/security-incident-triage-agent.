"""Redpanda consumer that yields batches of raw message payloads."""

from __future__ import annotations

from collections.abc import AsyncIterator
from types import TracebackType

from aiokafka import AIOKafkaConsumer

from triage.logging import get_logger

log = get_logger(__name__)


class AlertConsumer:
    """Batching consumer. Offsets are committed only after a successful write."""

    def __init__(
        self,
        bootstrap: str,
        topic: str = "alerts.raw",
        group_id: str = "triage-ingest",
        *,
        batch_size: int = 50,
        batch_timeout_ms: int = 1000,
    ) -> None:
        self.bootstrap = bootstrap
        self.topic = topic
        self.group_id = group_id
        self.batch_size = batch_size
        self.batch_timeout_ms = batch_timeout_ms
        self._consumer: AIOKafkaConsumer | None = None

    async def start(self) -> None:
        if self._consumer is not None:
            return
        self._consumer = AIOKafkaConsumer(
            self.topic,
            bootstrap_servers=self.bootstrap,
            group_id=self.group_id,
            auto_offset_reset="earliest",
            # At-least-once: we commit after the store write returns.
            enable_auto_commit=False,
        )
        await self._consumer.start()
        log.info(
            "consumer_started",
            bootstrap=self.bootstrap,
            topic=self.topic,
            group_id=self.group_id,
        )

    async def stop(self) -> None:
        if self._consumer is not None:
            await self._consumer.stop()
            self._consumer = None

    async def commit(self) -> None:
        if self._consumer is not None:
            await self._consumer.commit()

    async def batches(self) -> AsyncIterator[list[bytes]]:
        """Yield lists of raw message values."""
        if self._consumer is None:
            raise RuntimeError("consumer not started")
        while True:
            partitions = await self._consumer.getmany(
                timeout_ms=self.batch_timeout_ms,
                max_records=self.batch_size,
            )
            payloads = [msg.value for records in partitions.values() for msg in records]
            if payloads:
                yield payloads

    async def __aenter__(self) -> AlertConsumer:
        await self.start()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.stop()
