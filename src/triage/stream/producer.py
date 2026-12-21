"""Redpanda producer for raw alert envelopes."""

from __future__ import annotations

import json
from types import TracebackType
from typing import Any

from aiokafka import AIOKafkaProducer

from triage.logging import get_logger

log = get_logger(__name__)


class AlertProducer:
    """Publishes ``{"source": ..., "event": {...}}`` envelopes to ``alerts.raw``.

    The message key is the deterministic alert id, so all copies of one alert
    land on the same partition and ordering per alert is preserved.
    """

    def __init__(self, bootstrap: str, topic: str = "alerts.raw") -> None:
        self.bootstrap = bootstrap
        self.topic = topic
        self._producer: AIOKafkaProducer | None = None

    async def start(self) -> None:
        if self._producer is not None:
            return
        self._producer = AIOKafkaProducer(
            bootstrap_servers=self.bootstrap,
            value_serializer=lambda v: json.dumps(v, separators=(",", ":")).encode(),
            key_serializer=lambda k: None if k is None else str(k).encode(),
            acks="all",
            enable_idempotence=True,
            linger_ms=5,
        )
        await self._producer.start()
        log.info("producer_started", bootstrap=self.bootstrap, topic=self.topic)

    async def stop(self) -> None:
        if self._producer is not None:
            await self._producer.stop()
            self._producer = None

    async def send(self, envelope: dict[str, Any], key: str | None = None) -> None:
        if self._producer is None:
            raise RuntimeError("producer not started")
        await self._producer.send_and_wait(self.topic, value=envelope, key=key)

    async def __aenter__(self) -> AlertProducer:
        await self.start()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.stop()
