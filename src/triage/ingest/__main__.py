"""Entry point for the ingest worker container: ``python -m triage.ingest``."""

from __future__ import annotations

import asyncio
import contextlib
import signal

from triage.config import get_settings
from triage.ingest.worker import IngestWorker
from triage.logging import configure_logging, get_logger
from triage.store.opensearch import OpenSearchAlertStore
from triage.stream.consumer import AlertConsumer

log = get_logger(__name__)


async def main() -> None:
    settings = get_settings()
    configure_logging(settings.log_level)

    store = OpenSearchAlertStore(
        settings.opensearch_url,
        settings.opensearch_alerts_index,
        refresh=True,
    )
    consumer = AlertConsumer(
        settings.redpanda_bootstrap,
        settings.alerts_topic,
        settings.consumer_group,
        batch_size=settings.ingest_batch_size,
        batch_timeout_ms=settings.ingest_batch_timeout_ms,
    )
    worker = IngestWorker(store)

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError, AttributeError):
            loop.add_signal_handler(sig, stop.set)

    await _wait_for_opensearch(store)
    await consumer.start()
    log.info("ingest_worker_ready", topic=settings.alerts_topic)

    run_task = asyncio.create_task(worker.run(consumer))
    stop_task = asyncio.create_task(stop.wait())
    try:
        done, _ = await asyncio.wait(
            {run_task, stop_task}, return_when=asyncio.FIRST_COMPLETED
        )
        if run_task in done:
            run_task.result()
    finally:
        run_task.cancel()
        stop_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await run_task
        await consumer.stop()
        await store.close()
        log.info("ingest_worker_stopped")


async def _wait_for_opensearch(store: OpenSearchAlertStore, attempts: int = 30) -> None:
    for attempt in range(1, attempts + 1):
        try:
            await store.ensure_index()
            return
        except Exception as exc:  # noqa: BLE001 - startup race with the container
            log.warning("waiting_for_opensearch", attempt=attempt, error=str(exc))
            await asyncio.sleep(2)
    raise RuntimeError("OpenSearch did not become ready")


if __name__ == "__main__":
    asyncio.run(main())
