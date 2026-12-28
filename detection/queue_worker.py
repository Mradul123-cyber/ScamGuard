"""
Async worker pool — decouples image ingestion from processing.

The on_message handler enqueues jobs immediately (no blocking).
N worker coroutines drain the queue concurrently, each calling pipeline.process().
Back-pressure is applied via a bounded asyncio.Queue.
"""
from __future__ import annotations

import asyncio

import structlog

from config import settings
from detection.pipeline import AnalysisJob, process

log = structlog.get_logger()


class ImageQueue:
    def __init__(
        self,
        num_workers: int = settings.image_worker_count,
        max_size: int = settings.image_queue_max_size,
    ) -> None:
        self._queue: asyncio.Queue[AnalysisJob] = asyncio.Queue(maxsize=max_size)
        self._num_workers = num_workers
        self._workers: list[asyncio.Task] = []

    async def start(self) -> None:
        for i in range(self._num_workers):
            task = asyncio.create_task(self._worker(i), name=f"img-worker-{i}")
            self._workers.append(task)
        log.info("image_queue_started", workers=self._num_workers)

    async def stop(self) -> None:
        # Drain remaining items before stopping
        await self._queue.join()
        for task in self._workers:
            task.cancel()
        await asyncio.gather(*self._workers, return_exceptions=True)
        log.info("image_queue_stopped")

    async def enqueue(self, job: AnalysisJob) -> bool:
        """
        Enqueue a job. Returns False if the queue is full (back-pressure signal).
        Does not block the caller.
        """
        try:
            self._queue.put_nowait(job)
            return True
        except asyncio.QueueFull:
            log.warning(
                "image_queue_full",
                guild_id=job.guild_id,
                queue_size=self._queue.qsize(),
            )
            return False

    async def _worker(self, worker_id: int) -> None:
        log.debug("worker_started", worker_id=worker_id)
        while True:
            job = await self._queue.get()
            try:
                await process(job)
            except Exception as exc:
                log.error(
                    "worker_error",
                    worker_id=worker_id,
                    guild_id=job.guild_id,
                    error=repr(exc),
                )
            finally:
                self._queue.task_done()


# Module-level singleton — shared by the event handler
image_queue = ImageQueue()
