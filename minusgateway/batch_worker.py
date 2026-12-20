"""Batch job recovery, deterministic idempotency keys, and bounded cooperative worker execution."""

from __future__ import annotations

import asyncio
import hashlib
import json
import threading
from collections.abc import Awaitable, Callable, Iterable
from typing import Any

from minusgateway.quota_ledger import QuotaLedger
from minusgateway.security import scrub_secrets

RECOVERABLE_BATCH_STATUSES: frozenset[str] = frozenset({"in_progress", "validating"})
RECOVERY_ERROR_TEXT = "Interrupted by gateway restart"


def compute_batch_idempotency_key(
    endpoint: str,
    model: str,
    requests: list[dict[str, Any]],
    *,
    caller_id: str = "",
) -> str:
    """Compute a deterministic SHA-256 hex digest for a batch submission payload."""
    payload = {
        "caller_id": caller_id.strip(),
        "endpoint": endpoint.strip(),
        "model": model.strip(),
        "requests": requests,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class BatchWorkerManager:
    """Coordinates batch startup recovery, cooperative cancellation, and bounded item execution."""

    def __init__(self, max_concurrency: int = 4) -> None:
        if isinstance(max_concurrency, bool) or int(max_concurrency) < 1:
            raise ValueError("max_concurrency must be an integer >= 1.")
        self._max_concurrency = int(max_concurrency)
        self._cancel_lock = threading.Lock()
        self._cancel_events: dict[str, threading.Event] = {}

    @property
    def max_concurrency(self) -> int:
        """Maximum number of batch items allowed to run concurrently."""
        return self._max_concurrency

    async def recover_interrupted_batches(
        self,
        ledger: QuotaLedger,
        *,
        limit: int = 500,
    ) -> list[str]:
        """Transition stuck validating or in_progress batch jobs to failed and return their IDs."""
        jobs = await ledger.list_batch_jobs(limit=limit)
        recovered: list[str] = []
        for job in jobs:
            status = str(job.get("status") or "").strip().lower()
            batch_id = str(job.get("batch_id") or "").strip()
            if not batch_id or status not in RECOVERABLE_BATCH_STATUSES:
                continue
            updated = await ledger.update_batch_job(
                batch_id,
                status="failed",
                error_text=RECOVERY_ERROR_TEXT,
                completed=True,
            )
            if updated is not None:
                recovered.append(batch_id)
        return recovered

    def request_cancel(self, batch_id: str) -> bool:
        """Signal cooperative cancellation for batch_id using a lock-guarded event map.

        Returns True when cancellation is newly set, or False if batch_id is blank or
        cancellation was already requested.
        """
        clean_id = batch_id.strip() if isinstance(batch_id, str) else ""
        if not clean_id:
            return False
        with self._cancel_lock:
            event = self._cancel_events.get(clean_id)
            if event is None:
                event = threading.Event()
                event.set()
                self._cancel_events[clean_id] = event
                return True
            if event.is_set():
                return False
            event.set()
            return True

    def is_cancelled(self, batch_id: str) -> bool:
        """Return True if cooperative cancellation has been requested for batch_id."""
        clean_id = batch_id.strip() if isinstance(batch_id, str) else ""
        if not clean_id:
            return False
        with self._cancel_lock:
            event = self._cancel_events.get(clean_id)
            return bool(event is not None and event.is_set())

    def clear_cancel(self, batch_id: str) -> None:
        """Remove any stored cancellation marker for batch_id."""
        clean_id = batch_id.strip() if isinstance(batch_id, str) else ""
        if not clean_id:
            return
        with self._cancel_lock:
            self._cancel_events.pop(clean_id, None)

    async def run_batch_items(
        self,
        batch_id: str,
        items: list[dict[str, Any]],
        worker_fn: Callable[[dict[str, Any]], Awaitable[Any]],
        *,
        cancel_check: Callable[[], bool] | None = None,
        known_secrets: Iterable[str] = (),
    ) -> list[dict[str, Any]]:
        """Execute batch items under a concurrency semaphore with cooperative cancellation."""
        if not items:
            return []

        semaphore = asyncio.Semaphore(self._max_concurrency)
        secret_tuple = tuple(s for s in known_secrets if s)
        results: list[dict[str, Any] | None] = [None] * len(items)

        def _should_cancel() -> bool:
            if self.is_cancelled(batch_id):
                return True
            if cancel_check is not None:
                return bool(cancel_check())
            return False

        def _cancelled_entry(custom_id: str) -> dict[str, Any]:
            return {
                "custom_id": custom_id,
                "status_code": 499,
                "cancelled": True,
                "error": {"message": "Batch job cancelled."},
            }

        async def _execute_one(idx: int, item: dict[str, Any]) -> None:
            custom_id = str(item.get("custom_id") or f"req-{idx}")
            if _should_cancel():
                results[idx] = _cancelled_entry(custom_id)
                return
            async with semaphore:
                if _should_cancel():
                    results[idx] = _cancelled_entry(custom_id)
                    return
                try:
                    outcome = await worker_fn(item)
                except asyncio.CancelledError:
                    results[idx] = _cancelled_entry(custom_id)
                    raise
                except Exception as exc:
                    safe_msg = scrub_secrets(str(exc), known_secrets=secret_tuple)
                    results[idx] = {
                        "custom_id": custom_id,
                        "status_code": 500,
                        "error": {"message": safe_msg},
                    }
                    return
                if isinstance(outcome, dict) and "status_code" in outcome:
                    entry = dict(outcome)
                    entry.setdefault("custom_id", custom_id)
                    results[idx] = entry
                else:
                    results[idx] = {
                        "custom_id": custom_id,
                        "status_code": 200,
                        "response": outcome,
                    }

        tasks = [asyncio.create_task(_execute_one(idx, item)) for idx, item in enumerate(items)]
        await asyncio.gather(*tasks)
        return [entry for entry in results if entry is not None]
