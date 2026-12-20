"""Batch job recovery, deterministic idempotency keys, artifact store, and worker execution."""

from __future__ import annotations

import asyncio
import hashlib
import json
import math
import os
import random
import re
import tempfile
import threading
import time
from collections.abc import Awaitable, Callable, Iterable, Mapping
from pathlib import Path
from typing import Any

from minusgateway.quota_ledger import QuotaLedger
from minusgateway.security import scrub_secrets

RECOVERABLE_BATCH_STATUSES: frozenset[str] = frozenset({"in_progress", "validating"})
RECOVERY_ERROR_TEXT = "Interrupted by gateway restart"
_SAFE_ID_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_-]{0,127}\Z")
_ARTIFACT_KINDS: frozenset[str] = frozenset({"input", "output", "errors"})
_MIN_LEASE_TTL_SECONDS = 30.0
_MAX_LEASE_TTL_SECONDS = 300.0
_MAX_BACKOFF_EXPONENT = 60
_MAX_CHUNK_IDX = 999999


def validate_batch_id(batch_id: str) -> bool:
    """Return True if batch_id is a safe identifier free of traversal, encoding, or null bytes."""
    if not isinstance(batch_id, str):
        return False
    return _SAFE_ID_RE.fullmatch(batch_id) is not None


def _validate_org_id(org_id: str) -> str:
    if not isinstance(org_id, str) or _SAFE_ID_RE.fullmatch(org_id) is None:
        raise ValueError(f"Invalid org_id: {org_id!r}")
    return org_id


def _validate_batch_id_or_raise(batch_id: str) -> str:
    if not validate_batch_id(batch_id):
        raise ValueError(f"Invalid batch_id: {batch_id!r}")
    return batch_id


def _validate_chunk_idx(chunk_idx: int) -> int:
    if isinstance(chunk_idx, bool) or not isinstance(chunk_idx, int):
        raise ValueError("chunk_idx must be a non-negative integer.")
    if chunk_idx < 0 or chunk_idx > _MAX_CHUNK_IDX:
        raise ValueError(f"chunk_idx must be between 0 and {_MAX_CHUNK_IDX}.")
    return chunk_idx


def compute_batch_idempotency_key(
    endpoint: str,
    model: str,
    requests: list[dict[str, Any]],
    *,
    caller_id: str = "",
    org_id: str = "",
) -> str:
    """Compute a deterministic SHA-256 hex digest for a batch submission payload."""
    payload: dict[str, Any] = {
        "caller_id": caller_id.strip(),
        "endpoint": endpoint.strip(),
        "model": model.strip(),
        "requests": requests,
    }
    clean_org_id = org_id.strip()
    if clean_org_id:
        payload["org_id"] = clean_org_id
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_batch_item_idempotency_key(
    org_id: str,
    batch_id: str,
    chunk_idx: int,
    custom_id: str,
    item: dict[str, Any],
) -> str:
    """Compute a deterministic SHA-256 hex digest for a single batch item."""
    if isinstance(chunk_idx, bool) or not isinstance(chunk_idx, int) or chunk_idx < 0:
        raise ValueError("chunk_idx must be a non-negative integer.")
    payload = {
        "batch_id": batch_id.strip(),
        "chunk_idx": chunk_idx,
        "custom_id": custom_id.strip(),
        "item": item,
        "org_id": org_id.strip(),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_adaptive_lease_ttl(ewma_item_latency_s: float) -> float:
    """Compute an adaptive batch lease TTL in seconds clamped to [30.0, 300.0]."""
    if isinstance(ewma_item_latency_s, bool) or not isinstance(ewma_item_latency_s, (int, float)):
        raise ValueError("ewma_item_latency_s must be a numeric value.")
    latency = float(ewma_item_latency_s)
    if math.isnan(latency) or latency <= 0.0:
        return _MIN_LEASE_TTL_SECONDS
    if latency == math.inf:
        return _MAX_LEASE_TTL_SECONDS
    scaled = latency * 4.0 + 15.0
    return max(_MIN_LEASE_TTL_SECONDS, min(_MAX_LEASE_TTL_SECONDS, scaled))


def compute_dlq_backoff_seconds(
    attempt: int,
    base: float = 5.0,
    cap: float = 300.0,
    *,
    rng: random.Random | None = None,
) -> float:
    """Compute exponential backoff with full jitter in [0.0, min(cap, base * 2**attempt)]."""
    if isinstance(attempt, bool) or not isinstance(attempt, int) or attempt < 0:
        raise ValueError("attempt must be a non-negative integer.")
    if isinstance(base, bool) or not isinstance(base, (int, float)):
        raise ValueError("base must be a positive finite number.")
    if isinstance(cap, bool) or not isinstance(cap, (int, float)):
        raise ValueError("cap must be a positive finite number.")
    base_f = float(base)
    cap_f = float(cap)
    if not math.isfinite(base_f) or base_f <= 0.0:
        raise ValueError("base must be a positive finite number.")
    if not math.isfinite(cap_f) or cap_f < base_f:
        raise ValueError("cap must be a finite number >= base.")
    exp_cap = min(cap_f, base_f * (2.0 ** min(attempt, _MAX_BACKOFF_EXPONENT)))
    generator = rng if rng is not None else random
    return generator.uniform(0.0, exp_cap)


def is_lease_expired(job: Mapping[str, Any], now_ts: float) -> bool:
    """Return True if a batch job has no active lease or its lease timestamp has expired."""
    current = float(now_ts)
    if not math.isfinite(current):
        return False
    for key in ("lease_expires_at", "lease_until"):
        raw = job.get(key)
        if raw is None:
            continue
        if isinstance(raw, bool) or not isinstance(raw, (int, float)):
            return True
        lease_ts = float(raw)
        if not math.isfinite(lease_ts):
            return True
        return current >= lease_ts
    return True


def _atomic_write_bytes(target: Path, data: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target.parent,
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            tmp_file.write(data)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.replace(tmp_path, target)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass


def _serialize_jsonl(records: Iterable[Mapping[str, Any]]) -> bytes:
    lines: list[str] = []
    for record in records:
        lines.append(
            json.dumps(
                dict(record),
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
                allow_nan=False,
            )
        )
    if not lines:
        return b""
    return ("\n".join(lines) + "\n").encode("utf-8")


def _parse_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    entries: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            stripped = line.strip()
            if not stripped:
                continue
            parsed = json.loads(stripped)
            if isinstance(parsed, dict):
                entries.append(parsed)
    return entries


class BatchArtifactStore:
    """Tenant-isolated atomic filesystem store for batch JSONL artifacts, chunks, and manifests."""

    def __init__(self, base_dir: str | Path) -> None:
        self._base_dir = Path(base_dir).resolve()

    @property
    def base_dir(self) -> Path:
        """Resolved root directory for tenant batch artifacts."""
        return self._base_dir

    def _assert_no_symlinks(self, target: Path) -> None:
        relative = target.relative_to(self._base_dir)
        cursor = self._base_dir
        for part in relative.parts:
            cursor = cursor / part
            if cursor.is_symlink():
                raise ValueError(f"Symlink rejected in batch artifact path: {cursor}")

    def _safe_target(self, org_id: str, batch_id: str, *parts: str) -> Path:
        clean_org = _validate_org_id(org_id)
        clean_batch = _validate_batch_id_or_raise(batch_id)
        tenant_root_raw = self._base_dir / "tenants" / clean_org
        tenant_root = tenant_root_raw.resolve()
        if not tenant_root.is_relative_to(self._base_dir):
            raise ValueError("Resolved tenant root escapes base_dir.")
        candidate = tenant_root_raw / "batches" / clean_batch
        for part in parts:
            candidate = candidate / part
        self._assert_no_symlinks(candidate)
        resolved = candidate.resolve()
        if not resolved.is_relative_to(tenant_root):
            raise ValueError("Resolved batch artifact path escapes tenant root.")
        return resolved

    def batch_dir(self, org_id: str, batch_id: str) -> Path:
        """Return the validated directory path for a tenant batch."""
        return self._safe_target(org_id, batch_id)

    def artifact_path(self, org_id: str, batch_id: str, kind: str) -> Path:
        """Return the validated path for input.jsonl, output.jsonl, or errors.jsonl."""
        if kind not in _ARTIFACT_KINDS:
            raise ValueError(f"Artifact kind must be one of {sorted(_ARTIFACT_KINDS)}.")
        return self._safe_target(org_id, batch_id, f"{kind}.jsonl")

    def chunk_path(self, org_id: str, batch_id: str, chunk_idx: int) -> Path:
        """Return the validated path for chunks/{chunk_idx:06d}.jsonl."""
        idx = _validate_chunk_idx(chunk_idx)
        return self._safe_target(org_id, batch_id, "chunks", f"{idx:06d}.jsonl")

    def manifest_path(self, org_id: str, batch_id: str) -> Path:
        """Return the validated path for manifest.json."""
        return self._safe_target(org_id, batch_id, "manifest.json")

    def write_jsonl(
        self,
        org_id: str,
        batch_id: str,
        kind: str,
        records: Iterable[Mapping[str, Any]],
    ) -> Path:
        """Atomically write input, output, or errors JSONL artifact for a batch."""
        target = self.artifact_path(org_id, batch_id, kind)
        _atomic_write_bytes(target, _serialize_jsonl(records))
        return target

    def write_chunk(
        self,
        org_id: str,
        batch_id: str,
        chunk_idx: int,
        records: Iterable[Mapping[str, Any]],
    ) -> Path:
        """Atomically write a numbered batch chunk JSONL file."""
        target = self.chunk_path(org_id, batch_id, chunk_idx)
        _atomic_write_bytes(target, _serialize_jsonl(records))
        return target

    def write_manifest(
        self,
        org_id: str,
        batch_id: str,
        manifest: Mapping[str, Any],
    ) -> Path:
        """Atomically write manifest.json for a batch."""
        target = self.manifest_path(org_id, batch_id)
        data = json.dumps(
            dict(manifest),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("utf-8")
        _atomic_write_bytes(target, data)
        return target

    def read_jsonl(self, org_id: str, batch_id: str, kind: str) -> list[dict[str, Any]]:
        """Read records from input, output, or errors JSONL artifact, or empty list if missing."""
        target = self.artifact_path(org_id, batch_id, kind)
        return _parse_jsonl(target)

    def read_chunk(self, org_id: str, batch_id: str, chunk_idx: int) -> list[dict[str, Any]]:
        """Read records from a numbered batch chunk JSONL file, or empty list if missing."""
        target = self.chunk_path(org_id, batch_id, chunk_idx)
        return _parse_jsonl(target)

    def read_manifest(self, org_id: str, batch_id: str) -> dict[str, Any] | None:
        """Read manifest.json for a batch, or None if missing."""
        target = self.manifest_path(org_id, batch_id)
        if not target.exists():
            return None
        parsed = json.loads(target.read_text(encoding="utf-8"))
        return parsed if isinstance(parsed, dict) else None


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
        now_ts: float | None = None,
    ) -> list[str]:
        """Transition stuck validating or in_progress jobs with expired leases to failed."""
        jobs = await ledger.list_batch_jobs(limit=limit)
        check_ts = time.time() if now_ts is None else float(now_ts)
        recovered: list[str] = []
        for job in jobs:
            status = str(job.get("status") or "").strip().lower()
            batch_id = str(job.get("batch_id") or "").strip()
            if not batch_id or status not in RECOVERABLE_BATCH_STATUSES:
                continue
            if not is_lease_expired(job, check_ts):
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
