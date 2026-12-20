"""Thread-safe bounded trace replay recorder with mandatory DLP redaction."""

from __future__ import annotations

import copy
import json
import math
import os
import random
import re
import tempfile
import threading
import time
from collections import deque
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from minusgateway.dlp import redact_payload, redact_text
from minusgateway.security import scrub_secrets

_MAX_NORMALIZE_DEPTH = 64
_SCRUB_DIRECT_LIMIT = 65536
_SCRUB_OVERLAP = 2048
_DATA_URI_RE = re.compile(
    r"data:[A-Za-z0-9.+/-]+(?:;[A-Za-z0-9.+=-]+)*;base64,[A-Za-z0-9+/=_-]*",
    re.IGNORECASE,
)


def _validate_sample_rate(name: str, value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a finite float between 0.0 and 1.0.")
    rate = float(value)
    if not math.isfinite(rate) or rate < 0.0 or rate > 1.0:
        raise ValueError(f"{name} must be a finite float between 0.0 and 1.0.")
    return rate


def _validate_positive_int(name: str, value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{name} must be a positive integer.")
    return value


def _merge_counts(target: dict[str, int], delta: Mapping[str, int]) -> None:
    for key, value in delta.items():
        if value:
            target[key] = target.get(key, 0) + value


def _strip_data_uris(text: str) -> str:
    if "base64," not in text.lower():
        return text
    return _DATA_URI_RE.sub("[MEDIA_DATA_URI_REDACTED]", text)


def _apply_known_secrets_full(text: str, known_secrets: tuple[str, ...]) -> str:
    if not known_secrets:
        return text
    ordered = sorted({s for s in known_secrets if s and len(s) >= 8}, key=len, reverse=True)
    out = text
    for secret in ordered:
        if secret in out:
            out = out.replace(secret, "[REDACTED:CONFIG_KEY]")
    return out


def _first_diff_index(a: str, b: str) -> int:
    limit = min(len(a), len(b))
    for idx in range(limit):
        if a[idx] != b[idx]:
            return idx
    return limit


def _scrub_secrets_windowed(
    text: str,
    *,
    known_secrets: tuple[str, ...],
    include_pii: bool = True,
) -> str:
    """Scrub arbitrarily long text with overlapping 2048-char boundary guards."""
    if not text:
        return ""
    if len(text) <= _SCRUB_DIRECT_LIMIT:
        return scrub_secrets(text, known_secrets=known_secrets, include_pii=include_pii)

    out = _apply_known_secrets_full(text, known_secrets)
    if len(out) <= _SCRUB_DIRECT_LIMIT:
        return scrub_secrets(out, known_secrets=(), include_pii=include_pii)

    parts: list[str] = []
    start = 0
    total = len(out)
    while start < total:
        remaining = total - start
        if remaining <= _SCRUB_DIRECT_LIMIT:
            parts.append(scrub_secrets(out[start:], known_secrets=(), include_pii=include_pii))
            break

        cut = start + _SCRUB_DIRECT_LIMIT
        overlap_start = cut - _SCRUB_OVERLAP
        probe_end = min(total, cut + _SCRUB_OVERLAP)
        probe = out[overlap_start:probe_end]
        scrubbed_probe = scrub_secrets(probe, known_secrets=(), include_pii=include_pii)

        if scrubbed_probe == probe:
            parts.append(scrub_secrets(out[start:cut], known_secrets=(), include_pii=include_pii))
            start = cut
            continue

        diff_idx = _first_diff_index(probe, scrubbed_probe)
        if diff_idx > 0:
            safe_cut = overlap_start + diff_idx
            parts.append(scrub_secrets(out[start:safe_cut], known_secrets=(), include_pii=include_pii))
            start = safe_cut
        else:
            parts.append(scrub_secrets(out[start:cut], known_secrets=(), include_pii=include_pii))
            start = cut

    return "".join(parts)


def _normalize_for_redaction(obj: Any, depth: int = 0) -> Any:
    """Convert arbitrary Python objects to JSON-safe structures and strip base64 data URIs."""
    if depth > _MAX_NORMALIZE_DEPTH:
        return "[TRUNCATED]"
    if obj is None or isinstance(obj, (bool, int)):
        return obj
    if isinstance(obj, str):
        return _strip_data_uris(obj)
    if isinstance(obj, float):
        return obj if math.isfinite(obj) else str(obj)
    if isinstance(obj, (bytes, bytearray)):
        return _strip_data_uris(bytes(obj).decode("utf-8", errors="replace"))
    if isinstance(obj, Mapping):
        return {
            _strip_data_uris(str(key)): _normalize_for_redaction(value, depth + 1)
            for key, value in obj.items()
        }
    if isinstance(obj, (list, tuple, set, frozenset)):
        return [_normalize_for_redaction(item, depth + 1) for item in obj]
    return _strip_data_uris(str(obj))


def _redact_keys(
    obj: Any,
    known_secrets: tuple[str, ...],
    counts: dict[str, int],
    depth: int = 0,
) -> Any:
    """Redact mapping keys recursively in addition to values handled by redact_payload."""
    if depth > _MAX_NORMALIZE_DEPTH:
        return "[TRUNCATED]"
    if isinstance(obj, dict):
        rebuilt: dict[str, Any] = {}
        for key, value in obj.items():
            redacted_key, key_counts = redact_text(str(key), known_secrets=known_secrets)
            redacted_key = _scrub_secrets_windowed(
                redacted_key,
                known_secrets=known_secrets,
                include_pii=True,
            )
            _merge_counts(counts, key_counts)
            rebuilt[redacted_key] = _redact_keys(value, known_secrets, counts, depth + 1)
        return rebuilt
    if isinstance(obj, list):
        return [_redact_keys(item, known_secrets, counts, depth + 1) for item in obj]
    return obj


def _redact_string(
    value: Any,
    known_secrets: tuple[str, ...],
    counts: dict[str, int],
) -> str:
    text = _strip_data_uris(value if isinstance(value, str) else str(value))
    redacted, item_counts = redact_text(text, known_secrets=known_secrets)
    scrubbed = _scrub_secrets_windowed(
        redacted,
        known_secrets=known_secrets,
        include_pii=True,
    )
    if scrubbed != redacted:
        counts["secret"] = counts.get("secret", 0) + 1
    _merge_counts(counts, item_counts)
    return scrubbed


def _redact_obj(
    obj: Any,
    known_secrets: tuple[str, ...],
    counts: dict[str, int],
) -> Any:
    normalized = _normalize_for_redaction(obj)
    redacted, item_counts = redact_payload(normalized, known_secrets=known_secrets)
    _merge_counts(counts, item_counts)
    return _redact_keys(redacted, known_secrets, counts)


def _extract_input_messages(request_payload: Any) -> list[Any]:
    if not isinstance(request_payload, dict):
        return []
    messages = request_payload.get("messages")
    if isinstance(messages, list):
        return copy.deepcopy(messages)
    input_value = request_payload.get("input")
    if isinstance(input_value, list):
        return copy.deepcopy(input_value)
    if isinstance(input_value, str):
        return [{"role": "user", "content": input_value}]
    prompt = request_payload.get("prompt")
    if isinstance(prompt, str):
        return [{"role": "user", "content": prompt}]
    return []


def _atomic_rewrite_jsonl_filtering_org(path: Path, org_id: str) -> int:
    if not path.exists():
        return 0
    kept_lines: list[str] = []
    removed = 0
    with path.open("r", encoding="utf-8") as fh:
        for raw_line in fh:
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                parsed = json.loads(stripped)
            except ValueError:
                kept_lines.append(raw_line if raw_line.endswith("\n") else raw_line + "\n")
                continue
            if isinstance(parsed, dict) and parsed.get("org_id") == org_id:
                removed += 1
            else:
                kept_lines.append(raw_line if raw_line.endswith("\n") else raw_line + "\n")

    if removed == 0:
        return 0

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            tmp_file.writelines(kept_lines)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
    return removed


class TraceReplayRecorder:
    """Thread-safe bounded ring buffer capturing DLP-redacted traces for replay."""

    def __init__(
        self,
        max_entries: int = 256,
        success_sample_rate: float = 0.01,
        error_sample_rate: float = 1.0,
        seed: int | None = None,
        jsonl_path: str | Path | None = None,
        known_secrets: Iterable[str] = (),
        *,
        async_mode: bool = False,
        max_queue_size: int = 1024,
        max_sample_bytes: int = 262144,
        max_jsonl_bytes: int = 10 * 1024 * 1024,
        max_rotated_files: int = 5,
    ) -> None:
        self._max_entries = _validate_positive_int("max_entries", max_entries)
        self._success_sample_rate = _validate_sample_rate(
            "success_sample_rate", success_sample_rate
        )
        self._error_sample_rate = _validate_sample_rate(
            "error_sample_rate", error_sample_rate
        )
        self._rng = random.Random(seed)
        self._jsonl_path = Path(jsonl_path) if jsonl_path is not None else None
        self._known_secrets = tuple(
            secret for secret in known_secrets if isinstance(secret, str) and secret
        )
        self._async_mode = bool(async_mode)
        self._max_queue_size = _validate_positive_int("max_queue_size", max_queue_size)
        self._max_sample_bytes = _validate_positive_int("max_sample_bytes", max_sample_bytes)
        self._max_jsonl_bytes = _validate_positive_int("max_jsonl_bytes", max_jsonl_bytes)
        if isinstance(max_rotated_files, bool) or not isinstance(max_rotated_files, int) or max_rotated_files < 0:
            raise ValueError("max_rotated_files must be a non-negative integer.")
        self._max_rotated_files = max_rotated_files

        self._buffer: deque[dict[str, Any]] = deque(maxlen=self._max_entries)
        self._lock = threading.Lock()
        self._file_lock = threading.Lock()
        self._queue: deque[tuple[str, str]] = deque()
        self._queue_cond = threading.Condition(self._lock)
        self._stop_event = threading.Event()
        self._writer_thread: threading.Thread | None = None
        self._drop_count = 0

    @property
    def drop_count(self) -> int:
        """Number of samples dropped due to full async queue or max_sample_bytes exceeded."""
        with self._lock:
            return self._drop_count

    def _rotated_path(self, index: int) -> Path:
        assert self._jsonl_path is not None
        return self._jsonl_path.with_name(f"{self._jsonl_path.name}.{index}")

    def _rotate_jsonl_if_needed_locked(self, next_line_bytes: int) -> None:
        if self._jsonl_path is None or not self._jsonl_path.exists():
            return
        current_size = self._jsonl_path.stat().st_size
        if current_size == 0 or current_size + next_line_bytes <= self._max_jsonl_bytes:
            return
        if self._max_rotated_files == 0:
            self._jsonl_path.unlink(missing_ok=True)
            return
        for idx in range(self._max_rotated_files, 1, -1):
            src = self._rotated_path(idx - 1)
            dst = self._rotated_path(idx)
            if src.exists():
                os.replace(src, dst)
        os.replace(self._jsonl_path, self._rotated_path(1))

    def _write_jsonl_lines(self, lines: list[str]) -> None:
        if self._jsonl_path is None or not lines:
            return
        with self._file_lock:
            self._jsonl_path.parent.mkdir(parents=True, exist_ok=True)
            for line in lines:
                encoded_len = len(line.encode("utf-8")) + 1
                self._rotate_jsonl_if_needed_locked(encoded_len)
                with self._jsonl_path.open("a", encoding="utf-8") as fh:
                    fh.write(line + "\n")

    def _writer_loop(self) -> None:
        while True:
            batch: list[str] = []
            with self._queue_cond:
                while not self._queue and not self._stop_event.is_set():
                    self._queue_cond.wait(timeout=0.1)
                while self._queue:
                    _, line = self._queue.popleft()
                    batch.append(line)
                should_exit = self._stop_event.is_set() and not self._queue
            if batch:
                self._write_jsonl_lines(batch)
            if should_exit:
                return

    def start(self) -> None:
        """Start the background JSONL writer thread when async_mode is enabled."""
        if not self._async_mode:
            return
        with self._lock:
            if self._writer_thread is not None and self._writer_thread.is_alive():
                return
            self._stop_event.clear()
            self._writer_thread = threading.Thread(
                target=self._writer_loop,
                name="minusgateway-trace-replay-writer",
                daemon=True,
            )
            self._writer_thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        """Signal the background writer thread to drain queued lines and exit."""
        with self._queue_cond:
            thread = self._writer_thread
            self._stop_event.set()
            self._queue_cond.notify_all()
        if thread is not None:
            thread.join(timeout=timeout)
            with self._lock:
                if self._writer_thread is thread and not thread.is_alive():
                    self._writer_thread = None

    def should_sample(self, *, outcome: str) -> bool:
        """Decide whether to record a trace for the given outcome."""
        normalized = outcome.strip().lower() if isinstance(outcome, str) else ""
        rate = self._success_sample_rate if normalized == "success" else self._error_sample_rate
        if rate >= 1.0:
            return True
        if rate <= 0.0:
            return False
        with self._lock:
            return self._rng.random() < rate

    def _build_redacted_sample_and_line(
        self,
        *,
        request_id: str,
        endpoint: str,
        model: str,
        provider: str,
        request_payload: Any,
        response_payload: Any,
        outcome: str,
        status_code: int,
        latency_ms: float,
        cost_usd: float,
        session_id: str,
        run_id: str,
        trace_id: str,
        org_id: str,
    ) -> tuple[dict[str, Any], str]:
        counts: dict[str, int] = {}
        sample: dict[str, Any] = {
            "request_id": _redact_string(request_id, self._known_secrets, counts),
            "endpoint": _redact_string(endpoint, self._known_secrets, counts),
            "model": _redact_string(model, self._known_secrets, counts),
            "provider": _redact_string(provider, self._known_secrets, counts),
            "request_payload": _redact_obj(request_payload, self._known_secrets, counts),
            "response_payload": _redact_obj(response_payload, self._known_secrets, counts),
            "outcome": _redact_string(outcome, self._known_secrets, counts),
            "status_code": int(status_code),
            "latency_ms": float(latency_ms),
            "cost_usd": float(cost_usd),
            "session_id": _redact_string(session_id, self._known_secrets, counts),
            "run_id": _redact_string(run_id, self._known_secrets, counts),
            "trace_id": _redact_string(trace_id, self._known_secrets, counts),
            "org_id": _redact_string(org_id, self._known_secrets, counts),
            "recorded_at": time.time(),
            "redaction_counts": counts,
        }
        line = json.dumps(
            sample,
            ensure_ascii=True,
            separators=(",", ":"),
            allow_nan=False,
        )
        line = _scrub_secrets_windowed(
            line,
            known_secrets=self._known_secrets,
            include_pii=True,
        )
        return sample, line

    def enqueue_sample(
        self,
        *,
        request_id: str,
        endpoint: str,
        model: str,
        provider: str,
        request_payload: Any,
        response_payload: Any,
        outcome: str,
        status_code: int,
        latency_ms: float,
        cost_usd: float = 0.0,
        session_id: str = "",
        run_id: str = "",
        trace_id: str = "",
        org_id: str = "",
        zdr_suppressed: bool = False,
    ) -> bool | None:
        """Redact and enqueue a trace sample without blocking on disk I/O."""
        if zdr_suppressed:
            return None
        if not self.should_sample(outcome=outcome):
            return False

        sample, line = self._build_redacted_sample_and_line(
            request_id=request_id,
            endpoint=endpoint,
            model=model,
            provider=provider,
            request_payload=request_payload,
            response_payload=response_payload,
            outcome=outcome,
            status_code=status_code,
            latency_ms=latency_ms,
            cost_usd=cost_usd,
            session_id=session_id,
            run_id=run_id,
            trace_id=trace_id,
            org_id=org_id,
        )

        if len(line.encode("utf-8")) > self._max_sample_bytes:
            with self._lock:
                self._drop_count += 1
            return False

        if self._jsonl_path is not None and not self._async_mode:
            self._write_jsonl_lines([line])

        with self._queue_cond:
            if self._jsonl_path is not None and self._async_mode:
                if len(self._queue) >= self._max_queue_size:
                    self._drop_count += 1
                    return False
                self._queue.append((sample["org_id"], line))
                self._queue_cond.notify()
            self._buffer.append(sample)
        return True

    def record_sample(
        self,
        *,
        request_id: str,
        endpoint: str,
        model: str,
        provider: str,
        request_payload: Any,
        response_payload: Any,
        outcome: str,
        status_code: int,
        latency_ms: float,
        cost_usd: float = 0.0,
        session_id: str = "",
        run_id: str = "",
        trace_id: str = "",
        org_id: str = "",
        zdr_suppressed: bool = False,
    ) -> bool | None:
        """Redact and store a trace sample, or return None immediately when zdr_suppressed=True."""
        if zdr_suppressed:
            return None
        return self.enqueue_sample(
            request_id=request_id,
            endpoint=endpoint,
            model=model,
            provider=provider,
            request_payload=request_payload,
            response_payload=response_payload,
            outcome=outcome,
            status_code=status_code,
            latency_ms=latency_ms,
            cost_usd=cost_usd,
            session_id=session_id,
            run_id=run_id,
            trace_id=trace_id,
            org_id=org_id,
            zdr_suppressed=False,
        )

    def purge_org(self, org_id: str) -> int:
        """Erase all buffered, queued, and persisted trace samples belonging to org_id."""
        if not isinstance(org_id, str) or not org_id:
            return 0
        removed_mem = 0
        with self._queue_cond:
            kept_buffer = [entry for entry in self._buffer if entry.get("org_id", "") != org_id]
            removed_buffer = len(self._buffer) - len(kept_buffer)
            if removed_buffer:
                self._buffer.clear()
                self._buffer.extend(kept_buffer)
            kept_queue = [item for item in self._queue if item[0] != org_id]
            removed_queue = len(self._queue) - len(kept_queue)
            if removed_queue:
                self._queue.clear()
                self._queue.extend(kept_queue)
            removed_mem = removed_buffer + removed_queue

        removed_disk = 0
        if self._jsonl_path is not None:
            candidates = [self._jsonl_path]
            for idx in range(1, self._max_rotated_files + 1):
                candidates.append(self._rotated_path(idx))
            with self._file_lock:
                for file_path in candidates:
                    removed_disk += _atomic_rewrite_jsonl_filtering_org(file_path, org_id)

        return max(removed_mem, removed_disk)

    def list_samples(
        self,
        limit: int = 50,
        org_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return copies of up to the latest limit buffered samples, optionally filtered by org_id."""
        if limit <= 0:
            return []
        with self._lock:
            items = list(self._buffer)
        if org_id is not None:
            items = [item for item in items if item.get("org_id", "") == org_id]
        return copy.deepcopy(items[-limit:])

    def export_eval_fixtures(self, org_id: str | None = None) -> list[dict[str, Any]]:
        """Export buffered redacted samples as minusharness-style fixture dicts."""
        with self._lock:
            snapshot = copy.deepcopy(list(self._buffer))
        if org_id is not None:
            snapshot = [sample for sample in snapshot if sample.get("org_id", "") == org_id]
        fixtures: list[dict[str, Any]] = []
        for sample in snapshot:
            fixtures.append(
                {
                    "id": sample["request_id"],
                    "model": sample["model"],
                    "provider": sample["provider"],
                    "input_messages": _extract_input_messages(sample["request_payload"]),
                    "expected_status": sample["status_code"],
                    "observed_outcome": sample["outcome"],
                    "latency_ms": sample["latency_ms"],
                    "cost_usd": sample["cost_usd"],
                    "metadata": {
                        "endpoint": sample["endpoint"],
                        "org_id": sample.get("org_id", ""),
                        "session_id": sample["session_id"],
                        "run_id": sample["run_id"],
                        "trace_id": sample["trace_id"],
                        "recorded_at": sample["recorded_at"],
                        "redaction_counts": sample["redaction_counts"],
                    },
                }
            )
        return fixtures
