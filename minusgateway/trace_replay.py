"""Thread-safe bounded trace replay recorder with mandatory DLP redaction."""

from __future__ import annotations

import copy
import json
import math
import random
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


def _validate_sample_rate(name: str, value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a finite float between 0.0 and 1.0.")
    rate = float(value)
    if not math.isfinite(rate) or rate < 0.0 or rate > 1.0:
        raise ValueError(f"{name} must be a finite float between 0.0 and 1.0.")
    return rate


def _merge_counts(target: dict[str, int], delta: Mapping[str, int]) -> None:
    for key, value in delta.items():
        if value:
            target[key] = target.get(key, 0) + value


def _normalize_for_redaction(obj: Any, depth: int = 0) -> Any:
    """Convert arbitrary Python objects to JSON-safe structures before redaction."""
    if depth > _MAX_NORMALIZE_DEPTH:
        return "[TRUNCATED]"
    if obj is None or isinstance(obj, (bool, int, str)):
        return obj
    if isinstance(obj, float):
        return obj if math.isfinite(obj) else str(obj)
    if isinstance(obj, (bytes, bytearray)):
        return bytes(obj).decode("utf-8", errors="replace")
    if isinstance(obj, Mapping):
        return {
            str(key): _normalize_for_redaction(value, depth + 1)
            for key, value in obj.items()
        }
    if isinstance(obj, (list, tuple, set, frozenset)):
        return [_normalize_for_redaction(item, depth + 1) for item in obj]
    return str(obj)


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
            if len(redacted_key) <= _SCRUB_DIRECT_LIMIT:
                redacted_key = scrub_secrets(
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
    text = value if isinstance(value, str) else str(value)
    redacted, item_counts = redact_text(text, known_secrets=known_secrets)
    if len(redacted) <= _SCRUB_DIRECT_LIMIT:
        scrubbed = scrub_secrets(
            redacted,
            known_secrets=known_secrets,
            include_pii=True,
        )
        if scrubbed != redacted:
            counts["secret"] = counts.get("secret", 0) + 1
        redacted = scrubbed
    _merge_counts(counts, item_counts)
    return redacted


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
    ) -> None:
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries < 1:
            raise ValueError("max_entries must be a positive integer.")
        self._max_entries = max_entries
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
        self._buffer: deque[dict[str, Any]] = deque(maxlen=max_entries)
        self._lock = threading.Lock()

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
    ) -> bool:
        """Redact and store a trace sample if selected by the sampling policy."""
        if not self.should_sample(outcome=outcome):
            return False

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
            "recorded_at": time.time(),
            "redaction_counts": counts,
        }

        line: str | None = None
        if self._jsonl_path is not None:
            line = json.dumps(
                sample,
                ensure_ascii=True,
                separators=(",", ":"),
                allow_nan=False,
            )
            if len(line) <= _SCRUB_DIRECT_LIMIT:
                # Rationale: Final line-level scrub guards against any residual
                # pattern while avoiding scrub_secrets's 65536-byte truncation on
                # larger payloads already redacted per string by dlp.redact_payload.
                line = scrub_secrets(
                    line,
                    known_secrets=self._known_secrets,
                    include_pii=True,
                )

        with self._lock:
            if self._jsonl_path is not None and line is not None:
                self._jsonl_path.parent.mkdir(parents=True, exist_ok=True)
                with self._jsonl_path.open("a", encoding="utf-8") as fh:
                    fh.write(line + "\n")
            self._buffer.append(sample)
        return True

    def list_samples(self, limit: int = 50) -> list[dict[str, Any]]:
        """Return copies of up to the latest limit buffered samples."""
        if limit <= 0:
            return []
        with self._lock:
            items = list(self._buffer)[-limit:]
        return copy.deepcopy(items)

    def export_eval_fixtures(self) -> list[dict[str, Any]]:
        """Export buffered redacted samples as minusharness-style fixture dicts."""
        with self._lock:
            snapshot = copy.deepcopy(list(self._buffer))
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
                        "session_id": sample["session_id"],
                        "run_id": sample["run_id"],
                        "trace_id": sample["trace_id"],
                        "recorded_at": sample["recorded_at"],
                        "redaction_counts": sample["redaction_counts"],
                    },
                }
            )
        return fixtures
