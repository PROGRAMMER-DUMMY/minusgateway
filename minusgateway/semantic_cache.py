"""Pure-Python thread-safe semantic response cache with DLP redaction."""

from __future__ import annotations

import json
import math
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from typing import Any

from minusgateway.dlp import redact_payload

DEFAULT_SIMILARITY_THRESHOLD = 0.92
DEFAULT_MAX_ENTRIES = 256
DEFAULT_TTL_SECONDS = 300.0
DEFAULT_MAX_ENTRY_BYTES = 262144


@dataclass(frozen=True, slots=True)
class _SemanticCacheEntry:
    namespace: str
    model: str
    unit_vector: tuple[float, ...]
    payload_json: str
    status_code: int
    expires_at: float


def _validate_vector(vector: Sequence[float], name: str) -> tuple[float, ...]:
    if isinstance(vector, (str, bytes, bytearray)) or not isinstance(vector, Sequence):
        raise ValueError(f"{name} must be a sequence of finite numbers.")
    if len(vector) == 0:
        raise ValueError(f"{name} must be non-empty.")

    values: list[float] = []
    for item in vector:
        if isinstance(item, bool) or not isinstance(item, (int, float)):
            raise ValueError(f"{name} must contain only finite numbers.")
        converted = float(item)
        if not math.isfinite(converted):
            raise ValueError(f"{name} must contain only finite numbers.")
        values.append(converted)
    return tuple(values)


def _normalize_vector(vector: Sequence[float], name: str) -> tuple[float, ...] | None:
    validated = _validate_vector(vector, name)
    max_abs = max(abs(value) for value in validated)
    if max_abs == 0.0:
        return None
    scaled = [value / max_abs for value in validated]
    norm = math.sqrt(sum(value * value for value in scaled))
    if norm == 0.0:
        return None
    return tuple(value / norm for value in scaled)


def _unit_dot_similarity(unit_a: tuple[float, ...], unit_b: tuple[float, ...]) -> float:
    dot = sum(x * y for x, y in zip(unit_a, unit_b))
    return max(-1.0, min(1.0, dot))


def cosine_similarity(a: Sequence[float], b: Sequence[float]) -> float:
    """Compute cosine similarity in [-1.0, 1.0] for two non-empty finite vectors.

    Raises ValueError when either vector is empty, contains non-numeric or non-finite
    values, or when vector lengths do not match. Returns 0.0 if either vector has
    zero norm.
    """
    va = _validate_vector(a, "a")
    vb = _validate_vector(b, "b")
    if len(va) != len(vb):
        raise ValueError(f"Vector length mismatch: len(a)={len(va)}, len(b)={len(vb)}.")

    max_a = max(abs(value) for value in va)
    max_b = max(abs(value) for value in vb)
    if max_a == 0.0 or max_b == 0.0:
        return 0.0

    scaled_a = [value / max_a for value in va]
    scaled_b = [value / max_b for value in vb]
    norm_a = math.sqrt(sum(value * value for value in scaled_a))
    norm_b = math.sqrt(sum(value * value for value in scaled_b))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0

    dot = sum(x * y for x, y in zip(scaled_a, scaled_b))
    return max(-1.0, min(1.0, dot / (norm_a * norm_b)))


class SemanticResponseCache:
    """Thread-safe bounded LRU + TTL semantic response cache scoped by namespace and model.

    All response payloads pass through minusgateway.dlp.redact_payload (which delegates
    token/header/JWT/URL secret scrubbing to minusgateway.security.scrub_secrets) before
    being serialized and retained in memory.
    """

    def __init__(
        self,
        *,
        similarity_threshold: float = DEFAULT_SIMILARITY_THRESHOLD,
        max_entries: int = DEFAULT_MAX_ENTRIES,
        ttl_seconds: float = DEFAULT_TTL_SECONDS,
        max_entry_bytes: int = DEFAULT_MAX_ENTRY_BYTES,
        known_secrets: Iterable[str] = (),
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if (
            isinstance(similarity_threshold, bool)
            or not isinstance(similarity_threshold, (int, float))
            or not math.isfinite(similarity_threshold)
            or similarity_threshold <= 0.0
            or similarity_threshold > 1.0
        ):
            raise ValueError("similarity_threshold must be a finite number in (0.0, 1.0].")
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries < 0:
            raise ValueError("max_entries must be a non-negative integer.")
        if (
            isinstance(ttl_seconds, bool)
            or not isinstance(ttl_seconds, (int, float))
            or not math.isfinite(ttl_seconds)
            or ttl_seconds < 0.0
        ):
            raise ValueError("ttl_seconds must be a finite non-negative number.")
        if (
            isinstance(max_entry_bytes, bool)
            or not isinstance(max_entry_bytes, int)
            or max_entry_bytes < 0
        ):
            raise ValueError("max_entry_bytes must be a non-negative integer.")

        self._similarity_threshold = float(similarity_threshold)
        self._max_entries = max_entries
        self._ttl_seconds = float(ttl_seconds)
        self._max_entry_bytes = max_entry_bytes
        self._known_secrets = tuple(known_secrets)
        self._clock = clock
        self._lock = threading.RLock()
        self._entries: OrderedDict[int, _SemanticCacheEntry] = OrderedDict()
        self._buckets: dict[tuple[str, str], set[int]] = {}
        self._next_id = 1
        self._hits = 0
        self._misses = 0
        self._evictions = 0

    def _remove_entry_locked(self, entry_id: int) -> None:
        entry = self._entries.pop(entry_id, None)
        if entry is None:
            return
        bucket_key = (entry.namespace, entry.model)
        bucket = self._buckets.get(bucket_key)
        if bucket is not None:
            bucket.discard(entry_id)
            if not bucket:
                del self._buckets[bucket_key]

    def _purge_expired_locked(self, now: float) -> None:
        expired_ids = [
            entry_id for entry_id, entry in self._entries.items() if now >= entry.expires_at
        ]
        for entry_id in expired_ids:
            self._remove_entry_locked(entry_id)

    def _purge_bucket_expired_locked(self, bucket_key: tuple[str, str], now: float) -> None:
        bucket = self._buckets.get(bucket_key)
        if not bucket:
            return
        expired_ids = [
            entry_id for entry_id in bucket if now >= self._entries[entry_id].expires_at
        ]
        for entry_id in expired_ids:
            self._remove_entry_locked(entry_id)

    def lookup(
        self,
        *,
        namespace: str,
        model: str,
        embedding: Sequence[float],
    ) -> tuple[dict[str, Any], int, float] | None:
        """Return (response_copy, status_code, similarity_score) for the best match, else None."""
        query_unit = _normalize_vector(embedding, "embedding")
        if query_unit is None:
            with self._lock:
                self._misses += 1
            return None

        bucket_key = (namespace.strip(), model.strip())
        with self._lock:
            now = self._clock()
            self._purge_bucket_expired_locked(bucket_key, now)
            bucket = self._buckets.get(bucket_key)
            if not bucket:
                self._misses += 1
                return None

            best_id: int | None = None
            best_sim = -1.0
            query_len = len(query_unit)
            for entry_id in bucket:
                entry = self._entries[entry_id]
                if len(entry.unit_vector) != query_len:
                    continue
                similarity = _unit_dot_similarity(query_unit, entry.unit_vector)
                if best_id is None or similarity > best_sim or (
                    similarity == best_sim and entry_id > best_id
                ):
                    best_id = entry_id
                    best_sim = similarity

            if best_id is None or best_sim < self._similarity_threshold:
                self._misses += 1
                return None

            best_entry = self._entries[best_id]
            self._entries.move_to_end(best_id)
            self._hits += 1
            payload_json = best_entry.payload_json
            status_code = best_entry.status_code

        return json.loads(payload_json), status_code, best_sim

    def store(
        self,
        *,
        namespace: str,
        model: str,
        embedding: Sequence[float],
        response: dict[str, Any],
        status_code: int = 200,
    ) -> bool:
        """Redact and store a response payload if eligible.

        Returns False without modifying the cache for non-200 status codes, non-dict
        responses, zero-norm embeddings, disabled limits, non-JSON-serializable values,
        or payloads exceeding max_entry_bytes after redaction.
        """
        if isinstance(status_code, bool) or status_code != 200:
            return False
        if not isinstance(response, dict):
            return False
        if self._max_entries <= 0 or self._ttl_seconds <= 0.0 or self._max_entry_bytes <= 0:
            return False

        unit_vector = _normalize_vector(embedding, "embedding")
        if unit_vector is None:
            return False

        redacted_response, _ = redact_payload(response, known_secrets=self._known_secrets)
        try:
            payload_json = json.dumps(
                redacted_response,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            )
        except (TypeError, ValueError):
            return False

        if len(payload_json.encode("utf-8")) > self._max_entry_bytes:
            return False

        clean_namespace = namespace.strip()
        clean_model = model.strip()
        bucket_key = (clean_namespace, clean_model)

        with self._lock:
            now = self._clock()
            if len(self._entries) >= self._max_entries:
                self._purge_expired_locked(now)
            while len(self._entries) >= self._max_entries:
                oldest_id = next(iter(self._entries))
                self._remove_entry_locked(oldest_id)
                self._evictions += 1

            entry_id = self._next_id
            self._next_id += 1
            self._entries[entry_id] = _SemanticCacheEntry(
                namespace=clean_namespace,
                model=clean_model,
                unit_vector=unit_vector,
                payload_json=payload_json,
                status_code=status_code,
                expires_at=now + self._ttl_seconds,
            )
            bucket = self._buckets.setdefault(bucket_key, set())
            bucket.add(entry_id)
            return True

    def stats(self) -> dict[str, int]:
        """Return cache counters and live (non-expired) entry count."""
        with self._lock:
            self._purge_expired_locked(self._clock())
            return {
                "entries": len(self._entries),
                "hits": self._hits,
                "misses": self._misses,
                "evictions": self._evictions,
            }

    def clear(self) -> None:
        """Remove all cached entries while preserving cumulative counters."""
        with self._lock:
            self._entries.clear()
            self._buckets.clear()
