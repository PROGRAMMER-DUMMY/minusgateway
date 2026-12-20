"""Pure-Python thread-safe semantic response cache with DLP redaction."""

from __future__ import annotations

import json
import math
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from typing import Any

from minusgateway.dlp import redact_payload

DEFAULT_SIMILARITY_THRESHOLD = 0.92
DEFAULT_MAX_ENTRIES = 256
DEFAULT_TTL_SECONDS = 300.0
DEFAULT_MAX_ENTRY_BYTES = 262144
DEFAULT_WRITE_WINDOW_SECONDS = 60.0

_BucketKey = tuple[str, str, str, str, str, str, str, str]


@dataclass(frozen=True, slots=True)
class _SemanticCacheEntry:
    bucket_key: _BucketKey
    namespace: str
    unit_vector: tuple[float, ...]
    payload_json: str
    status_code: int
    expires_at: float
    trusted: bool


def _clean_namespace(namespace: str) -> str:
    if not isinstance(namespace, str):
        raise ValueError("namespace must be a non-empty string.")
    cleaned = " ".join(namespace.split())
    if not cleaned:
        raise ValueError("namespace must not be blank.")
    return cleaned


def _clean_scope_value(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("Cache scope field must be a string.")
    return value.strip()


def _make_bucket_key(
    *,
    namespace: str,
    model: str,
    acl_scope: str,
    rag_corpus_hash: str,
    system_prompt_hash: str,
    tools_hash: str,
    params_hash: str,
    embedding_model_id: str,
) -> tuple[str, _BucketKey]:
    clean_ns = _clean_namespace(namespace)
    key: _BucketKey = (
        clean_ns,
        _clean_scope_value(model),
        _clean_scope_value(acl_scope),
        _clean_scope_value(rag_corpus_hash),
        _clean_scope_value(system_prompt_hash),
        _clean_scope_value(tools_hash),
        _clean_scope_value(params_hash),
        _clean_scope_value(embedding_model_id),
    )
    return clean_ns, key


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
    """Thread-safe bounded LRU + TTL semantic response cache with tenant/context isolation.

    All response payloads pass through minusgateway.dlp.redact_payload (which delegates
    token/header/JWT/URL secret scrubbing to minusgateway.security.scrub_secrets) before
    being serialized and retained in memory.

    # Warning: Plaintext unit_vector embeddings carry Vec2Text inversion risk (sensitive
    # prompt content can be partially reconstructed from dense embedding vectors). Never
    # cache regulated or ZDR traffic (pass require_zdr=True to bypass lookup and store),
    # and call shred_tenant(tenant_id) to fulfill GDPR Art. 17 erasure requests.
    """

    def __init__(
        self,
        *,
        similarity_threshold: float = DEFAULT_SIMILARITY_THRESHOLD,
        max_entries: int = DEFAULT_MAX_ENTRIES,
        per_tenant_max_entries: int | None = None,
        ttl_seconds: float = DEFAULT_TTL_SECONDS,
        max_entry_bytes: int = DEFAULT_MAX_ENTRY_BYTES,
        min_query_chars: int = 0,
        max_writes_per_window: int | None = None,
        write_window_seconds: float = DEFAULT_WRITE_WINDOW_SECONDS,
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
        if per_tenant_max_entries is not None and (
            isinstance(per_tenant_max_entries, bool)
            or not isinstance(per_tenant_max_entries, int)
            or per_tenant_max_entries < 0
        ):
            raise ValueError("per_tenant_max_entries must be a non-negative integer or None.")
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
        if (
            isinstance(min_query_chars, bool)
            or not isinstance(min_query_chars, int)
            or min_query_chars < 0
        ):
            raise ValueError("min_query_chars must be a non-negative integer.")
        if max_writes_per_window is not None and (
            isinstance(max_writes_per_window, bool)
            or not isinstance(max_writes_per_window, int)
            or max_writes_per_window < 0
        ):
            raise ValueError("max_writes_per_window must be a non-negative integer or None.")
        if (
            isinstance(write_window_seconds, bool)
            or not isinstance(write_window_seconds, (int, float))
            or not math.isfinite(write_window_seconds)
            or write_window_seconds <= 0.0
        ):
            raise ValueError("write_window_seconds must be a finite positive number.")

        self._similarity_threshold = float(similarity_threshold)
        self._max_entries = max_entries
        self._per_tenant_max_entries = per_tenant_max_entries
        self._ttl_seconds = float(ttl_seconds)
        self._max_entry_bytes = max_entry_bytes
        self._min_query_chars = min_query_chars
        self._max_writes_per_window = max_writes_per_window
        self._write_window_seconds = float(write_window_seconds)
        self._known_secrets = tuple(known_secrets)
        self._clock = clock
        self._lock = threading.RLock()
        self._entries: OrderedDict[int, _SemanticCacheEntry] = OrderedDict()
        self._buckets: dict[_BucketKey, set[int]] = {}
        self._tenant_lru: dict[str, OrderedDict[int, None]] = {}
        self._tenant_writes: dict[str, deque[float]] = {}
        self._next_id = 1
        self._hits = 0
        self._misses = 0
        self._evictions = 0

    def _remove_entry_locked(self, entry_id: int) -> None:
        entry = self._entries.pop(entry_id, None)
        if entry is None:
            return
        bucket = self._buckets.get(entry.bucket_key)
        if bucket is not None:
            bucket.discard(entry_id)
            if not bucket:
                del self._buckets[entry.bucket_key]
        tenant_entries = self._tenant_lru.get(entry.namespace)
        if tenant_entries is not None:
            tenant_entries.pop(entry_id, None)
            if not tenant_entries:
                del self._tenant_lru[entry.namespace]

    def _purge_expired_locked(self, now: float) -> None:
        expired_ids = [
            entry_id for entry_id, entry in self._entries.items() if now >= entry.expires_at
        ]
        for entry_id in expired_ids:
            self._remove_entry_locked(entry_id)

    def _purge_tenant_expired_locked(self, namespace: str, now: float) -> None:
        tenant_entries = self._tenant_lru.get(namespace)
        if not tenant_entries:
            return
        expired_ids = [
            entry_id for entry_id in tenant_entries if now >= self._entries[entry_id].expires_at
        ]
        for entry_id in expired_ids:
            self._remove_entry_locked(entry_id)

    def _purge_bucket_expired_locked(self, bucket_key: _BucketKey, now: float) -> None:
        bucket = self._buckets.get(bucket_key)
        if not bucket:
            return
        expired_ids = [
            entry_id for entry_id in bucket if now >= self._entries[entry_id].expires_at
        ]
        for entry_id in expired_ids:
            self._remove_entry_locked(entry_id)

    def _admit_tenant_write_locked(self, namespace: str, now: float) -> bool:
        if self._max_writes_per_window is None:
            return True
        if self._max_writes_per_window == 0:
            return False
        writes = self._tenant_writes.get(namespace)
        if writes is None:
            writes = deque()
            self._tenant_writes[namespace] = writes
        while writes and (now - writes[0]) >= self._write_window_seconds:
            writes.popleft()
        if len(writes) >= self._max_writes_per_window:
            return False
        writes.append(now)
        return True

    def lookup(
        self,
        *,
        namespace: str,
        model: str,
        embedding: Sequence[float],
        acl_scope: str = "",
        rag_corpus_hash: str = "",
        system_prompt_hash: str = "",
        tools_hash: str = "",
        params_hash: str = "",
        embedding_model_id: str = "",
        require_zdr: bool = False,
    ) -> tuple[dict[str, Any], int, float] | None:
        """Return (response_copy, status_code, similarity_score) for the best match, else None."""
        _, bucket_key = _make_bucket_key(
            namespace=namespace,
            model=model,
            acl_scope=acl_scope,
            rag_corpus_hash=rag_corpus_hash,
            system_prompt_hash=system_prompt_hash,
            tools_hash=tools_hash,
            params_hash=params_hash,
            embedding_model_id=embedding_model_id,
        )
        if require_zdr:
            with self._lock:
                self._misses += 1
            return None

        query_unit = _normalize_vector(embedding, "embedding")
        if query_unit is None:
            with self._lock:
                self._misses += 1
            return None

        with self._lock:
            now = self._clock()
            self._purge_bucket_expired_locked(bucket_key, now)
            bucket = self._buckets.get(bucket_key)
            if not bucket:
                self._misses += 1
                return None

            best_id: int | None = None
            best_sim = -1.0
            best_rank: tuple[float, int, int] | None = None
            query_len = len(query_unit)
            for entry_id in bucket:
                entry = self._entries[entry_id]
                if len(entry.unit_vector) != query_len:
                    continue
                similarity = _unit_dot_similarity(query_unit, entry.unit_vector)
                # Prefer highest similarity; on exact ties prefer trusted and oldest entries
                # to block newest-attacker cache poisoning overwrites.
                rank = (similarity, 1 if entry.trusted else 0, -entry_id)
                if best_rank is None or rank > best_rank:
                    best_rank = rank
                    best_id = entry_id
                    best_sim = similarity

            if best_id is None or best_sim < self._similarity_threshold:
                self._misses += 1
                return None

            best_entry = self._entries[best_id]
            self._entries.move_to_end(best_id)
            tenant_entries = self._tenant_lru.get(best_entry.namespace)
            if tenant_entries is not None and best_id in tenant_entries:
                tenant_entries.move_to_end(best_id)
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
        acl_scope: str = "",
        rag_corpus_hash: str = "",
        system_prompt_hash: str = "",
        tools_hash: str = "",
        params_hash: str = "",
        embedding_model_id: str = "",
        require_zdr: bool = False,
        trusted: bool = True,
        query_text: str | None = None,
    ) -> bool:
        """Redact and store a response payload if eligible.

        Returns False without modifying the cache for ZDR requests, non-200 status codes,
        non-dict responses, zero-norm embeddings, disabled limits, write-admission policy
        rejections, non-JSON-serializable values, or payloads exceeding max_entry_bytes.
        """
        clean_namespace, bucket_key = _make_bucket_key(
            namespace=namespace,
            model=model,
            acl_scope=acl_scope,
            rag_corpus_hash=rag_corpus_hash,
            system_prompt_hash=system_prompt_hash,
            tools_hash=tools_hash,
            params_hash=params_hash,
            embedding_model_id=embedding_model_id,
        )
        if require_zdr:
            return False
        if isinstance(status_code, bool) or status_code != 200:
            return False
        if not isinstance(response, dict):
            return False
        if (
            self._max_entries <= 0
            or self._ttl_seconds <= 0.0
            or self._max_entry_bytes <= 0
            or self._per_tenant_max_entries == 0
        ):
            return False
        if self._min_query_chars > 0:
            if not isinstance(query_text, str) or len(query_text.strip()) < self._min_query_chars:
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

        with self._lock:
            now = self._clock()
            if not self._admit_tenant_write_locked(clean_namespace, now):
                return False

            if self._per_tenant_max_entries is not None:
                tenant_entries = self._tenant_lru.get(clean_namespace)
                if tenant_entries is not None and len(tenant_entries) >= self._per_tenant_max_entries:
                    self._purge_tenant_expired_locked(clean_namespace, now)
                    tenant_entries = self._tenant_lru.get(clean_namespace)
                while (
                    tenant_entries is not None
                    and len(tenant_entries) >= self._per_tenant_max_entries
                ):
                    oldest_tenant_id = next(iter(tenant_entries))
                    self._remove_entry_locked(oldest_tenant_id)
                    self._evictions += 1
                    tenant_entries = self._tenant_lru.get(clean_namespace)

            if len(self._entries) >= self._max_entries:
                self._purge_expired_locked(now)
            while len(self._entries) >= self._max_entries:
                oldest_id = next(iter(self._entries))
                self._remove_entry_locked(oldest_id)
                self._evictions += 1

            entry_id = self._next_id
            self._next_id += 1
            self._entries[entry_id] = _SemanticCacheEntry(
                bucket_key=bucket_key,
                namespace=clean_namespace,
                unit_vector=unit_vector,
                payload_json=payload_json,
                status_code=status_code,
                expires_at=now + self._ttl_seconds,
                trusted=bool(trusted),
            )
            bucket = self._buckets.setdefault(bucket_key, set())
            bucket.add(entry_id)
            tenant_lru = self._tenant_lru.setdefault(clean_namespace, OrderedDict())
            tenant_lru[entry_id] = None
            return True

    def shred_tenant(self, tenant_id: str) -> int:
        """Delete all cached entries and write counters for tenant_id (GDPR Art. 17 erasure)."""
        clean_tenant = _clean_namespace(tenant_id)
        with self._lock:
            tenant_entries = self._tenant_lru.get(clean_tenant)
            entry_ids = list(tenant_entries.keys()) if tenant_entries is not None else []
            for entry_id in entry_ids:
                self._remove_entry_locked(entry_id)
            self._tenant_writes.pop(clean_tenant, None)
            return len(entry_ids)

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
            self._tenant_lru.clear()
            self._tenant_writes.clear()
