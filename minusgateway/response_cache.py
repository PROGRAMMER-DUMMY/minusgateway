"""Thread-safe bounded LRU + TTL exact-match response cache."""

from __future__ import annotations

import hashlib
import json
import math
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

DEFAULT_MAX_ENTRIES = 512
DEFAULT_TTL_SECONDS = 300.0
DEFAULT_MAX_ENTRY_BYTES = 256 * 1024

_CACHE_DISABLE_VALUES = frozenset({"off", "no", "false", "0"})
_CACHE_ENABLE_VALUES = frozenset({"on", "yes", "true", "1"})
_EXCLUDED_KEY_FIELDS = frozenset(
    {
        "model",
        "user",
        "stream",
        "stream_options",
        "request_id",
        "idempotency_key",
        "metadata",
    }
)


@dataclass(frozen=True, slots=True)
class _CacheEntry:
    expires_at: float
    payload_json: str
    status_code: int


def build_cache_key(
    canonical_model: str,
    payload: dict[str, Any],
    *,
    namespace: str = "",
    tenant_id: str = "",
    compliance_key: str = "",
    include_user_in_key: bool | None = None,
) -> str:
    """Return a SHA-256 hex digest over tenant/namespace, model, compliance, and request params.

    Transient fields (stream, stream_options, request_id, idempotency_key, metadata)
    are excluded. When a caller shares a static client-* namespace without an explicit
    tenant_id, user is included in the key by default to reduce cross-tenant collisions.
    """
    use_user = (
        include_user_in_key
        if include_user_in_key is not None
        else (not tenant_id and namespace.startswith("client-"))
    )
    excluded = _EXCLUDED_KEY_FIELDS - {"user"} if use_user else _EXCLUDED_KEY_FIELDS
    filtered_payload = {
        key: value for key, value in payload.items() if key not in excluded
    }
    envelope: dict[str, Any] = {
        "model": canonical_model.strip(),
        "namespace": namespace,
        "payload": filtered_payload,
    }
    if tenant_id:
        envelope["tenant_id"] = tenant_id.strip()
    if compliance_key:
        envelope["compliance"] = compliance_key.strip()
    serialized = json.dumps(
        envelope,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def should_use_cache(
    payload: dict[str, Any],
    *,
    cache_header: str | None = None,
    enabled: bool = False,
) -> bool:
    """Decide whether a request is eligible for exact-match response caching.

    Returns False when caching is disabled, streaming is truthy, or the cache header
    explicitly opts out (off/no/false/0). Returns True on explicit opt-in
    (on/yes/true/1) or when temperature is numeric zero (excluding booleans).
    """
    if not enabled:
        return False
    if bool(payload.get("stream")):
        return False
    if cache_header is not None:
        normalized = cache_header.strip().lower()
        if normalized in _CACHE_DISABLE_VALUES:
            return False
        if normalized in _CACHE_ENABLE_VALUES:
            return True
    temperature = payload.get("temperature")
    return (
        isinstance(temperature, (int, float))
        and not isinstance(temperature, bool)
        and temperature == 0
    )


class ExactResponseCache:
    """Thread-safe bounded LRU cache with per-entry TTL and byte-size ceiling."""

    def __init__(
        self,
        *,
        max_entries: int = DEFAULT_MAX_ENTRIES,
        ttl_seconds: float = DEFAULT_TTL_SECONDS,
        max_entry_bytes: int = DEFAULT_MAX_ENTRY_BYTES,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if isinstance(max_entries, bool) or max_entries < 0:
            raise ValueError("max_entries must be a non-negative integer.")
        if (
            isinstance(ttl_seconds, bool)
            or not isinstance(ttl_seconds, (int, float))
            or not math.isfinite(ttl_seconds)
            or ttl_seconds < 0.0
        ):
            raise ValueError("ttl_seconds must be a finite non-negative number.")
        if isinstance(max_entry_bytes, bool) or max_entry_bytes < 0:
            raise ValueError("max_entry_bytes must be a non-negative integer.")

        self._max_entries = int(max_entries)
        self._ttl_seconds = float(ttl_seconds)
        self._max_entry_bytes = int(max_entry_bytes)
        self._clock = clock
        self._lock = threading.RLock()
        self._entries: OrderedDict[str, _CacheEntry] = OrderedDict()
        self._hits = 0
        self._misses = 0
        self._evictions = 0

    def _now(self) -> float:
        if self._clock is not None:
            return self._clock()
        return time.monotonic()

    def _purge_expired_locked(self, now: float) -> None:
        expired_keys = [
            key for key, entry in self._entries.items() if now >= entry.expires_at
        ]
        for key in expired_keys:
            del self._entries[key]

    def get(self, key: str) -> tuple[dict[str, Any], int] | None:
        """Fetch a cloned response body and status code, or None on miss/expiry."""
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                self._misses += 1
                return None
            if self._now() >= entry.expires_at:
                del self._entries[key]
                self._misses += 1
                return None
            self._entries.move_to_end(key)
            self._hits += 1
            payload_json = entry.payload_json
            status_code = entry.status_code

        return json.loads(payload_json), status_code

    def set(
        self,
        key: str,
        body: dict[str, Any],
        status_code: int = 200,
    ) -> bool:
        """Store a JSON-serializable HTTP 200 dict if within max_entry_bytes.

        Returns True when stored and False when skipped due to status code, cache
        capacity, TTL, serialization failure, or byte limit.
        """
        if status_code != 200:
            return False
        if not isinstance(body, dict):
            return False
        if self._max_entries <= 0 or self._ttl_seconds <= 0.0 or self._max_entry_bytes <= 0:
            return False

        try:
            payload_json = json.dumps(
                body,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            )
        except (TypeError, ValueError):
            return False

        if len(payload_json.encode("utf-8")) > self._max_entry_bytes:
            return False

        with self._lock:
            now = self._now()
            expires_at = now + self._ttl_seconds
            if key in self._entries:
                self._entries[key] = _CacheEntry(
                    expires_at=expires_at,
                    payload_json=payload_json,
                    status_code=status_code,
                )
                self._entries.move_to_end(key)
                return True

            if len(self._entries) >= self._max_entries:
                self._purge_expired_locked(now)
            while len(self._entries) >= self._max_entries:
                self._entries.popitem(last=False)
                self._evictions += 1

            self._entries[key] = _CacheEntry(
                expires_at=expires_at,
                payload_json=payload_json,
                status_code=status_code,
            )
            return True

    def stats(self) -> dict[str, int]:
        """Return cache counters and live (non-expired) entry count."""
        with self._lock:
            self._purge_expired_locked(self._now())
            return {
                "hits": self._hits,
                "misses": self._misses,
                "entries": len(self._entries),
                "evictions": self._evictions,
            }

    def clear(self) -> None:
        """Remove all cached entries while preserving cumulative hit/miss/eviction counters."""
        with self._lock:
            self._entries.clear()
