"""Pluggable distributed state backend protocol, SQLite adapter, Redis adapter, and Postgres v6 DDL."""

from __future__ import annotations

import asyncio
import dataclasses
import inspect
import json
import math
import time
from collections import OrderedDict
from typing import Any, Protocol, runtime_checkable

from minusgateway.events import GatewayEvent, GatewayEventBus
from minusgateway.quota_ledger import (
    GCRA_EPSILON_SECONDS,
    GCRA_PERIOD_SECONDS,
    QuotaLedger,
)

DEFAULT_MAX_ENTRIES = 10_000
DEFAULT_REDIS_KEY_PREFIX = "mgw:"

_GATEWAY_EVENT_FIELDS = frozenset(
    field.name
    for field in dataclasses.fields(GatewayEvent)
    if field.name not in ("seq_id", "ts", "event_type")
)

# Atomic GCRA Lua script for Redis.
# KEYS[1]: key storing TAT as epoch seconds.
# ARGV[1]: now_ts (epoch seconds).
# ARGV[2]: emission_interval (seconds per unit, 60.0 / limit_per_minute).
# ARGV[3]: burst_tolerance (seconds, burst * emission_interval).
# ARGV[4]: cost (integer/float units consumed by this request).
# Returns {allowed_int, retry_after_ms_str}.
REDIS_GCRA_LUA_SCRIPT = """
local key = KEYS[1]
local now_ts = tonumber(ARGV[1])
local emission_interval = tonumber(ARGV[2])
local burst_tolerance = tonumber(ARGV[3])
local cost = tonumber(ARGV[4])

if not now_ts or not emission_interval or not burst_tolerance or not cost then
    return redis.error_reply("invalid GCRA arguments")
end
if cost <= 0 then
    return {1, "0"}
end

local eps = 1e-6
local raw_tat = redis.call("GET", key)
local tat = tonumber(raw_tat)
if not tat or tat < now_ts then
    tat = now_ts
end

local increment = cost * emission_interval
local new_tat = tat + increment
local allow_at = new_tat - burst_tolerance

if now_ts + eps < allow_at then
    local retry_after_ms = math.ceil((allow_at - now_ts) * 1000.0)
    if retry_after_ms < 0 then
        retry_after_ms = 0
    end
    return {0, tostring(retry_after_ms)}
end

local ttl_ms = math.ceil((new_tat - now_ts) * 1000.0)
if ttl_ms < 1 then
    ttl_ms = 1
end
redis.call("SET", key, string.format("%.6f", new_tat), "PX", ttl_ms)
return {1, "0"}
""".strip()

POSTGRES_SCHEMA_DDL = """
CREATE TABLE IF NOT EXISTS gcra_state (
    provider TEXT NOT NULL,
    quota_group TEXT NOT NULL,
    model TEXT NOT NULL,
    rpm_tat DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    tpm_tat DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    last_used_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (provider, quota_group, model)
);

CREATE TABLE IF NOT EXISTS daily_usage (
    provider TEXT NOT NULL,
    quota_group TEXT NOT NULL,
    model TEXT NOT NULL,
    pt_date TEXT NOT NULL,
    requests BIGINT NOT NULL DEFAULT 0,
    tokens BIGINT NOT NULL DEFAULT 0,
    cost_usd DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    PRIMARY KEY (provider, quota_group, model, pt_date)
);

CREATE TABLE IF NOT EXISTS inflight_leases (
    lease_id TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    quota_group TEXT NOT NULL,
    model TEXT NOT NULL,
    account_id TEXT NOT NULL,
    worker_id TEXT NOT NULL,
    pid INTEGER NOT NULL,
    estimated_tokens BIGINT NOT NULL,
    acquired_at TIMESTAMPTZ NOT NULL,
    heartbeat_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_inflight_bucket
ON inflight_leases (provider, quota_group, model);

CREATE INDEX IF NOT EXISTS idx_inflight_expires
ON inflight_leases (expires_at);

CREATE TABLE IF NOT EXISTS circuit_breakers (
    provider TEXT NOT NULL,
    quota_group TEXT NOT NULL,
    model TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('CLOSED', 'OPEN', 'HALF_OPEN')),
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    open_until DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    opened_at TIMESTAMPTZ,
    last_failure_at TIMESTAMPTZ,
    last_status_code INTEGER NOT NULL DEFAULT 0,
    reason TEXT NOT NULL DEFAULT '',
    probe_lease_id TEXT,
    probe_expires_at TIMESTAMPTZ,
    half_open_successes INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (provider, quota_group, model)
);

CREATE INDEX IF NOT EXISTS idx_circuit_breakers_half_open
ON circuit_breakers (probe_expires_at)
WHERE state = 'HALF_OPEN';

CREATE TABLE IF NOT EXISTS account_cooldowns (
    provider TEXT NOT NULL,
    quota_group TEXT NOT NULL,
    open_until DOUBLE PRECISION NOT NULL,
    reason TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (provider, quota_group)
);

CREATE TABLE IF NOT EXISTS api_tokens (
    token_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('inference', 'admin')),
    lifetime_kind TEXT NOT NULL CHECK (lifetime_kind IN ('short', 'long')),
    token_prefix TEXT NOT NULL,
    salt TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    ttl_seconds INTEGER,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    created_by TEXT NOT NULL,
    allowed_models_json JSONB,
    allowed_providers_json JSONB,
    allowed_mcp_tools_json JSONB,
    dlp_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    rpm_limit INTEGER,
    rpd_limit INTEGER,
    max_tokens_budget BIGINT,
    max_usd_budget DOUBLE PRECISION,
    cost_usd_used_total DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    cost_usd_reserved_total DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    tokens_used_total BIGINT NOT NULL DEFAULT 0,
    tokens_reserved_total BIGINT NOT NULL DEFAULT 0,
    requests_used_total BIGINT NOT NULL DEFAULT 0,
    metadata_json JSONB
);

CREATE INDEX IF NOT EXISTS idx_api_tokens_created
ON api_tokens (created_at DESC);

CREATE TABLE IF NOT EXISTS client_token_usage (
    token_id TEXT NOT NULL,
    pt_date TEXT NOT NULL,
    requests BIGINT NOT NULL DEFAULT 0,
    tokens BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (token_id, pt_date)
);

CREATE TABLE IF NOT EXISTS client_token_gcra (
    token_id TEXT PRIMARY KEY,
    rpm_tat DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS slot_overrides (
    account_id TEXT PRIMARY KEY,
    enabled BOOLEAN,
    priority INTEGER,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS limit_overrides (
    scope_key TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    model TEXT NOT NULL DEFAULT '',
    rpm INTEGER,
    tpm INTEGER,
    rpd INTEGER,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS client_token_reservations (
    reservation_id TEXT PRIMARY KEY,
    token_id TEXT NOT NULL,
    estimated_tokens BIGINT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_client_token_res_expires
ON client_token_reservations (expires_at);

CREATE TABLE IF NOT EXISTS reaped_leases (
    lease_id TEXT PRIMARY KEY,
    reaped_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_reaped_leases_at
ON reaped_leases (reaped_at);

CREATE TABLE IF NOT EXISTS admin_audit_log (
    id BIGSERIAL PRIMARY KEY,
    ts TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    detail_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS batch_jobs (
    batch_id TEXT PRIMARY KEY,
    endpoint TEXT NOT NULL,
    model TEXT NOT NULL,
    status TEXT NOT NULL,
    requests_json JSONB NOT NULL,
    results_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    error_text TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ,
    total_requests INTEGER NOT NULL DEFAULT 0,
    completed_requests INTEGER NOT NULL DEFAULT 0,
    failed_requests INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_batch_jobs_created
ON batch_jobs (created_at DESC);
""".strip()


@runtime_checkable
class StateBackend(Protocol):
    """Protocol for single-node and distributed gateway state backends."""

    backend_name: str

    async def check_gcra(
        self,
        *,
        key: str,
        limit_per_minute: int,
        burst: int = 1,
        cost: int = 1,
        now_ts: float | None = None,
    ) -> tuple[bool, float]:
        """Apply a GCRA rate-limit check and return (allowed, retry_after_seconds)."""
        ...

    async def set_cooldown(
        self,
        *,
        key: str,
        seconds: float,
        reason: str = "",
    ) -> None:
        """Set or clear a cooldown entry for key."""
        ...

    async def is_cooling_down(
        self,
        *,
        key: str,
        now_ts: float | None = None,
    ) -> bool:
        """Return True when key is currently inside an active cooldown window."""
        ...

    async def cache_get(self, key: str) -> str | None:
        """Return cached string value for key, or None when missing or expired."""
        ...

    async def cache_set(
        self,
        key: str,
        value: str,
        *,
        ttl_seconds: float,
    ) -> None:
        """Store a cached string value under key with a TTL in seconds."""
        ...

    async def publish_event(
        self,
        channel: str,
        payload: dict[str, Any],
    ) -> None:
        """Publish a structured event dictionary to channel."""
        ...

    async def close(self) -> None:
        """Release resources owned by this backend."""
        ...


def _validate_gcra_args(
    *,
    limit_per_minute: int,
    burst: int,
    cost: int,
    now_ts: float | None,
) -> tuple[float, float, float]:
    if isinstance(limit_per_minute, bool) or limit_per_minute <= 0:
        raise ValueError("limit_per_minute must be a positive integer.")
    if isinstance(burst, bool) or burst < 1:
        raise ValueError("burst must be an integer >= 1.")
    if isinstance(cost, bool) or cost < 0:
        raise ValueError("cost must be an integer >= 0.")
    current = time.time() if now_ts is None else float(now_ts)
    if not math.isfinite(current):
        raise ValueError("now_ts must be a finite timestamp.")
    emission_interval = GCRA_PERIOD_SECONDS / float(limit_per_minute)
    burst_tolerance = float(burst) * emission_interval
    return current, emission_interval, burst_tolerance


def _normalize_key_prefix(key_prefix: str) -> str:
    if key_prefix and not key_prefix.endswith(":"):
        return f"{key_prefix}:"
    return key_prefix


def _decode_redis_text(value: Any) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8")
    return str(value)


def _format_event_kwargs(channel: str, payload: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    event_type = str(payload.get("event_type") or channel)
    kwargs: dict[str, Any] = {}
    extras: dict[str, Any] = {}
    for key, value in payload.items():
        if key == "event_type":
            continue
        if key in _GATEWAY_EVENT_FIELDS:
            kwargs[key] = value
        else:
            extras[key] = value
    if extras and not kwargs.get("reason"):
        kwargs["reason"] = json.dumps(extras, separators=(",", ":"), sort_keys=True)
    return event_type, kwargs


class SqliteStateBackend:
    """Single-node StateBackend wrapping an optional QuotaLedger and bounded in-memory maps."""

    backend_name: str = "sqlite"

    def __init__(
        self,
        ledger: QuotaLedger | None = None,
        *,
        owns_ledger: bool = False,
        event_bus: GatewayEventBus | None = None,
        max_cache_entries: int = DEFAULT_MAX_ENTRIES,
        max_gcra_entries: int = DEFAULT_MAX_ENTRIES,
        max_cooldown_entries: int = DEFAULT_MAX_ENTRIES,
    ) -> None:
        if max_cache_entries < 1 or max_gcra_entries < 1 or max_cooldown_entries < 1:
            raise ValueError("max entry limits must be >= 1.")
        self._ledger = ledger
        self._owns_ledger = owns_ledger
        self._event_bus = event_bus
        self._max_cache_entries = max_cache_entries
        self._max_gcra_entries = max_gcra_entries
        self._max_cooldown_entries = max_cooldown_entries
        self._gcra_tat: OrderedDict[str, float] = OrderedDict()
        self._cooldowns: OrderedDict[str, tuple[float, str]] = OrderedDict()
        self._cache: OrderedDict[str, tuple[str, float]] = OrderedDict()
        self._closed = False

    @property
    def ledger(self) -> QuotaLedger | None:
        """Return the optional underlying QuotaLedger instance."""
        return self._ledger

    def _evict_gcra(self, now_ts: float) -> None:
        if len(self._gcra_tat) <= self._max_gcra_entries:
            return
        expired = [key for key, tat in self._gcra_tat.items() if tat <= now_ts]
        for key in expired:
            self._gcra_tat.pop(key, None)
        while len(self._gcra_tat) > self._max_gcra_entries:
            self._gcra_tat.popitem(last=False)

    def _evict_cooldowns(self, now_ts: float) -> None:
        if len(self._cooldowns) <= self._max_cooldown_entries:
            return
        expired = [key for key, (open_until, _) in self._cooldowns.items() if open_until <= now_ts]
        for key in expired:
            self._cooldowns.pop(key, None)
        while len(self._cooldowns) > self._max_cooldown_entries:
            self._cooldowns.popitem(last=False)

    def _evict_cache(self, now_ts: float) -> None:
        if len(self._cache) <= self._max_cache_entries:
            return
        expired = [key for key, (_, expires_at) in self._cache.items() if expires_at <= now_ts]
        for key in expired:
            self._cache.pop(key, None)
        while len(self._cache) > self._max_cache_entries:
            self._cache.popitem(last=False)

    async def check_gcra(
        self,
        *,
        key: str,
        limit_per_minute: int,
        burst: int = 1,
        cost: int = 1,
        now_ts: float | None = None,
    ) -> tuple[bool, float]:
        """Apply an in-memory GCRA check and return (allowed, retry_after_seconds)."""
        current, emission_interval, burst_tolerance = _validate_gcra_args(
            limit_per_minute=limit_per_minute,
            burst=burst,
            cost=cost,
            now_ts=now_ts,
        )
        if cost == 0:
            return True, 0.0

        prev_tat = self._gcra_tat.get(key, 0.0)
        tat = prev_tat if prev_tat > current else current
        new_tat = tat + (cost * emission_interval)
        allow_at = new_tat - burst_tolerance
        if current + GCRA_EPSILON_SECONDS < allow_at:
            return False, max(0.0, allow_at - current)

        self._gcra_tat[key] = new_tat
        self._gcra_tat.move_to_end(key)
        self._evict_gcra(current)
        return True, 0.0

    async def set_cooldown(
        self,
        *,
        key: str,
        seconds: float,
        reason: str = "",
    ) -> None:
        """Set a cooldown expiring after seconds, or clear it when seconds <= 0."""
        if not math.isfinite(seconds):
            raise ValueError("seconds must be finite.")
        if seconds <= 0.0:
            self._cooldowns.pop(key, None)
            return
        now_ts = time.time()
        self._cooldowns[key] = (now_ts + float(seconds), reason)
        self._cooldowns.move_to_end(key)
        self._evict_cooldowns(now_ts)

    async def is_cooling_down(
        self,
        *,
        key: str,
        now_ts: float | None = None,
    ) -> bool:
        """Return True while key has an unexpired cooldown entry."""
        entry = self._cooldowns.get(key)
        if entry is None:
            return False
        current = time.time() if now_ts is None else float(now_ts)
        open_until, _ = entry
        if open_until <= current:
            self._cooldowns.pop(key, None)
            return False
        return True

    async def cache_get(self, key: str) -> str | None:
        """Return cached value for key if present and unexpired."""
        entry = self._cache.get(key)
        if entry is None:
            return None
        value, expires_at = entry
        if expires_at <= time.time():
            self._cache.pop(key, None)
            return None
        self._cache.move_to_end(key)
        return value

    async def cache_set(
        self,
        key: str,
        value: str,
        *,
        ttl_seconds: float,
    ) -> None:
        """Store value in the bounded TTL cache, or delete when ttl_seconds <= 0."""
        if not math.isfinite(ttl_seconds):
            raise ValueError("ttl_seconds must be finite.")
        if ttl_seconds <= 0.0:
            self._cache.pop(key, None)
            return
        now_ts = time.time()
        self._cache[key] = (value, now_ts + float(ttl_seconds))
        self._cache.move_to_end(key)
        self._evict_cache(now_ts)

    async def publish_event(
        self,
        channel: str,
        payload: dict[str, Any],
    ) -> None:
        """Forward event payload to the configured or ledger-attached GatewayEventBus."""
        bus = self._event_bus
        if bus is None and self._ledger is not None:
            bus = self._ledger._event_bus
        if bus is None:
            return
        event_type, kwargs = _format_event_kwargs(channel, payload)
        bus.publish(event_type, **kwargs)

    async def close(self) -> None:
        """Close the wrapped QuotaLedger only when owns_ledger=True."""
        if self._closed:
            return
        self._closed = True
        if self._owns_ledger and self._ledger is not None:
            await asyncio.to_thread(self._ledger.close)


class RedisStateBackend:
    """Async Redis-like StateBackend with zero hard redis-py dependency."""

    backend_name: str = "redis"

    def __init__(
        self,
        client: Any,
        *,
        key_prefix: str = DEFAULT_REDIS_KEY_PREFIX,
    ) -> None:
        self._client = client
        self._key_prefix = _normalize_key_prefix(key_prefix)
        self._closed = False

    def _namespaced(self, category: str, key: str) -> str:
        return f"{self._key_prefix}{category}:{key}"

    async def check_gcra(
        self,
        *,
        key: str,
        limit_per_minute: int,
        burst: int = 1,
        cost: int = 1,
        now_ts: float | None = None,
    ) -> tuple[bool, float]:
        """Run REDIS_GCRA_LUA_SCRIPT via client.eval and return (allowed, retry_after_seconds)."""
        current, emission_interval, burst_tolerance = _validate_gcra_args(
            limit_per_minute=limit_per_minute,
            burst=burst,
            cost=cost,
            now_ts=now_ts,
        )
        if cost == 0:
            return True, 0.0

        namespaced_key = self._namespaced("gcra", key)
        raw = await self._client.eval(
            REDIS_GCRA_LUA_SCRIPT,
            1,
            namespaced_key,
            current,
            emission_interval,
            burst_tolerance,
            cost,
        )
        if not isinstance(raw, (list, tuple)) or len(raw) != 2:
            raise RuntimeError(f"Unexpected Redis GCRA script result: {raw!r}")
        allowed = bool(int(_decode_redis_text(raw[0])))
        retry_after_ms = float(_decode_redis_text(raw[1]))
        retry_after_seconds = 0.0 if allowed else max(0.0, retry_after_ms / 1000.0)
        return allowed, retry_after_seconds

    async def set_cooldown(
        self,
        *,
        key: str,
        seconds: float,
        reason: str = "",
    ) -> None:
        """Store a cooldown key with integer EX TTL, or delete when seconds <= 0."""
        if not math.isfinite(seconds):
            raise ValueError("seconds must be finite.")
        namespaced_key = self._namespaced("cooldown", key)
        if seconds <= 0.0:
            delete_fn = getattr(self._client, "delete", None)
            if callable(delete_fn):
                result = delete_fn(namespaced_key)
                if inspect.isawaitable(result):
                    await result
            return
        ttl_seconds = max(1, math.ceil(seconds))
        value = reason if reason else "1"
        await self._client.set(namespaced_key, value, ex=ttl_seconds)

    async def is_cooling_down(
        self,
        *,
        key: str,
        now_ts: float | None = None,
    ) -> bool:
        """Check whether the cooldown key exists in Redis (TTL is enforced server-side)."""
        del now_ts
        namespaced_key = self._namespaced("cooldown", key)
        result = await self._client.exists(namespaced_key)
        return bool(int(result))

    async def cache_get(self, key: str) -> str | None:
        """Fetch a cached string value from Redis."""
        namespaced_key = self._namespaced("cache", key)
        value = await self._client.get(namespaced_key)
        if value is None:
            return None
        return _decode_redis_text(value)

    async def cache_set(
        self,
        key: str,
        value: str,
        *,
        ttl_seconds: float,
    ) -> None:
        """Store a cached string value in Redis with integer EX TTL."""
        if not math.isfinite(ttl_seconds):
            raise ValueError("ttl_seconds must be finite.")
        namespaced_key = self._namespaced("cache", key)
        if ttl_seconds <= 0.0:
            delete_fn = getattr(self._client, "delete", None)
            if callable(delete_fn):
                result = delete_fn(namespaced_key)
                if inspect.isawaitable(result):
                    await result
            return
        ttl_int = max(1, math.ceil(ttl_seconds))
        await self._client.set(namespaced_key, value, ex=ttl_int)

    async def publish_event(
        self,
        channel: str,
        payload: dict[str, Any],
    ) -> None:
        """Publish JSON-encoded event payload to the namespaced Redis channel."""
        namespaced_channel = self._namespaced("events", channel)
        encoded = json.dumps(payload, separators=(",", ":"), sort_keys=True)
        await self._client.publish(namespaced_channel, encoded)

    async def close(self) -> None:
        """Close the injected Redis-like client using aclose() or close()."""
        if self._closed:
            return
        self._closed = True
        aclose_fn = getattr(self._client, "aclose", None)
        if callable(aclose_fn):
            result = aclose_fn()
            if inspect.isawaitable(result):
                await result
            return
        close_fn = getattr(self._client, "close", None)
        if callable(close_fn):
            result = close_fn()
            if inspect.isawaitable(result):
                await result


__all__ = [
    "DEFAULT_MAX_ENTRIES",
    "DEFAULT_REDIS_KEY_PREFIX",
    "POSTGRES_SCHEMA_DDL",
    "REDIS_GCRA_LUA_SCRIPT",
    "RedisStateBackend",
    "SqliteStateBackend",
    "StateBackend",
]
