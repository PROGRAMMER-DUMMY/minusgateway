"""Unit tests for minusgateway.state_backend."""

from __future__ import annotations

import asyncio
import json
import math
import time
from typing import Any

import pytest

from minusgateway.events import GatewayEventBus
from minusgateway.quota_ledger import QuotaLedger
from minusgateway.state_backend import (
    POSTGRES_SCHEMA_DDL,
    REDIS_GCRA_LUA_SCRIPT,
    RedisStateBackend,
    SqliteStateBackend,
    StateBackend,
)


class FakeAsyncRedis:
    """In-memory async Redis-like double simulating eval, set, get, exists, delete, publish, and aclose."""

    def __init__(self) -> None:
        self.store: dict[str, tuple[str, float | None]] = {}
        self.gcra_tat: dict[str, float] = {}
        self.eval_calls: list[tuple[Any, ...]] = []
        self.set_calls: list[tuple[str, str, int | None]] = []
        self.published: list[tuple[str, str]] = []
        self.deleted_keys: list[str] = []
        self.closed = False

    def _prune_if_expired(self, key: str, now_ts: float | None = None) -> None:
        entry = self.store.get(key)
        if entry is None:
            return
        _, expires_at = entry
        current = time.time() if now_ts is None else now_ts
        if expires_at is not None and expires_at <= current:
            self.store.pop(key, None)

    async def eval(
        self,
        script: str,
        numkeys: int,
        *keys_and_args: Any,
    ) -> list[Any]:
        self.eval_calls.append((script, numkeys, *keys_and_args))
        assert numkeys == 1
        key = str(keys_and_args[0])
        now_ts = float(keys_and_args[1])
        emission_interval = float(keys_and_args[2])
        burst_tolerance = float(keys_and_args[3])
        cost = float(keys_and_args[4])

        if cost <= 0:
            return [1, "0"]
        prev_tat = self.gcra_tat.get(key, 0.0)
        tat = prev_tat if prev_tat > now_ts else now_ts
        new_tat = tat + (cost * emission_interval)
        allow_at = new_tat - burst_tolerance
        if now_ts + 1e-6 < allow_at:
            retry_after_ms = max(0, math.ceil((allow_at - now_ts) * 1000.0))
            return [0, str(retry_after_ms)]
        self.gcra_tat[key] = new_tat
        return [1, "0"]

    async def set(self, key: str, value: str, *, ex: int | None = None) -> bool:
        self.set_calls.append((key, value, ex))
        expires_at = (time.time() + ex) if ex is not None else None
        self.store[key] = (value, expires_at)
        return True

    async def get(self, key: str) -> str | None:
        self._prune_if_expired(key)
        entry = self.store.get(key)
        if entry is None:
            return None
        return entry[0]

    async def exists(self, key: str) -> int:
        self._prune_if_expired(key)
        return 1 if key in self.store else 0

    async def delete(self, key: str) -> int:
        self.deleted_keys.append(key)
        removed = self.store.pop(key, None)
        return 1 if removed is not None else 0

    async def publish(self, channel: str, message: str) -> int:
        self.published.append((channel, message))
        return 1

    async def aclose(self) -> None:
        self.closed = True


class SpyLedger:
    """Minimal QuotaLedger spy verifying close ownership semantics."""

    def __init__(self, event_bus: GatewayEventBus | None = None) -> None:
        self._event_bus = event_bus
        self.close_calls = 0

    def close(self) -> None:
        self.close_calls += 1


async def test_sqlite_backend_protocol_and_gcra() -> None:
    backend = SqliteStateBackend()
    assert isinstance(backend, StateBackend)
    assert backend.backend_name == "sqlite"

    allowed, retry_after = await backend.check_gcra(
        key="acct-1",
        limit_per_minute=60,
        burst=2,
        cost=1,
        now_ts=100.0,
    )
    assert allowed is True
    assert retry_after == 0.0

    allowed, retry_after = await backend.check_gcra(
        key="acct-1",
        limit_per_minute=60,
        burst=2,
        cost=1,
        now_ts=100.0,
    )
    assert allowed is True
    assert retry_after == 0.0

    allowed, retry_after = await backend.check_gcra(
        key="acct-1",
        limit_per_minute=60,
        burst=2,
        cost=1,
        now_ts=100.0,
    )
    assert allowed is False
    assert retry_after == pytest.approx(1.0, abs=1e-6)

    allowed, retry_after = await backend.check_gcra(
        key="acct-1",
        limit_per_minute=60,
        burst=2,
        cost=1,
        now_ts=101.0,
    )
    assert allowed is True
    assert retry_after == 0.0

    allowed, retry_after = await backend.check_gcra(
        key="acct-1",
        limit_per_minute=60,
        burst=2,
        cost=0,
        now_ts=101.0,
    )
    assert allowed is True
    assert retry_after == 0.0

    await backend.close()


async def test_sqlite_backend_cooldown_and_cache_ttl() -> None:
    backend = SqliteStateBackend()

    assert await backend.is_cooling_down(key="prov:grp") is False
    await backend.set_cooldown(key="prov:grp", seconds=10.0, reason="upstream_429")
    assert await backend.is_cooling_down(key="prov:grp") is True

    future_ts = time.time() + 11.0
    assert await backend.is_cooling_down(key="prov:grp", now_ts=future_ts) is False
    assert await backend.is_cooling_down(key="prov:grp") is False

    await backend.set_cooldown(key="prov:grp", seconds=5.0, reason="manual")
    assert await backend.is_cooling_down(key="prov:grp") is True
    await backend.set_cooldown(key="prov:grp", seconds=0.0)
    assert await backend.is_cooling_down(key="prov:grp") is False

    assert await backend.cache_get("k1") is None
    await backend.cache_set("k1", "v1", ttl_seconds=0.05)
    assert await backend.cache_get("k1") == "v1"
    await asyncio.sleep(0.08)
    assert await backend.cache_get("k1") is None

    await backend.cache_set("k2", "v2", ttl_seconds=10.0)
    await backend.cache_set("k2", "v2", ttl_seconds=0.0)
    assert await backend.cache_get("k2") is None


async def test_sqlite_backend_events_and_ledger_close_ownership() -> None:
    bus = GatewayEventBus()
    spy_borrowed = SpyLedger(event_bus=bus)
    borrowed = SqliteStateBackend(ledger=spy_borrowed, owns_ledger=False)  # type: ignore[arg-type]
    await borrowed.publish_event(
        "circuit.open",
        {"provider": "gemini", "account_id": "g-1", "extra_flag": True},
    )
    events = bus.recent(limit=5)
    assert len(events) == 1
    assert events[0]["event_type"] == "circuit.open"
    assert events[0]["provider"] == "gemini"
    assert events[0]["account_id"] == "g-1"
    assert json.loads(events[0]["reason"]) == {"extra_flag": True}

    await borrowed.close()
    assert spy_borrowed.close_calls == 0

    real_ledger = QuotaLedger(":memory:")
    owned = SqliteStateBackend(ledger=real_ledger, owns_ledger=True)
    assert owned.ledger is real_ledger
    await owned.close()
    await owned.close()
    assert real_ledger._closed is True

    no_bus_backend = SqliteStateBackend()
    await no_bus_backend.publish_event("noop", {"detail": "ignored"})


async def test_redis_backend_protocol_prefix_gcra_cooldown_cache_and_publish() -> None:
    fake = FakeAsyncRedis()
    backend = RedisStateBackend(fake, key_prefix="custom")
    assert isinstance(backend, StateBackend)
    assert backend.backend_name == "redis"

    allowed, retry_after = await backend.check_gcra(
        key="tok-1",
        limit_per_minute=30,
        burst=2,
        cost=1,
        now_ts=200.0,
    )
    assert allowed is True
    assert retry_after == 0.0
    assert len(fake.eval_calls) == 1
    script, numkeys, key_arg, now_arg, emission_arg, burst_tol_arg, cost_arg = fake.eval_calls[0]
    assert script == REDIS_GCRA_LUA_SCRIPT
    assert numkeys == 1
    assert key_arg == "custom:gcra:tok-1"
    assert now_arg == 200.0
    assert emission_arg == pytest.approx(2.0)
    assert burst_tol_arg == pytest.approx(4.0)
    assert cost_arg == 1

    allowed, retry_after = await backend.check_gcra(
        key="tok-1",
        limit_per_minute=30,
        burst=2,
        cost=1,
        now_ts=200.0,
    )
    assert allowed is True
    assert retry_after == 0.0

    allowed, retry_after = await backend.check_gcra(
        key="tok-1",
        limit_per_minute=30,
        burst=2,
        cost=1,
        now_ts=200.0,
    )
    assert allowed is False
    assert retry_after == pytest.approx(2.0)

    await backend.set_cooldown(key="gemini:g1", seconds=0.4, reason="429")
    assert fake.set_calls[-1] == ("custom:cooldown:gemini:g1", "429", 1)
    assert await backend.is_cooling_down(key="gemini:g1") is True
    await backend.set_cooldown(key="gemini:g1", seconds=0.0)
    assert "custom:cooldown:gemini:g1" in fake.deleted_keys
    assert await backend.is_cooling_down(key="gemini:g1") is False

    assert await backend.cache_get("resp:1") is None
    await backend.cache_set("resp:1", "cached-body", ttl_seconds=12.2)
    assert fake.set_calls[-1] == ("custom:cache:resp:1", "cached-body", 13)
    assert await backend.cache_get("resp:1") == "cached-body"

    await backend.publish_event("quota.updated", {"provider": "nvidia", "remaining": 5})
    assert fake.published == [
        ("custom:events:quota.updated", '{"provider":"nvidia","remaining":5}'),
    ]

    await backend.close()
    assert fake.closed is True


async def test_redis_backend_default_prefix_and_bytes_decode() -> None:
    class BytesRedis(FakeAsyncRedis):
        async def get(self, key: str) -> Any:
            val = await super().get(key)
            return val.encode("utf-8") if val is not None else None

        async def eval(self, script: str, numkeys: int, *keys_and_args: Any) -> list[Any]:
            res = await super().eval(script, numkeys, *keys_and_args)
            return [res[0], str(res[1]).encode("utf-8")]

        async def close(self) -> None:
            self.closed = True

        aclose = None  # type: ignore[assignment]

    fake = BytesRedis()
    backend = RedisStateBackend(fake)
    await backend.cache_set("k", "hello", ttl_seconds=5)
    assert "mgw:cache:k" in fake.store
    assert await backend.cache_get("k") == "hello"

    allowed, retry = await backend.check_gcra(key="k", limit_per_minute=60, burst=1, now_ts=10.0)
    assert (allowed, retry) == (True, 0.0)
    allowed, retry = await backend.check_gcra(key="k", limit_per_minute=60, burst=1, now_ts=10.0)
    assert allowed is False
    assert retry == pytest.approx(1.0)

    await backend.close()
    assert fake.closed is True


def test_redis_lua_script_and_postgres_schema_ddl() -> None:
    assert "ARGV[1]" in REDIS_GCRA_LUA_SCRIPT
    assert "ARGV[2]" in REDIS_GCRA_LUA_SCRIPT
    assert "ARGV[3]" in REDIS_GCRA_LUA_SCRIPT
    assert "ARGV[4]" in REDIS_GCRA_LUA_SCRIPT
    assert "KEYS[1]" in REDIS_GCRA_LUA_SCRIPT
    assert "PX" in REDIS_GCRA_LUA_SCRIPT

    required_tokens = (
        "gcra_state",
        "daily_usage",
        "inflight_leases",
        "circuit_breakers",
        "account_cooldowns",
        "api_tokens",
        "allowed_mcp_tools_json",
        "dlp_enabled",
        "max_usd_budget",
        "admin_audit_log",
        "batch_jobs",
        "BIGSERIAL",
        "DOUBLE PRECISION",
        "JSONB",
        "TIMESTAMPTZ",
    )
    for token in required_tokens:
        assert token in POSTGRES_SCHEMA_DDL, f"Missing {token!r} in POSTGRES_SCHEMA_DDL"


async def test_gcra_validation_errors() -> None:
    backend = SqliteStateBackend()
    with pytest.raises(ValueError, match="limit_per_minute"):
        await backend.check_gcra(key="k", limit_per_minute=0)
    with pytest.raises(ValueError, match="burst"):
        await backend.check_gcra(key="k", limit_per_minute=10, burst=0)
    with pytest.raises(ValueError, match="cost"):
        await backend.check_gcra(key="k", limit_per_minute=10, cost=-1)
