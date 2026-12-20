"""Unit tests for QuotaLedger WAL, GCRA, 3-state circuit breakers, reaper, and token estimation."""

from __future__ import annotations

import asyncio
import base64
import datetime
import json
import sqlite3
import struct
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

import minusgateway.quota_ledger as quota_ledger_mod
from minusgateway.catalog import ModelCatalog
from minusgateway.config import build_model_limits, build_provider_defaults
from minusgateway.events import GatewayEventBus
from minusgateway.models import (
    AccountSlot,
    CatalogModel,
    GatewayConfig,
    LangfuseSettings,
    ModelQuotaSpec,
    ProviderSpec,
    ServerSettings,
)
from minusgateway.quota_ledger import QuotaLedger, estimate_request_tokens, parse_retry_after
from minusgateway.security import ClientPrincipal


def _make_config(
    accounts: list[AccountSlot],
    sqlite_path: str = ":memory:",
    *,
    providers: dict[str, ProviderSpec] | None = None,
    model_limits: dict[str, ModelQuotaSpec] | None = None,
) -> GatewayConfig:
    return GatewayConfig(
        server=ServerSettings(sqlite_path=sqlite_path),
        client_keys={"mgw-test"},
        accounts=accounts,
        provider_defaults=build_provider_defaults(),
        model_limits=model_limits if model_limits is not None else build_model_limits(),
        langfuse=LangfuseSettings(enabled=False),
        providers=providers or {},
    )


def _make_gemini_accounts(count: int, *, shared_group: str | None = None) -> list[AccountSlot]:
    return [
        AccountSlot(
            id=f"gemini-{i}",
            provider="gemini",
            base_url="https://generativelanguage.googleapis.com/v1beta/openai/",
            api_key=f"AIzaTestKey{i:02d}",
            quota_group=shared_group or f"gemini-proj-{i}",
        )
        for i in range(count)
    ]


def _make_png_bytes(width: int, height: int, pad_bytes: int = 150000) -> bytes:
    ihdr_data = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    ihdr_chunk = struct.pack(">I", len(ihdr_data)) + b"IHDR" + ihdr_data + b"\x00\x00\x00\x00"
    idat_payload = b"\x00" * pad_bytes
    idat_chunk = struct.pack(">I", len(idat_payload)) + b"IDAT" + idat_payload + b"\x00\x00\x00\x00"
    return b"\x89PNG\r\n\x1a\n" + ihdr_chunk + idat_chunk


async def test_concurrent_leases_spread_across_independent_keys() -> None:
    ledger = QuotaLedger(sqlite_path=":memory:")
    try:
        cfg = _make_config(_make_gemini_accounts(8))
        targets = [("gemini", "models/gemini-3.5-flash-lite")]

        leases = []
        for _ in range(8):
            lease = await ledger.acquire_next_lease(targets=targets, config=cfg, estimated_tokens=100)
            assert lease is not None
            leases.append(lease)

        assert [lease.account.id for lease in leases] == [f"gemini-{i}" for i in range(8)]
        for lease in leases:
            await ledger.commit_success(lease, actual_tokens=80)
    finally:
        ledger.close()


async def test_shared_quota_group_respects_combined_rpm_cap_and_snapshot_dedup() -> None:
    ledger = QuotaLedger(sqlite_path=":memory:")
    try:
        accounts = _make_gemini_accounts(2, shared_group="shared-gcp") + [
            AccountSlot(
                id="gemini-2",
                provider="gemini",
                base_url="https://generativelanguage.googleapis.com/v1beta/openai/",
                api_key="AIzaTestKey02",
                quota_group="gemini-proj-2",
            )
        ]
        cfg = _make_config(accounts)
        targets = [("gemini", "models/gemini-4-hydrogen")]

        # First exhaust gemini-proj-2 (5) and shared-gcp (5) by targeting them cleanly.
        shared_only_cfg = _make_config(accounts[:2])
        for _ in range(5):
            lease = await ledger.acquire_next_lease(targets=targets, config=shared_only_cfg, estimated_tokens=100)
            assert lease is not None
            await ledger.commit_success(lease, actual_tokens=100)

        exhausted = await ledger.acquire_next_lease(targets=targets, config=shared_only_cfg, estimated_tokens=100)
        assert exhausted is None

        snap = await ledger.snapshot(cfg)
        pooled = snap["pooled_models"]["models/gemini-4-hydrogen"]
        # shared-gcp (5 rpm, 20 rpd) + gemini-proj-2 (5 rpm, 20 rpd) = 10 rpm, 40 rpd (NOT 15 rpm / 60 rpd).
        assert pooled["rpm_limit"] == 10
        assert pooled["rpd_limit"] == 40
        assert pooled["rpm_remaining"] == 5
        assert pooled["rpd_remaining"] == 35

        acc0 = snap["accounts"][0]
        assert acc0["key_fingerprint"] == accounts[0].key_fingerprint
        assert acc0["masked_key"] == accounts[0].masked_key
        m0 = acc0["models"]["models/gemini-4-hydrogen"]
        for expected_key in (
            "rpm_used",
            "rpm_limit",
            "rpm_remaining",
            "tpm_used",
            "tpm_limit",
            "tpm_remaining",
            "rpd_used",
            "rpd_limit",
            "rpd_remaining",
            "daily_tokens_used",
            "in_flight",
            "cooldown_seconds",
            "cooldown_reason",
            "circuit_state",
            "consecutive_failures",
        ):
            assert expected_key in m0
        assert m0["rpd_used"] == 5
        assert m0["daily_tokens_used"] == 500
        assert m0["circuit_state"] == "CLOSED"
        assert m0["consecutive_failures"] == 0
    finally:
        ledger.close()


async def test_no_tier_blocking_allows_any_catalog_model() -> None:
    ledger = QuotaLedger(sqlite_path=":memory:")
    try:
        nv_acc = AccountSlot(
            id="nvidia-0",
            provider="nvidia",
            base_url="https://integrate.api.nvidia.com/v1",
            api_key="nvapi-0",
            quota_group="nvidia-proj-0",
        )
        cfg = _make_config(_make_gemini_accounts(1) + [nv_acc])

        for provider, model_id, est in (
            ("gemini", "models/gemini-2.5-pro", 500),
            ("gemini", "models/gemma-4-31b-it", 20000),
            ("nvidia", "moonshotai/kimi-k3.1-pro", 2000),
        ):
            lease = await ledger.acquire_next_lease(
                targets=[(provider, model_id)],
                config=cfg,
                estimated_tokens=est,
            )
            assert lease is not None
            assert lease.model == model_id
            await ledger.commit_success(lease, actual_tokens=100)
    finally:
        ledger.close()


async def test_sqlite_persists_rpd_cooldown_and_gcra_across_restart(tmp_path: Path) -> None:
    db_path = str(tmp_path / "quotas.db")
    cfg = _make_config(_make_gemini_accounts(1), sqlite_path=db_path)
    hydrogen = [("gemini", "models/gemini-4-hydrogen")]
    flash_lite = [("gemini", "models/gemini-3.5-flash-lite")]

    ledger1 = QuotaLedger(sqlite_path=db_path)
    try:
        # Verify WAL and user_version == SCHEMA_VERSION via a separate read-only inspection connection.
        ro = sqlite3.connect(db_path)
        try:
            mode = ro.execute("PRAGMA journal_mode").fetchone()[0]
            version = ro.execute("PRAGMA user_version").fetchone()[0]
            assert str(mode).lower() == "wal"
            assert int(version) == quota_ledger_mod.SCHEMA_VERSION
        finally:
            ro.close()

        # Exhaust 5 RPM on gemini-3.5-flash-lite (limit is 15 RPM, wait: gemini-4-hydrogen has 5 RPM).
        # Use a custom limit model so we test GCRA persistence on restart without 429 cooldown.
        custom_cfg = _make_config(
            _make_gemini_accounts(1),
            sqlite_path=db_path,
            model_limits={
                "models/gemini-3.5-flash-lite": ModelQuotaSpec(rpm=3, tpm=250000, rpd=500),
                "models/gemini-4-hydrogen": ModelQuotaSpec(rpm=5, tpm=250000, rpd=20),
            },
        )
        for _ in range(3):
            lease = await ledger1.acquire_next_lease(targets=flash_lite, config=custom_cfg, estimated_tokens=100)
            assert lease is not None
            await ledger1.commit_success(lease, actual_tokens=100)

        h_lease = await ledger1.acquire_next_lease(targets=hydrogen, config=cfg, estimated_tokens=50)
        assert h_lease is not None
        await ledger1.mark_failure(h_lease, status_code=429, error_text="quota exceeded perDay")
    finally:
        ledger1.close()

    ledger2 = QuotaLedger(sqlite_path=db_path)
    try:
        custom_cfg = _make_config(
            _make_gemini_accounts(1),
            sqlite_path=db_path,
            model_limits={
                "models/gemini-3.5-flash-lite": ModelQuotaSpec(rpm=3, tpm=250000, rpd=500),
                "models/gemini-4-hydrogen": ModelQuotaSpec(rpm=5, tpm=250000, rpd=20),
            },
        )
        blocked_cooldown = await ledger2.acquire_next_lease(targets=hydrogen, config=cfg, estimated_tokens=50)
        assert blocked_cooldown is None

        blocked_gcra = await ledger2.acquire_next_lease(targets=flash_lite, config=custom_cfg, estimated_tokens=100)
        assert blocked_gcra is None

        snap = await ledger2.snapshot(custom_cfg)
        m_flash = snap["accounts"][0]["models"]["models/gemini-3.5-flash-lite"]
        assert m_flash["rpd_used"] == 3
        assert m_flash["rpm_used"] == 3
        assert m_flash["rpm_remaining"] == 0
    finally:
        ledger2.close()


async def test_v1_schema_migration_adds_provider_and_strict_tables(tmp_path: Path) -> None:
    db_path = str(tmp_path / "legacy_v1.db")
    now_ts = time.time()
    pt_date = quota_ledger_mod._pacific_date_str(now_ts)

    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            """
            CREATE TABLE daily_usage (
                quota_group TEXT NOT NULL,
                model TEXT NOT NULL,
                pt_date TEXT NOT NULL,
                requests INTEGER NOT NULL DEFAULT 0,
                tokens INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (quota_group, model, pt_date)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE cooldowns (
                quota_group TEXT NOT NULL,
                model TEXT NOT NULL,
                cooldown_until REAL NOT NULL,
                reason TEXT NOT NULL,
                PRIMARY KEY (quota_group, model)
            )
            """
        )
        conn.execute(
            "INSERT INTO daily_usage (quota_group, model, pt_date, requests, tokens) VALUES (?, ?, ?, ?, ?)",
            ("gemini-proj-0", "models/gemini-3.5-flash-lite", pt_date, 7, 1400),
        )
        conn.execute(
            "INSERT INTO cooldowns (quota_group, model, cooldown_until, reason) VALUES (?, ?, ?, ?)",
            ("gemini-proj-0", "models/gemini-4-hydrogen", now_ts + 600.0, "rate_limit_429"),
        )
        conn.commit()
    finally:
        conn.close()

    ledger = QuotaLedger(sqlite_path=db_path)
    try:
        cfg = _make_config(_make_gemini_accounts(1), sqlite_path=db_path)
        blocked = await ledger.acquire_next_lease(
            targets=[("gemini", "models/gemini-4-hydrogen")],
            config=cfg,
            estimated_tokens=50,
        )
        assert blocked is None

        snap = await ledger.snapshot(cfg)
        m_flash = snap["accounts"][0]["models"]["models/gemini-3.5-flash-lite"]
        assert m_flash["rpd_used"] == 7
        assert m_flash["daily_tokens_used"] == 1400

        m_h = snap["accounts"][0]["models"]["models/gemini-4-hydrogen"]
        assert m_h["circuit_state"] == "OPEN"
        assert m_h["cooldown_seconds"] > 0

        check = sqlite3.connect(db_path)
        try:
            assert int(check.execute("PRAGMA user_version").fetchone()[0]) == quota_ledger_mod.SCHEMA_VERSION
            cols = {row[1] for row in check.execute("PRAGMA table_info(daily_usage)").fetchall()}
            assert "provider" in cols
            old_cooldowns = check.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='cooldowns'"
            ).fetchone()
            assert old_cooldowns is None
        finally:
            check.close()
    finally:
        ledger.close()


async def test_circuit_breaker_open_to_half_open_single_probe_to_closed(monkeypatch) -> None:
    clock = [1000.0]
    monkeypatch.setattr(quota_ledger_mod.time, "time", lambda: clock[0])

    bus = GatewayEventBus()
    ledger = QuotaLedger(sqlite_path=":memory:", event_bus=bus)
    try:
        cfg = _make_config(_make_gemini_accounts(2))
        targets = [("gemini", "models/gemini-3.5-flash-lite")]

        lease0 = await ledger.acquire_next_lease(targets=targets, config=cfg, estimated_tokens=100)
        assert lease0 is not None
        assert lease0.account.id == "gemini-0"

        await ledger.mark_failure(lease0, status_code=429, retry_after_seconds=10.0)
        snap1 = await ledger.snapshot(cfg)
        assert snap1["accounts"][0]["models"]["models/gemini-3.5-flash-lite"]["circuit_state"] == "OPEN"
        assert snap1["accounts"][0]["models"]["models/gemini-3.5-flash-lite"]["consecutive_failures"] == 1

        # Advance past open_until; healthy CLOSED key gemini-1 must rank ahead of expired OPEN gemini-0.
        clock[0] = 1015.0
        healthy_lease = await ledger.acquire_next_lease(targets=targets, config=cfg, estimated_tokens=100)
        assert healthy_lease is not None
        assert healthy_lease.account.id == "gemini-1"
        assert healthy_lease.is_probe is False
        await ledger.commit_success(healthy_lease, actual_tokens=100)

        # Now exclude gemini-1 so gemini-0 claims the single HALF_OPEN probe.
        probe1 = await ledger.acquire_next_lease(
            targets=targets,
            config=cfg,
            estimated_tokens=100,
            excluded_pairs={("gemini-1", "models/gemini-3.5-flash-lite")},
        )
        assert probe1 is not None
        assert probe1.account.id == "gemini-0"
        assert probe1.is_probe is True

        # Concurrent second request must NOT acquire a second probe on gemini-0.
        second_attempt = await ledger.acquire_next_lease(
            targets=targets,
            config=cfg,
            estimated_tokens=100,
            excluded_pairs={("gemini-1", "models/gemini-3.5-flash-lite")},
        )
        assert second_attempt is None

        # Failing probe transitions HALF_OPEN -> OPEN and increments consecutive_failures.
        duration = await ledger.mark_failure(probe1, status_code=500, error_text="server error")
        assert duration >= 2.0
        snap2 = await ledger.snapshot(cfg)
        assert snap2["accounts"][0]["models"]["models/gemini-3.5-flash-lite"]["circuit_state"] == "OPEN"
        assert snap2["accounts"][0]["models"]["models/gemini-3.5-flash-lite"]["consecutive_failures"] == 2

        # Advance past backoff, acquire probe again, and succeed -> CLOSED.
        clock[0] += duration + 1.0
        probe2 = await ledger.acquire_next_lease(
            targets=targets,
            config=cfg,
            estimated_tokens=100,
            excluded_pairs={("gemini-1", "models/gemini-3.5-flash-lite")},
        )
        assert probe2 is not None
        assert probe2.account.id == "gemini-0"
        assert probe2.is_probe is True

        await ledger.commit_success(probe2, actual_tokens=90, ttft_ms=120.0)
        snap3 = await ledger.snapshot(cfg)
        m0 = snap3["accounts"][0]["models"]["models/gemini-3.5-flash-lite"]
        assert m0["circuit_state"] == "CLOSED"
        assert m0["consecutive_failures"] == 0

        event_types = [e["event_type"] for e in bus.recent(limit=50)]
        assert "circuit_opened" in event_types
        assert "circuit_half_open" in event_types
        assert "circuit_closed" in event_types
    finally:
        ledger.close()


async def test_expired_lease_reaper_and_heartbeat_and_release_refund(monkeypatch) -> None:
    clock = [2000.0]
    monkeypatch.setattr(quota_ledger_mod.time, "time", lambda: clock[0])

    bus = GatewayEventBus()
    ledger = QuotaLedger(sqlite_path=":memory:", event_bus=bus, lease_ttl_seconds=10.0)
    try:
        cfg = _make_config(
            _make_gemini_accounts(1),
            model_limits={"models/gemini-4-hydrogen": ModelQuotaSpec(rpm=2, tpm=1000, rpd=20)},
        )
        targets = [("gemini", "models/gemini-4-hydrogen")]

        lease1 = await ledger.acquire_next_lease(targets=targets, config=cfg, estimated_tokens=400)
        lease2 = await ledger.acquire_next_lease(targets=targets, config=cfg, estimated_tokens=400)
        assert lease1 is not None and lease2 is not None

        # Bucket RPM=2 is full.
        assert await ledger.acquire_next_lease(targets=targets, config=cfg, estimated_tokens=100) is None

        # Heartbeat lease1 at t=2006 so it stays alive until t=2016; lease2 expires at t=2010.
        clock[0] = 2006.0
        assert await ledger.heartbeat_lease(lease1) is True

        clock[0] = 2011.0
        # Reaper deletes expired lease2 and refunds 1 RPM + 400 TPM, allowing lease3!
        lease3 = await ledger.acquire_next_lease(targets=targets, config=cfg, estimated_tokens=300)
        assert lease3 is not None

        # Releasing lease3 without commit refunds GCRA immediately.
        await ledger.release_without_commit(lease3)
        lease4 = await ledger.acquire_next_lease(targets=targets, config=cfg, estimated_tokens=300)
        assert lease4 is not None
        await ledger.commit_success(lease4, actual_tokens=300)
        await ledger.commit_success(lease1, actual_tokens=200)

        # Idempotent second commit_success must not double-count RPD.
        await ledger.commit_success(lease1, actual_tokens=200)
        snap = await ledger.snapshot(cfg)
        assert snap["accounts"][0]["models"]["models/gemini-4-hydrogen"]["rpd_used"] == 2
        assert any(e["event_type"] == "lease_expired_reaped" for e in bus.recent(limit=50))
    finally:
        ledger.close()


async def test_retry_after_http_date_nan_and_non_gemini_clamping(monkeypatch) -> None:
    clock = [1700000000.0]
    monkeypatch.setattr(quota_ledger_mod.time, "time", lambda: clock[0])

    future_dt = datetime.datetime.fromtimestamp(clock[0] + 90.0, tz=datetime.timezone.utc)
    http_date_future = future_dt.strftime("%a, %d %b %Y %H:%M:%S GMT")
    past_dt = datetime.datetime.fromtimestamp(clock[0] - 30.0, tz=datetime.timezone.utc)
    http_date_past = past_dt.strftime("%a, %d %b %Y %H:%M:%S GMT")

    assert parse_retry_after("120") == 120.0
    assert abs((parse_retry_after(http_date_future, now_ts=clock[0]) or 0.0) - 90.0) < 1.5
    assert parse_retry_after(http_date_past, now_ts=clock[0]) == 0.0
    assert parse_retry_after("NaN") is None
    assert parse_retry_after(float("nan")) is None
    assert parse_retry_after(float("inf")) is None
    assert parse_retry_after("-5") is None
    assert parse_retry_after("not-a-date") is None

    ledger = QuotaLedger(sqlite_path=":memory:")
    try:
        opencode_acc = AccountSlot(
            id="opencode-0",
            provider="opencode",
            base_url="https://opencode.ai/inference/v1",
            api_key="oc_sk_test0001",
            quota_group="opencode-proj-0",
        )
        nvidia_acc = AccountSlot(
            id="nvidia-0",
            provider="nvidia",
            base_url="https://integrate.api.nvidia.com/v1",
            api_key="nvapi-test0001",
            quota_group="nvidia-proj-0",
        )
        cfg = _make_config([opencode_acc, nvidia_acc])

        # Non-Gemini 76773s Retry-After must NOT be truncated to PT midnight.
        oc_lease = await ledger.acquire_next_lease(
            targets=[("opencode", "big-pickle")],
            config=cfg,
            estimated_tokens=100,
        )
        assert oc_lease is not None
        dur_oc = await ledger.mark_failure(
            oc_lease,
            status_code=429,
            error_text="FreeUsageLimitError daily",
            retry_after_seconds=76773.0,
        )
        assert dur_oc == 76773.0

        # Non-Gemini > 86400s clamps cleanly to 86400s; NaN falls back cleanly to finite jittered backoff.
        nv_lease = await ledger.acquire_next_lease(
            targets=[("nvidia", "nvidia/nemotron-3.5-lightning-30b-a3b")],
            config=cfg,
            estimated_tokens=100,
        )
        assert nv_lease is not None
        dur_nan = await ledger.mark_failure(
            nv_lease,
            status_code=429,
            retry_after_seconds=float("nan"),
        )
        assert 5.0 <= dur_nan <= 300.0

        snap = await ledger.snapshot(cfg)
        # Ensure JSON serialization succeeds with zero NaN/Infinity values.
        serialized = json.dumps(snap, allow_nan=False)
        assert "76773.0" in serialized

        clock[0] += dur_nan + 1.0
        nv_lease2 = await ledger.acquire_next_lease(
            targets=[("nvidia", "nvidia/nemotron-3.5-lightning-30b-a3b")],
            config=cfg,
            estimated_tokens=100,
        )
        assert nv_lease2 is not None
        dur_clamped = await ledger.mark_failure(
            nv_lease2,
            status_code=429,
            retry_after_seconds=200000.0,
        )
        assert dur_clamped == 86400.0
    finally:
        ledger.close()


async def test_401_account_wide_cooldown_blocks_all_models_on_account() -> None:
    bus = GatewayEventBus()
    ledger = QuotaLedger(sqlite_path=":memory:", event_bus=bus)
    try:
        cfg = _make_config(_make_gemini_accounts(2))
        lease = await ledger.acquire_next_lease(
            targets=[("gemini", "models/gemini-3.5-flash-lite")],
            config=cfg,
            estimated_tokens=100,
        )
        assert lease is not None
        assert lease.account.id == "gemini-0"

        dur = await ledger.mark_failure(lease, status_code=401, error_text="invalid api key")
        assert dur == 3600.0

        # A completely different model must immediately skip gemini-0 and pick gemini-1.
        other_model_lease = await ledger.acquire_next_lease(
            targets=[("gemini", "models/gemini-2.5-pro")],
            config=cfg,
            estimated_tokens=100,
        )
        assert other_model_lease is not None
        assert other_model_lease.account.id == "gemini-1"

        snap = await ledger.snapshot(cfg)
        acc0_pro = snap["accounts"][0]["models"]["models/gemini-2.5-pro"]
        assert acc0_pro["cooldown_seconds"] > 0
        assert acc0_pro["cooldown_reason"] == "auth_401"
        assert any(e["event_type"] == "account_cooldown" for e in bus.recent(limit=50))
    finally:
        ledger.close()


async def test_snapshot_infers_providers_from_catalog_and_specs_without_hardcoding() -> None:
    ledger = QuotaLedger(sqlite_path=":memory:")
    try:
        nv_acc = AccountSlot(
            id="nvidia-0",
            provider="nvidia",
            base_url="https://integrate.api.nvidia.com/v1",
            api_key="nvapi-test-0",
            quota_group="nvidia-proj-0",
        )
        cfg = _make_config([nv_acc])

        # With catalog=None and no DB entries, nvidia-only config must NOT track gemini models or hardcoded nemotron.
        snap_empty = await ledger.snapshot(cfg)
        assert snap_empty["accounts"][0]["models"] == {}

        catalog = ModelCatalog()
        catalog._models = {
            "moonshotai/kimi-k3.1-pro": CatalogModel(
                id="moonshotai/kimi-k3.1-pro",
                providers=["nvidia"],
                owned_by="moonshotai",
            )
        }
        snap_catalog = await ledger.snapshot(cfg, catalog=catalog)
        assert list(snap_catalog["accounts"][0]["models"].keys()) == ["moonshotai/kimi-k3.1-pro"]

        # With ProviderSpec infer_prefixes, custom provider model_limits map cleanly without hardcoding.
        oc_acc = AccountSlot(
            id="opencode-0",
            provider="opencode",
            base_url="https://opencode.ai/inference/v1",
            api_key="oc_sk_0",
            quota_group="opencode-proj-0",
        )
        oc_spec = ProviderSpec(
            slug="opencode",
            infer_prefixes=("opencode/", "big-pickle"),
            infer_suffixes=("-free",),
        )
        cfg_with_specs = _make_config(
            [oc_acc],
            providers={"opencode": oc_spec},
            model_limits={
                "big-pickle": ModelQuotaSpec(rpm=20, tpm=200000, rpd=200),
                "models/gemini-3.5-flash-lite": ModelQuotaSpec(rpm=15, tpm=250000, rpd=500),
            },
        )
        snap_specs = await ledger.snapshot(cfg_with_specs)
        assert list(snap_specs["accounts"][0]["models"].keys()) == ["big-pickle"]
    finally:
        ledger.close()


def test_modality_aware_estimate_request_tokens_and_embeddings() -> None:
    png_bytes = _make_png_bytes(1024, 1024, pad_bytes=150000)
    png_b64 = base64.b64encode(png_bytes).decode("ascii")
    assert len(png_b64) > 200000

    openai_vision_payload = {
        "model": "models/gemini-3.5-flash-lite",
        "system": "You are a vision assistant.",
        "instructions": ["Be concise."],
        "messages": [
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": "Describe this image"},
                    {"type": "image_url", "image_url": {"url": f"data:image/png;base64,{png_b64}"}},
                ],
            }
        ],
        "max_tokens": 256,
        "n": 3,
    }
    est = estimate_request_tokens(openai_vision_payload)
    # 200KB base64 raw len//4 would be >50,000; modality-aware must stay well below 4,000.
    assert est < 4000
    # Output reservation 256 * n(3) = 768 + header-parsed image (765) + prompt text.
    assert 1500 <= est <= 2500

    anthropic_payload = {
        "system": [{"type": "text", "text": "System prompt"}],
        "messages": [
            {
                "role": "user",
                "content": [
                    {
                        "type": "image",
                        "source": {
                            "type": "base64",
                            "media_type": "image/png",
                            "data": png_b64,
                        },
                    },
                    {
                        "type": "document",
                        "source": {
                            "type": "base64",
                            "media_type": "application/pdf",
                            "data": "A" * 200000,
                        },
                    },
                ],
            }
        ],
        "max_tokens": 100,
    }
    anth_est = estimate_request_tokens(anthropic_payload)
    # 200k b64 chars ~ 150k bytes -> 3 * 560 = 1680 PDF tokens + 765 image tokens + 100 out.
    assert 2400 <= anth_est <= 3000

    audio_payload = {
        "messages": [
            {
                "role": "user",
                "content": [
                    {"type": "input_audio", "input_audio": {"data": "B" * 200000, "format": "wav"}},
                    {"type": "input_file", "file_data": f"data:application/pdf;base64,{'C' * 140000}"},
                ],
            }
        ],
        "max_tokens": 100,
    }
    audio_est = estimate_request_tokens(audio_payload)
    assert audio_est < 5000

    emb_est = estimate_request_tokens(
        {"model": "models/gemini-embedding-2", "input": "hello world"},
        include_output=False,
    )
    assert emb_est == (len("hello world") // 4) + 16


async def test_gcra_cold_bucket_bypass_and_tpm_reconciliation(monkeypatch) -> None:
    clock = [3000.0]
    monkeypatch.setattr(quota_ledger_mod.time, "time", lambda: clock[0])

    ledger = QuotaLedger(sqlite_path=":memory:")
    try:
        cfg = _make_config(_make_gemini_accounts(1))
        targets = [("gemini", "models/gemma-4-31b-it")]  # rpm=30, tpm=16000

        # Cold bucket allows single request > 16000 TPM.
        lease1 = await ledger.acquire_next_lease(targets=targets, config=cfg, estimated_tokens=20000)
        assert lease1 is not None

        # Warm bucket must block a second request immediately while TPM debt exceeds 60s.
        blocked = await ledger.acquire_next_lease(targets=targets, config=cfg, estimated_tokens=1000)
        assert blocked is None

        # Reconciling actual_tokens=100 restores TPM headroom immediately.
        await ledger.commit_success(lease1, actual_tokens=100)
        lease2 = await ledger.acquire_next_lease(targets=targets, config=cfg, estimated_tokens=12000)
        assert lease2 is not None

        # Committing actual_tokens > estimated_tokens charges the extra TPM delta.
        await ledger.commit_success(lease2, actual_tokens=18000)
        blocked_after_overage = await ledger.acquire_next_lease(
            targets=targets, config=cfg, estimated_tokens=1000
        )
        assert blocked_after_overage is None
    finally:
        ledger.close()


async def test_two_nim_keys_load_balance_and_failover(tmp_path: Path) -> None:
    db_path = str(tmp_path / "nim_pool.db")
    nim_accounts = [
        AccountSlot(
            id=f"nvidia-{i}",
            provider="nvidia",
            base_url="https://integrate.api.nvidia.com/v1",
            api_key=f"nvapi-test-{i}",
            quota_group=f"nvidia-proj-{i}",
            priority=1,
            source_var="NVIDIA_API_KEY",
        )
        for i in range(2)
    ]
    cfg = _make_config(nim_accounts, sqlite_path=db_path)
    targets = [("nvidia", "meta/llama-3.3-70b-instruct")]
    ledger = QuotaLedger(sqlite_path=db_path)
    try:
        lease_a = await ledger.acquire_next_lease(targets=targets, config=cfg, estimated_tokens=100)
        assert lease_a is not None
        lease_b = await ledger.acquire_next_lease(targets=targets, config=cfg, estimated_tokens=100)
        assert lease_b is not None
        assert {lease_a.account.id, lease_b.account.id} == {"nvidia-0", "nvidia-1"}

        await ledger.commit_success(lease_a, actual_tokens=100)
        await ledger.commit_success(lease_b, actual_tokens=100)

        await ledger.set_slot_override(config=cfg, account_id="nvidia-0", enabled=False)
        lease_only_1 = await ledger.acquire_next_lease(targets=targets, config=cfg, estimated_tokens=100)
        assert lease_only_1 is not None
        assert lease_only_1.account.id == "nvidia-1"
    finally:
        ledger.close()


async def test_v2_to_v3_migration_preserves_daily_usage_and_tokens(tmp_path: Path) -> None:
    db_path = str(tmp_path / "migrate_v2.db")
    pt_date = quota_ledger_mod._pacific_date_str(time.time())
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            """
            CREATE TABLE daily_usage (
                provider TEXT NOT NULL,
                quota_group TEXT NOT NULL,
                model TEXT NOT NULL,
                pt_date TEXT NOT NULL,
                requests INTEGER NOT NULL DEFAULT 0,
                tokens INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (provider, quota_group, model, pt_date)
            ) STRICT
            """
        )
        conn.execute(
            """
            CREATE TABLE api_tokens (
                token_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('inference', 'admin')),
                lifetime_kind TEXT NOT NULL CHECK(lifetime_kind IN ('short', 'long')),
                token_prefix TEXT NOT NULL,
                salt TEXT NOT NULL,
                token_hash TEXT NOT NULL,
                ttl_seconds INTEGER,
                created_at REAL NOT NULL,
                expires_at REAL,
                revoked_at REAL,
                last_used_at REAL,
                created_by TEXT NOT NULL
            ) STRICT
            """
        )
        conn.execute(
            "INSERT INTO daily_usage (provider, quota_group, model, pt_date, requests, tokens) VALUES (?, ?, ?, ?, ?, ?)",
            ("nvidia", "nvidia-proj-0", "meta/llama-3.3-70b-instruct", pt_date, 5, 1200),
        )
        conn.execute(
            """
            INSERT INTO api_tokens (
                token_id, name, role, lifetime_kind, token_prefix, salt, token_hash,
                ttl_seconds, created_at, expires_at, revoked_at, last_used_at, created_by
            ) VALUES ('tok_existing01', 'legacy-tok', 'admin', 'long', 'mgw_live_tok_...1234', 's', 'h', NULL, 100.0, NULL, NULL, NULL, 'bootstrap')
            """
        )
        conn.execute("PRAGMA user_version = 2")
        conn.commit()
    finally:
        conn.close()

    ledger = QuotaLedger(sqlite_path=db_path)
    try:
        tokens = await ledger.list_api_tokens()
        assert len(tokens) == 1
        assert tokens[0]["token_id"] == "tok_existing01"
        assert tokens[0]["tokens_used_total"] == 0
        assert tokens[0]["tokens_reserved_total"] == 0
        assert tokens[0]["requests_used_total"] == 0

        nim_accounts = [
            AccountSlot(
                id="nvidia-0",
                provider="nvidia",
                base_url="https://integrate.api.nvidia.com/v1",
                api_key="nvapi-0",
                quota_group="nvidia-proj-0",
            )
        ]
        snap = await ledger.snapshot(_make_config(nim_accounts, sqlite_path=db_path))
        assert snap["accounts"][0]["models"]["meta/llama-3.3-70b-instruct"]["rpd_used"] == 5

        ro = sqlite3.connect(db_path)
        try:
            assert int(ro.execute("PRAGMA user_version").fetchone()[0]) == quota_ledger_mod.SCHEMA_VERSION
        finally:
            ro.close()
    finally:
        ledger.close()


async def test_v3_to_v4_migration_preserves_rows_and_adds_reservations_schema(tmp_path: Path) -> None:
    db_path = str(tmp_path / "migrate_v3.db")
    pt_date = quota_ledger_mod._pacific_date_str(time.time())
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            """
            CREATE TABLE daily_usage (
                provider TEXT NOT NULL,
                quota_group TEXT NOT NULL,
                model TEXT NOT NULL,
                pt_date TEXT NOT NULL,
                requests INTEGER NOT NULL DEFAULT 0,
                tokens INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (provider, quota_group, model, pt_date)
            ) STRICT
            """
        )
        conn.execute(
            """
            CREATE TABLE api_tokens (
                token_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('inference', 'admin')),
                lifetime_kind TEXT NOT NULL CHECK(lifetime_kind IN ('short', 'long')),
                token_prefix TEXT NOT NULL,
                salt TEXT NOT NULL,
                token_hash TEXT NOT NULL,
                ttl_seconds INTEGER,
                created_at REAL NOT NULL,
                expires_at REAL,
                revoked_at REAL,
                last_used_at REAL,
                created_by TEXT NOT NULL,
                allowed_models_json TEXT,
                allowed_providers_json TEXT,
                rpm_limit INTEGER,
                rpd_limit INTEGER,
                max_tokens_budget INTEGER,
                tokens_used_total INTEGER NOT NULL DEFAULT 0,
                requests_used_total INTEGER NOT NULL DEFAULT 0,
                metadata_json TEXT
            ) STRICT
            """
        )
        conn.execute(
            """
            CREATE TABLE client_token_usage (
                token_id TEXT NOT NULL,
                pt_date TEXT NOT NULL,
                requests INTEGER NOT NULL DEFAULT 0,
                tokens INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (token_id, pt_date)
            ) STRICT
            """
        )
        conn.execute(
            "INSERT INTO daily_usage (provider, quota_group, model, pt_date, requests, tokens) VALUES (?, ?, ?, ?, ?, ?)",
            ("gemini", "gemini-proj-0", "models/gemini-2.5-flash", pt_date, 9, 4500),
        )
        conn.execute(
            """
            INSERT INTO api_tokens (
                token_id, name, role, lifetime_kind, token_prefix, salt, token_hash,
                ttl_seconds, created_at, expires_at, revoked_at, last_used_at, created_by,
                allowed_models_json, allowed_providers_json, rpm_limit, rpd_limit,
                max_tokens_budget, tokens_used_total, requests_used_total, metadata_json
            ) VALUES (
                'tok_v3existing', 'v3-infer', 'inference', 'long', 'mgw_live_tok_...abcd',
                's', 'h', NULL, 200.0, NULL, NULL, NULL, 'bootstrap',
                '["models/gemini-2.5-flash"]', '["gemini"]', 10, 100, 1000, 250, 4, '{"env":"prod"}'
            )
            """
        )
        conn.execute(
            "INSERT INTO client_token_usage (token_id, pt_date, requests, tokens) VALUES (?, ?, ?, ?)",
            ("tok_v3existing", pt_date, 4, 250),
        )
        conn.execute("PRAGMA user_version = 3")
        conn.commit()
    finally:
        conn.close()

    ledger = QuotaLedger(sqlite_path=db_path)
    try:
        tokens = await ledger.list_api_tokens()
        assert len(tokens) == 1
        tok = tokens[0]
        assert tok["token_id"] == "tok_v3existing"
        assert tok["max_tokens_budget"] == 1000
        assert tok["tokens_used_total"] == 250
        assert tok["tokens_reserved_total"] == 0
        assert tok["requests_used_total"] == 4
        assert tok["metadata"] == {"env": "prod"}

        snap = await ledger.snapshot(_make_config(_make_gemini_accounts(1), sqlite_path=db_path))
        assert snap["accounts"][0]["models"]["models/gemini-2.5-flash"]["rpd_used"] == 9
        assert snap["accounts"][0]["models"]["models/gemini-2.5-flash"]["daily_tokens_used"] == 4500

        ro = sqlite3.connect(db_path)
        try:
            assert int(ro.execute("PRAGMA user_version").fetchone()[0]) == quota_ledger_mod.SCHEMA_VERSION
            api_cols = {row[1] for row in ro.execute("PRAGMA table_info(api_tokens)").fetchall()}
            assert "tokens_reserved_total" in api_cols
            res_table = ro.execute(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name='client_token_reservations'"
            ).fetchone()
            assert res_table is not None
            assert "STRICT" in res_table[0]
            res_idx = ro.execute(
                "SELECT 1 FROM sqlite_master WHERE type='index' AND name='idx_client_token_res_expires'"
            ).fetchone()
            assert res_idx is not None
            usage_row = ro.execute(
                "SELECT requests, tokens FROM client_token_usage WHERE token_id = 'tok_v3existing'"
            ).fetchone()
            assert tuple(usage_row) == (4, 250)
        finally:
            ro.close()
    finally:
        ledger.close()


async def test_late_commit_and_mark_failure_after_reap_idempotent_settlement(monkeypatch) -> None:
    clock = [1000.0]
    monkeypatch.setattr(quota_ledger_mod.time, "time", lambda: clock[0])

    bus = GatewayEventBus()
    ledger = QuotaLedger(sqlite_path=":memory:", event_bus=bus, lease_ttl_seconds=10.0)
    try:
        cfg = _make_config(
            _make_gemini_accounts(1),
            model_limits={"models/gemini-4-hydrogen": ModelQuotaSpec(rpm=10, tpm=10000, rpd=50)},
        )
        targets = [("gemini", "models/gemini-4-hydrogen")]

        # 1) Late commit_success after _reap_expired_sync still records daily_usage, TPM debt, and EWMA idempotently.
        lease1 = await ledger.acquire_next_lease(targets=targets, config=cfg, estimated_tokens=500)
        assert lease1 is not None

        clock[0] = 1015.0
        snap_reaped = await ledger.snapshot(cfg)
        mv_reaped = snap_reaped["accounts"][0]["models"]["models/gemini-4-hydrogen"]
        assert mv_reaped["in_flight"] == 0
        assert mv_reaped["rpd_used"] == 0

        await ledger.commit_success(lease1, actual_tokens=3000, ttft_ms=125.0)
        await ledger.commit_success(lease1, actual_tokens=3000, ttft_ms=125.0)

        snap_after_commit = await ledger.snapshot(cfg)
        mv_after = snap_after_commit["accounts"][0]["models"]["models/gemini-4-hydrogen"]
        assert mv_after["rpd_used"] == 1
        assert mv_after["daily_tokens_used"] == 3000
        assert mv_after["tpm_used"] >= 2900
        assert ledger._ttft_ewma_ms[("gemini", "gemini-proj-0", "models/gemini-4-hydrogen")] == 125.0

        # 2) Late mark_failure after _reap_expired_sync still opens circuit breaker with cooldown idempotently.
        clock[0] = 2000.0
        lease2 = await ledger.acquire_next_lease(targets=targets, config=cfg, estimated_tokens=200)
        assert lease2 is not None

        clock[0] = 2015.0
        await ledger.snapshot(cfg)

        cd1 = await ledger.mark_failure(lease2, status_code=429, retry_after_seconds=30.0)
        cd2 = await ledger.mark_failure(lease2, status_code=429, retry_after_seconds=30.0)
        assert cd1 >= 30.0
        assert cd2 == 0.0

        snap_after_fail = await ledger.snapshot(cfg)
        mv_fail = snap_after_fail["accounts"][0]["models"]["models/gemini-4-hydrogen"]
        assert mv_fail["circuit_state"] == "OPEN"
        assert mv_fail["consecutive_failures"] == 1
        assert mv_fail["cooldown_seconds"] >= 29.0

        # 3) release_without_commit after reap stays idempotent and prevents later commit_success from counting.
        clock[0] = 2100.0
        lease3 = await ledger.acquire_next_lease(targets=targets, config=cfg, estimated_tokens=200)
        assert lease3 is not None
        clock[0] = 2115.0
        await ledger.snapshot(cfg)
        await ledger.release_without_commit(lease3)
        await ledger.release_without_commit(lease3)
        await ledger.commit_success(lease3, actual_tokens=400)
        snap_final = await ledger.snapshot(cfg)
        assert snap_final["accounts"][0]["models"]["models/gemini-4-hydrogen"]["rpd_used"] == 1
    finally:
        ledger.close()


async def test_cold_tpm_bucket_cap_and_gemini_inline_data_estimation() -> None:
    ledger = QuotaLedger(sqlite_path=":memory:")
    try:
        cfg = _make_config(_make_gemini_accounts(1))
        # gemma-4-31b-it has tpm=16000, context_window=262144 -> cold cap 64000.
        targets = [("gemini", "models/gemma-4-31b-it")]
        too_large = await ledger.acquire_next_lease(targets=targets, config=cfg, estimated_tokens=64001)
        assert too_large is None

        at_cap = await ledger.acquire_next_lease(targets=targets, config=cfg, estimated_tokens=64000)
        assert at_cap is not None
        await ledger.release_without_commit(at_cap)

        # Embedding spec has context_window=8192 < tpm=250000 -> cap stays >= spec.tpm (250000).
        emb_targets = [("gemini", "models/gemini-embedding-2")]
        emb_ok = await ledger.acquire_next_lease(targets=emb_targets, config=cfg, estimated_tokens=250000)
        assert emb_ok is not None
        await ledger.release_without_commit(emb_ok)
        emb_over = await ledger.acquire_next_lease(targets=emb_targets, config=cfg, estimated_tokens=250001)
        assert emb_over is None
    finally:
        ledger.close()

    png_bytes = _make_png_bytes(1024, 1024, pad_bytes=150000)
    png_b64 = base64.b64encode(png_bytes).decode("ascii")
    assert len(png_b64) > 200000

    gemini_inline_messages = {
        "model": "models/gemini-2.5-flash",
        "messages": [
            {
                "role": "user",
                "content": [
                    {"text": "Inspect these media items"},
                    {"inlineData": {"mimeType": "image/png", "data": png_b64}},
                    {"inline_data": {"mime_type": "application/pdf", "data": "A" * 200000}},
                    {"inlineData": {"mimeType": "audio/wav", "data": "B" * 160000}},
                ],
            }
        ],
        "max_tokens": 128,
    }
    est_messages = estimate_request_tokens(gemini_inline_messages)
    # Without inlineData handling, 560KB base64 // 4 would exceed 140,000 tokens.
    assert est_messages < 4000

    gemini_native_contents = {
        "model": "models/gemini-2.5-flash",
        "systemInstruction": {"parts": [{"text": "Be concise"}]},
        "contents": [
            {
                "role": "user",
                "parts": [
                    {"text": "Describe image"},
                    {"inlineData": {"mimeType": "image/png", "data": png_b64}},
                ],
            }
        ],
        "max_tokens": 64,
    }
    est_contents = estimate_request_tokens(gemini_native_contents)
    assert est_contents < 2000


async def test_client_token_reservation_ttl_reaping_and_unrestricted_compatibility(monkeypatch) -> None:
    clock = [5000.0]
    monkeypatch.setattr(quota_ledger_mod.time, "time", lambda: clock[0])

    ledger = QuotaLedger(sqlite_path=":memory:", lease_ttl_seconds=10.0)
    try:
        restricted = await ledger.create_api_token(
            name="budget-50",
            role="inference",
            lifetime_kind="short",
            ttl_seconds=300,
            max_tokens_budget=50,
            rpm_limit=20,
            rpd_limit=20,
        )
        p_restricted = ClientPrincipal(
            key_id=restricted["token_id"],
            role="inference",
            max_tokens_budget=50,
            rpm_limit=20,
            rpd_limit=20,
        )

        ok1, info1 = await ledger.check_and_reserve_client_token(principal=p_restricted, estimated_tokens=25)
        ok2, info2 = await ledger.check_and_reserve_client_token(principal=p_restricted, estimated_tokens=25)
        assert ok1 is True and info1 is not None and info1["reservation_id"]
        assert ok2 is True and info2 is not None and info2["reservation_id"]

        # Budget is 100% reserved -> third concurrent request blocked immediately.
        ok3, err3 = await ledger.check_and_reserve_client_token(principal=p_restricted, estimated_tokens=25)
        assert ok3 is False and err3 is not None and err3["code"] == "token_budget_exceeded"

        # Advance past reservation TTL (simulating crashed worker) -> next admission reaps stale reservations.
        clock[0] = 5011.0
        ok4, info4 = await ledger.check_and_reserve_client_token(principal=p_restricted, estimated_tokens=20)
        assert ok4 is True and info4 is not None and info4["reservation_id"]

        await ledger.record_client_token_usage(
            token_id=p_restricted.key_id,
            total_tokens=15,
            reservation_id=info4["reservation_id"],
        )
        rows = {row["token_id"]: row for row in await ledger.list_api_tokens()}
        assert rows[p_restricted.key_id]["tokens_used_total"] == 15
        assert rows[p_restricted.key_id]["tokens_reserved_total"] == 0

        # Unrestricted MinusFlow token (max_tokens_budget=None) remains frictionless and leaves zero reservations.
        unrestricted = await ledger.create_api_token(
            name="minusflow-unrestricted",
            role="inference",
            lifetime_kind="long",
            ttl_seconds=None,
        )
        p_unrestricted = ClientPrincipal(key_id=unrestricted["token_id"], role="inference")
        res_ok, res_info = await ledger.check_and_reserve_client_token(
            principal=p_unrestricted,
            estimated_tokens=10000,
        )
        assert res_ok is True and res_info is not None
        assert res_info["reservation_id"] is None
        assert res_info["reserved_tokens"] == 0
        res_count = ledger._executor.submit(
            lambda: ledger._conn.execute("SELECT COUNT(*) FROM client_token_reservations").fetchone()[0]
        ).result()
        assert int(res_count) == 0
    finally:
        ledger.close()


async def test_touch_api_token_last_used_debounce_and_close_flush(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = str(tmp_path / "touch_debounce.db")
    mono_clock = [100.0]
    monkeypatch.setattr(quota_ledger_mod.time, "monotonic", lambda: mono_clock[0])

    ledger = QuotaLedger(sqlite_path=db_path)
    try:
        tok = await ledger.create_api_token(
            name="debounce-tok",
            role="inference",
            lifetime_kind="short",
            ttl_seconds=600,
        )
        tok_id = tok["token_id"]

        flush_calls = 0
        orig_flush = ledger._flush_pending_token_touches_tx_sync

        def _counting_flush() -> None:
            nonlocal flush_calls
            flush_calls += 1
            orig_flush()

        monkeypatch.setattr(ledger, "_flush_pending_token_touches_tx_sync", _counting_flush)

        # First touch writes promptly so last_used_at is immediately populated.
        ledger.touch_api_token_last_used(tok_id, used_at=1000.0)
        rows1 = await ledger.list_api_tokens()
        assert flush_calls == 1
        assert rows1[0]["last_used_at"] == 1000.0

        # Rapid repeat hits within 60s coalesce in RAM with zero DB writes.
        for offset in range(1, 21):
            mono_clock[0] = 100.0 + float(offset)
            ledger.touch_api_token_last_used(tok_id, used_at=1000.0 + float(offset))

        assert flush_calls == 1

        # Crossing the 60s debounce window triggers one batched flush with latest timestamp.
        mono_clock[0] = 161.0
        ledger.touch_api_token_last_used(tok_id, used_at=1061.0)
        rows2 = await ledger.list_api_tokens()
        assert flush_calls == 2
        assert rows2[0]["last_used_at"] == 1061.0

        # A subsequent hit within the new 60s window stays queued until close() flushes it.
        mono_clock[0] = 165.0
        ledger.touch_api_token_last_used(tok_id, used_at=1065.0)
        assert flush_calls == 2
    finally:
        ledger.close()

    assert flush_calls == 3
    ro = sqlite3.connect(db_path)
    try:
        stored = ro.execute(
            "SELECT last_used_at FROM api_tokens WHERE token_id = ?",
            (tok_id,),
        ).fetchone()
        assert stored is not None and float(stored[0]) == 1065.0
    finally:
        ro.close()


async def test_snapshot_ro_watermark_reap_skip_and_batched_shared_group(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = str(tmp_path / "batched_ro.db")
    clock = [1000.0]
    monkeypatch.setattr(quota_ledger_mod.time, "time", lambda: clock[0])

    ledger = QuotaLedger(sqlite_path=db_path, lease_ttl_seconds=10.0)
    try:
        # Verify partial index for HALF_OPEN probes exists.
        idx_sql = ledger._executor.submit(
            lambda: ledger._conn.execute(
                "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'idx_circuit_breakers_half_open'"
            ).fetchone()
        ).result()
        assert idx_sql is not None
        assert "HALF_OPEN" in str(idx_sql[0])

        accounts = [
            AccountSlot(
                id="gemini-low-prio",
                provider="gemini",
                base_url="https://generativelanguage.googleapis.com/v1beta/openai/",
                api_key="AIzaSharedLowPrio",
                quota_group="shared-group",
                priority=5,
            ),
            AccountSlot(
                id="gemini-high-prio",
                provider="gemini",
                base_url="https://generativelanguage.googleapis.com/v1beta/openai/",
                api_key="AIzaSharedHighPrio",
                quota_group="shared-group",
                priority=1,
            ),
            AccountSlot(
                id="gemini-second-group",
                provider="gemini",
                base_url="https://generativelanguage.googleapis.com/v1beta/openai/",
                api_key="AIzaOtherGroupKey",
                quota_group="other-group",
                priority=1,
            ),
        ]
        cfg = _make_config(accounts, sqlite_path=db_path)
        targets = [("gemini", "models/gemini-4-hydrogen")]

        run_db_calls = 0
        orig_run_db = ledger._run_db

        async def _spy_run_db(fn):
            nonlocal run_db_calls
            run_db_calls += 1
            return await orig_run_db(fn)

        monkeypatch.setattr(ledger, "_run_db", _spy_run_db)

        # Idle snapshot() must skip BEGIN IMMEDIATE (_run_db) completely.
        snap_idle = await ledger.snapshot(cfg)
        assert run_db_calls == 0
        assert snap_idle["account_count"] == 3

        # Trace SQL during acquire_next_lease to verify batched queries instead of 5*K point queries.
        traced_sql: list[str] = []
        ledger._executor.submit(lambda: ledger._conn.set_trace_callback(traced_sql.append)).result()
        try:
            lease1 = await ledger.acquire_next_lease(targets=targets, config=cfg, estimated_tokens=100)
        finally:
            ledger._executor.submit(lambda: ledger._conn.set_trace_callback(None)).result()

        assert lease1 is not None
        assert lease1.account.id == "gemini-high-prio"
        assert ledger._next_lease_expiry_ts == 1010.0

        select_queries = [q for q in traced_sql if q.lstrip().upper().startswith("SELECT")]
        # 5 batch SELECTs (cooldowns, circuit_breakers, daily_usage, inflight_leases, gcra_state), NOT 5*3=15.
        assert len(select_queries) == 5

        # Before lease expiry, snapshot() skips _run_db & _reap_expired_sync in O(1).
        clock[0] = 1005.0
        reap_spy_calls = 0
        orig_reap = ledger._reap_expired_sync

        def _spy_reap(now_ts, cfg_arg, evs):
            nonlocal reap_spy_calls
            reap_spy_calls += 1
            return orig_reap(now_ts, cfg_arg, evs)

        monkeypatch.setattr(ledger, "_reap_expired_sync", _spy_reap)

        run_db_before = run_db_calls
        snap_active = await ledger.snapshot(cfg)
        assert run_db_calls == run_db_before
        assert reap_spy_calls == 0
        assert snap_active["accounts"][1]["models"]["models/gemini-4-hydrogen"]["in_flight"] == 1

        # Next acquire before expiry calls _reap_expired_sync which skips DB scans in O(1).
        traced_before_exp: list[str] = []
        ledger._executor.submit(lambda: ledger._conn.set_trace_callback(traced_before_exp.append)).result()
        try:
            lease2 = await ledger.acquire_next_lease(targets=targets, config=cfg, estimated_tokens=100)
        finally:
            ledger._executor.submit(lambda: ledger._conn.set_trace_callback(None)).result()

        assert lease2 is not None
        assert lease2.account.quota_group == "other-group"
        assert reap_spy_calls == 1
        assert not any("expires_at <=" in q for q in traced_before_exp)

        # After lease expiry, snapshot() triggers one reap pass and updates watermark back to inf after commit.
        clock[0] = 1015.0
        snap_reaped = await ledger.snapshot(cfg)
        assert reap_spy_calls == 2
        assert snap_reaped["accounts"][1]["models"]["models/gemini-4-hydrogen"]["in_flight"] == 0
        assert ledger._next_lease_expiry_ts == float("inf")

        # Subsequent snapshot when nothing is due skips _run_db again.
        run_db_after_reap = run_db_calls
        clock[0] = 1020.0
        await ledger.snapshot(cfg)
        assert run_db_calls == run_db_after_reap
    finally:
        ledger.close()



async def test_cross_provider_acquire_and_peak_ewma_cold_baseline() -> None:
    """Test global cross-provider scoring, PeakEWMA asymmetry, cold TTFT baseline, and prefix preservation."""
    accounts = [
        AccountSlot(
            id="gemini-0",
            provider="gemini",
            base_url="https://generativelanguage.googleapis.com/v1beta/openai/",
            api_key="AIzaCrossProvider01",
            quota_group="gemini-proj-0",
            priority=5,
        ),
        AccountSlot(
            id="nvidia-0",
            provider="nvidia",
            base_url="https://nvidia.mock/v1",
            api_key="nvapi-cross-provider-01",
            quota_group="nvidia-proj-0",
            priority=1,
        ),
    ]

    cfg = _make_config(accounts)
    ledger = QuotaLedger(sqlite_path=":memory:")
    try:
        # 1. Cross-provider acquire: even when gemini appears first in targets,
        # higher-priority (priority=1) idle nvidia must outrank priority=5 gemini globally.
        targets = [
            ("gemini", "models/gemini-3.5-flash-lite"),
            ("nvidia", "meta/llama-3.3-70b-instruct"),
        ]
        lease = await ledger.acquire_next_lease(targets=targets, config=cfg, estimated_tokens=100)
        assert lease is not None
        assert lease.account.provider == "nvidia"
        assert lease.account.id == "nvidia-0"

        # Acquire a second concurrent lease -> falls over to gemini while nvidia is in_flight=1.
        lease2 = await ledger.acquire_next_lease(
            targets=targets,
            config=cfg,
            estimated_tokens=100,
            excluded_pairs={(lease.account.id, lease.model)},
        )
        assert lease2 is not None
        assert lease2.account.provider == "gemini"

        # Commit both leases using valid keyword arguments (actual_tokens, ttft_ms).
        await ledger.commit_success(lease, actual_tokens=50, ttft_ms=500.0)
        await ledger.commit_success(lease2, actual_tokens=60, ttft_ms=300.0)

        # 2. PeakEWMA asymmetry test: spike alpha=0.5 upward, slow alpha=0.2 downward.
        key_gem = ("gemini", "gemini-proj-0", "models/gemini-3.5-flash-lite")
        assert ledger._ttft_ewma_ms.get(key_gem) == 300.0

        lease3 = await ledger.acquire_next_lease(
            targets=[("gemini", "models/gemini-3.5-flash-lite")],
            config=cfg,
            estimated_tokens=100,
        )
        assert lease3 is not None
        await ledger.commit_success(lease3, actual_tokens=50, ttft_ms=800.0)
        ewma_after_spike = ledger._ttft_ewma_ms[key_gem]
        assert abs(ewma_after_spike - 550.0) < 0.01

        lease4 = await ledger.acquire_next_lease(
            targets=[("gemini", "models/gemini-3.5-flash-lite")],
            config=cfg,
            estimated_tokens=100,
        )
        assert lease4 is not None
        await ledger.commit_success(lease4, actual_tokens=50, ttft_ms=200.0)
        ewma_after_recovery = ledger._ttft_ewma_ms[key_gem]
        assert abs(ewma_after_recovery - 480.0) < 0.01

        # 3. Cold TTFT baseline test: untested cold slots do NOT unfairly outrank fast warm slots.
        cold_accounts = [
            AccountSlot(
                id="opencode-cold",
                provider="opencode",
                base_url="https://opencode.mock/inference/v1",
                api_key="oc_sk_cold_test_01",
                quota_group="opencode-proj-0",
                priority=1,
            ),
            AccountSlot(
                id="nvidia-warm-fast",
                provider="nvidia",
                base_url="https://nvidia.mock/v1",
                api_key="nvapi-warm-fast-01",
                quota_group="nvidia-fast-group",
                priority=1,
            ),
        ]
        cfg_cold = _make_config(cold_accounts)
        # Seed nvidia-fast-group with fast 50ms TTFT on a separate ledger so ties come down to TTFT penalty.
        ledger_cold = QuotaLedger(sqlite_path=":memory:")
        try:
            fast_targets = [("nvidia", "nvidia/nemotron-3.5-lightning-30b-a3b")]
            warm_lease = await ledger_cold.acquire_next_lease(
                targets=fast_targets, config=cfg_cold, estimated_tokens=50
            )
            assert warm_lease is not None
            await ledger_cold.commit_success(warm_lease, actual_tokens=50, ttft_ms=50.0)

            # Equalize RPD/last_used penalty cleanly via _score_bucket_from_state AND via equal priority acquire:
            warm_score = ledger_cold._score_bucket_from_state(
                provider="nvidia",
                quota_group="nvidia-fast-group",
                model="nvidia/nemotron-3.5-lightning-30b-a3b",
                spec=cfg_cold.spec_for("nvidia", "nvidia/nemotron-3.5-lightning-30b-a3b"),
                estimated_tokens=50,
                now_ts=time.time(),
                acct_cooldown=None,
                cb={
                    "state": "CLOSED",
                    "consecutive_failures": 0,
                    "open_until": 0.0,
                    "reason": "",
                    "probe_lease_id": None,
                    "probe_expires_at": None,
                },
                daily_reqs=0,
                in_flight=0,
                gcra=(0.0, 0.0, 0.0),
            )
            cold_score = ledger_cold._score_bucket_from_state(
                provider="opencode",
                quota_group="opencode-proj-0",
                model="qwen/qwen3-235b-a22b",
                spec=cfg_cold.spec_for("opencode", "qwen/qwen3-235b-a22b"),
                estimated_tokens=50,
                now_ts=time.time(),
                acct_cooldown=None,
                cb={
                    "state": "CLOSED",
                    "consecutive_failures": 0,
                    "open_until": 0.0,
                    "reason": "",
                    "probe_lease_id": None,
                    "probe_expires_at": None,
                },
                daily_reqs=0,
                in_flight=0,
                gcra=(0.0, 0.0, 0.0),
            )
            assert warm_score[0] is True and cold_score[0] is True
            warm_ttft_pen = warm_score[5]
            cold_ttft_pen = cold_score[5]
            assert warm_ttft_pen == round(50.0 / 10000.0, 4)
            # Cold baseline enforces >= 200ms floor -> 0.0200 > 0.0050 (proven fast slot beats cold slot).
            assert cold_ttft_pen >= 0.02
            assert cold_ttft_pen > warm_ttft_pen

            # Check median_warm calculation with existing warm entries (480ms and 500ms) on primary ledger.
            warm_values = sorted(v for v in ledger._ttft_ewma_ms.values() if v > 0)
            median_warm = warm_values[len(warm_values) // 2]
            cold_primary = ledger._score_bucket_from_state(
                provider="opencode",
                quota_group="opencode-proj-0",
                model="qwen/qwen3-235b-a22b",
                spec=cfg_cold.spec_for("opencode", "qwen/qwen3-235b-a22b"),
                estimated_tokens=50,
                now_ts=time.time(),
                acct_cooldown=None,
                cb={
                    "state": "CLOSED",
                    "consecutive_failures": 0,
                    "open_until": 0.0,
                    "reason": "",
                    "probe_lease_id": None,
                    "probe_expires_at": None,
                },
                daily_reqs=0,
                in_flight=0,
                gcra=(0.0, 0.0, 0.0),
            )
            expected_pen = min(1.0, max(200.0, median_warm) / 10000.0)
            assert abs(cold_primary[5] - round(expected_pen, 4)) < 0.001

            # Explicit provider:model prefix boundary never crosses providers in ModelCatalog.resolve.
            catalog = ModelCatalog()
            explicit_targets = catalog.resolve("gemini:models/gemini-3.5-flash-lite", accounts)
            assert explicit_targets == [("gemini", "models/gemini-3.5-flash-lite")]
        finally:
            ledger_cold.close()
    finally:
        ledger.close()


async def test_v4_to_v5_migration_preserves_rows_and_creates_strict_tables(tmp_path: Path) -> None:
    db_path = str(tmp_path / "migrate_v4.db")
    pt_date = quota_ledger_mod._pacific_date_str(time.time())
    conn = sqlite3.connect(db_path)
    try:
        quota_ledger_mod.create_v2_tables_sync(conn)
        quota_ledger_mod.create_v3_tables_and_columns_sync(conn)
        quota_ledger_mod.create_v4_tables_and_columns_sync(conn)
        conn.execute(
            """
            INSERT INTO daily_usage (provider, quota_group, model, pt_date, requests, tokens)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            ("gemini", "gemini-proj-0", "models/gemini-2.5-flash", pt_date, 3, 900),
        )
        conn.execute(
            """
            INSERT INTO api_tokens (
                token_id, name, role, lifetime_kind, token_prefix, salt, token_hash,
                ttl_seconds, created_at, expires_at, revoked_at, last_used_at, created_by,
                tokens_used_total, tokens_reserved_total, requests_used_total
            ) VALUES (
                'tok_v4existing', 'v4-tok', 'inference', 'long', 'mgw_live_tok_...v400',
                'saltv4', 'hashv4', NULL, 300.0, NULL, NULL, NULL, 'bootstrap',
                120, 10, 2
            )
            """
        )
        conn.execute("PRAGMA user_version = 4")
        conn.commit()
    finally:
        conn.close()

    ledger = QuotaLedger(sqlite_path=db_path)
    try:
        tokens = await ledger.list_api_tokens()
        assert len(tokens) == 1
        tok = tokens[0]
        assert tok["token_id"] == "tok_v4existing"
        assert tok["tokens_used_total"] == 120
        assert tok["tokens_reserved_total"] == 10
        assert tok["requests_used_total"] == 2
        assert tok["max_usd_budget"] is None
        assert tok["cost_usd_used_total"] == 0.0
        assert tok["cost_usd_reserved_total"] == 0.0

        snap = await ledger.snapshot(_make_config(_make_gemini_accounts(1), sqlite_path=db_path))
        assert snap["accounts"][0]["models"]["models/gemini-2.5-flash"]["rpd_used"] == 3
        assert snap["accounts"][0]["models"]["models/gemini-2.5-flash"]["daily_tokens_used"] == 900

        ro = sqlite3.connect(db_path)
        try:
            assert int(ro.execute("PRAGMA user_version").fetchone()[0]) == quota_ledger_mod.SCHEMA_VERSION
            assert quota_ledger_mod.SCHEMA_VERSION == 6
            api_cols = {row[1] for row in ro.execute("PRAGMA table_info(api_tokens)").fetchall()}
            assert {"max_usd_budget", "cost_usd_used_total", "cost_usd_reserved_total"} <= api_cols
            daily_cols = {row[1] for row in ro.execute("PRAGMA table_info(daily_usage)").fetchall()}
            assert "cost_usd" in daily_cols
            daily_row = ro.execute(
                "SELECT cost_usd FROM daily_usage WHERE quota_group = 'gemini-proj-0'"
            ).fetchone()
            assert float(daily_row[0]) == 0.0
            for tbl in ("admin_audit_log", "batch_jobs"):
                row = ro.execute(
                    "SELECT sql FROM sqlite_master WHERE type='table' AND name=?",
                    (tbl,),
                ).fetchone()
                assert row is not None
                assert "STRICT" in str(row[0])
        finally:
            ro.close()
    finally:
        ledger.close()


async def test_strict_priority_vs_headroom_routing_strategy() -> None:
    accounts = [
        AccountSlot(
            id="gemini-p1",
            provider="gemini",
            base_url="https://generativelanguage.googleapis.com/v1beta/openai/",
            api_key="AIzaPrioOneKey",
            quota_group="gemini-proj-p1",
            priority=1,
        ),
        AccountSlot(
            id="gemini-p5",
            provider="gemini",
            base_url="https://generativelanguage.googleapis.com/v1beta/openai/",
            api_key="AIzaPrioFiveKey",
            quota_group="gemini-proj-p5",
            priority=5,
        ),
    ]
    cfg = _make_config(accounts)
    targets = [("gemini", "models/gemini-3.5-flash-lite")]
    ledger = QuotaLedger(sqlite_path=":memory:")
    try:
        first = await ledger.acquire_next_lease(
            targets=targets, config=cfg, estimated_tokens=100, routing_strategy="strict_priority"
        )
        assert first is not None and first.account.id == "gemini-p1"

        # Under strict_priority, priority=1 still beats idle priority=5 despite in_flight=1.
        second_strict = await ledger.acquire_next_lease(
            targets=targets, config=cfg, estimated_tokens=100, routing_strategy="strict_priority"
        )
        assert second_strict is not None and second_strict.account.id == "gemini-p1"

        # Under default headroom, idle priority=5 beats busy priority=1.
        third_headroom = await ledger.acquire_next_lease(
            targets=targets, config=cfg, estimated_tokens=100
        )
        assert third_headroom is not None and third_headroom.account.id == "gemini-p5"

        with pytest.raises(ValueError, match="routing_strategy"):
            await ledger.acquire_next_lease(
                targets=targets, config=cfg, estimated_tokens=100, routing_strategy="random"
            )
    finally:
        ledger.close()


async def test_cost_usd_tracking_and_max_usd_budget_enforcement() -> None:
    cfg = _make_config(_make_gemini_accounts(1))
    ledger = QuotaLedger(sqlite_path=":memory:")
    try:
        lease = await ledger.acquire_next_lease(
            targets=[("gemini", "models/gemini-3.5-flash-lite")],
            config=cfg,
            estimated_tokens=100,
        )
        assert lease is not None
        await ledger.commit_success(lease, actual_tokens=120, cost_usd=0.0125)
        cost_row = ledger._executor.submit(
            lambda: ledger._conn.execute(
                "SELECT cost_usd FROM daily_usage WHERE quota_group = 'gemini-proj-0'"
            ).fetchone()
        ).result()
        assert abs(float(cost_row[0]) - 0.0125) < 1e-9

        with pytest.raises(ValueError, match="max_usd_budget"):
            await ledger.create_api_token(
                name="bad-budget",
                role="inference",
                lifetime_kind="short",
                ttl_seconds=300,
                max_usd_budget=-0.5,
            )

        tok = await ledger.create_api_token(
            name="usd-capped",
            role="inference",
            lifetime_kind="short",
            ttl_seconds=300,
            max_usd_budget=0.05,
        )
        assert tok["max_usd_budget"] == 0.05
        assert tok["cost_usd_used_total"] == 0.0
        assert tok["cost_usd_reserved_total"] == 0.0
        assert tok["_auth_record"]["max_usd_budget"] == 0.05

        # Standard ClientPrincipal without max_usd_budget attribute still enforces DB column.
        principal = ClientPrincipal(key_id=tok["token_id"], role="inference")
        ok1, info1 = await ledger.check_and_reserve_client_token(principal=principal, estimated_tokens=10)
        assert ok1 is True and info1 is not None

        await ledger.record_client_token_usage(
            token_id=tok["token_id"],
            total_tokens=0,
            cost_usd=0.05,
        )
        rows = {r["token_id"]: r for r in await ledger.list_api_tokens()}
        assert abs(rows[tok["token_id"]]["cost_usd_used_total"] - 0.05) < 1e-9

        ok2, err2 = await ledger.check_and_reserve_client_token(principal=principal, estimated_tokens=10)
        assert ok2 is False
        assert err2 is not None
        assert err2["code"] == "budget_exhausted"
        assert err2["status"] == 429

        # Principal carrying max_usd_budget attribute directly also enforces when DB column is NULL.
        tok_no_db_cap = await ledger.create_api_token(
            name="usd-principal-cap",
            role="inference",
            lifetime_kind="short",
            ttl_seconds=300,
        )
        await ledger.record_client_token_usage(
            token_id=tok_no_db_cap["token_id"],
            total_tokens=50,
            cost_usd=0.02,
        )
        principal_with_attr = SimpleNamespace(
            key_id=tok_no_db_cap["token_id"],
            role="inference",
            rpm_limit=None,
            rpd_limit=None,
            max_tokens_budget=None,
            max_usd_budget=0.02,
        )
        ok3, err3 = await ledger.check_and_reserve_client_token(
            principal=principal_with_attr, estimated_tokens=10
        )
        assert ok3 is False
        assert err3 is not None and err3["code"] == "budget_exhausted"
    finally:
        ledger.close()


async def test_admin_audit_log_chain_scrubbing_and_tamper_detection() -> None:
    hmac_key = b"test-audit-hmac-key"
    ledger = QuotaLedger(sqlite_path=":memory:")
    try:
        e1 = await ledger.record_admin_audit(
            actor="admin-1",
            action="token.create",
            target="tok_abc",
            detail={"api_key": "sk-secret-value-123456", "note": "AIzaSecretLeak99999"},
            known_secrets=("custom-super-secret",),
            hmac_key=hmac_key,
        )
        e2 = await ledger.record_admin_audit(
            actor="admin-1",
            action="slot.disable",
            target="gemini-0",
            detail={"enabled": False, "raw": "custom-super-secret"},
            known_secrets=("custom-super-secret",),
            hmac_key=hmac_key,
        )
        assert e1["prev_hash"] == quota_ledger_mod.GENESIS_HASH
        assert e2["prev_hash"] == e1["entry_hash"]
        assert "sk-secret-value-123456" not in e1["detail_json"]
        assert "AIzaSecretLeak99999" not in e1["detail_json"]
        assert "custom-super-secret" not in e2["detail_json"]

        listed = await ledger.list_admin_audit(limit=10)
        assert [row["id"] for row in listed] == [e2["id"], e1["id"]]

        verified = await ledger.verify_admin_audit_chain(hmac_key=hmac_key)
        assert verified == {"valid": True, "checked": 2, "failing_index": None}

        wrong_key = await ledger.verify_admin_audit_chain(hmac_key=b"wrong-key")
        assert wrong_key["valid"] is False
        assert wrong_key["failing_index"] == 0

        # Tamper with second entry directly in SQLite and verify detection at index 1.
        ledger._executor.submit(
            lambda: ledger._conn.execute(
                "UPDATE admin_audit_log SET target = 'gemini-tampered' WHERE id = ?",
                (e2["id"],),
            )
        ).result()
        tampered = await ledger.verify_admin_audit_chain(hmac_key=hmac_key)
        assert tampered == {"valid": False, "checked": 2, "failing_index": 1}
    finally:
        ledger.close()


async def test_batch_jobs_crud_and_snapshot_failure_reason() -> None:
    ledger = QuotaLedger(sqlite_path=":memory:")
    try:
        assert await ledger.get_batch_job("batch_missing") is None
        assert (
            await ledger.update_batch_job("batch_missing", status="failed", error_text="nope")
        ) is None

        created = await ledger.create_batch_job(
            batch_id="batch_001",
            endpoint="/v1/chat/completions",
            model="models/gemini-3.5-flash-lite",
            requests=[{"custom_id": "r1"}, {"custom_id": "r2"}],
            created_by="tok_admin01",
        )
        assert created["status"] == "queued"
        assert created["total_requests"] == 2
        assert created["completed_requests"] == 0
        assert created["failed_requests"] == 0
        assert created["completed_at"] is None

        updated = await ledger.update_batch_job(
            "batch_001",
            status="completed",
            results=[{"custom_id": "r1", "status": 200}, {"custom_id": "r2", "status": 500}],
            completed_requests=1,
            failed_requests=1,
            error_text="1 failed",
            completed=True,
        )
        assert updated is not None
        assert updated["status"] == "completed"
        assert updated["completed_requests"] == 1
        assert updated["failed_requests"] == 1
        assert updated["error_text"] == "1 failed"
        assert updated["completed_at"] is not None
        assert len(updated["results"]) == 2

        fetched = await ledger.get_batch_job("batch_001")
        assert fetched is not None and fetched["batch_id"] == "batch_001"
        listed = await ledger.list_batch_jobs(limit=10)
        assert [item["batch_id"] for item in listed] == ["batch_001"]

        # Verify snapshot exposes last_status_code and last_failure_reason for degraded 403/404 buckets.
        cfg = _make_config(_make_gemini_accounts(1))
        lease_403 = await ledger.acquire_next_lease(
            targets=[("gemini", "models/gemini-3.5-flash-lite")],
            config=cfg,
            estimated_tokens=50,
        )
        assert lease_403 is not None
        await ledger.mark_failure(
            lease_403,
            status_code=403,
            error_text="Please accept the community license model agreement.",
        )
        lease_404 = await ledger.acquire_next_lease(
            targets=[("gemini", "models/gemini-4-hydrogen")],
            config=cfg,
            estimated_tokens=50,
        )
        assert lease_404 is not None
        await ledger.mark_failure(
            lease_404,
            status_code=404,
            error_text="This model is no longer available to new users.",
        )

        snap = await ledger.snapshot(cfg)
        m403 = snap["accounts"][0]["models"]["models/gemini-3.5-flash-lite"]
        assert m403["last_status_code"] == 403
        assert m403["last_failure_reason"] == "model_access_403"
        m404 = snap["accounts"][0]["models"]["models/gemini-4-hydrogen"]
        assert m404["last_status_code"] == 404
        assert m404["last_failure_reason"] == "model_unavailable_404"
    finally:
        ledger.close()
