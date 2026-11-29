"""Unit tests for QuotaLedger WAL, GCRA, 3-state circuit breakers, reaper, and token estimation."""

from __future__ import annotations

import base64
import datetime
import json
import sqlite3
import struct
import time
from pathlib import Path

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
            assert int(ro.execute("PRAGMA user_version").fetchone()[0]) == 3
        finally:
            ro.close()
    finally:
        ledger.close()

