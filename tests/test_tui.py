"""Tests for the hybrid Textual TUI dashboard, offline SQLite RO reader, and CLI flags."""

from __future__ import annotations

import ast
import asyncio
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from rich.cells import cell_len
from textual.filter import Monochrome, NoColor
from textual.widgets import DataTable, Sparkline, Static
from typer.testing import CliRunner

from minusgateway.cli import app
from minusgateway.config import load_config
from minusgateway.events import GatewayEventBus
from minusgateway.models import GatewayConfig
from minusgateway.quota_ledger import QuotaLedger
from minusgateway.tui.app import HelpModal, MinusGatewayTuiApp
from minusgateway.tui.client import GatewayTuiClient
from minusgateway.tui.state import (
    AccountSlotRow,
    ModelPoolRow,
    TuiSnapshot,
    event_row_from_dict,
    filter_account_slots,
    filter_events,
    filter_model_pools,
    format_circuit_badge,
    format_compact_number,
    format_connection_badge,
    format_cooldown,
    format_ms,
    format_quota_triplet,
    format_uptime,
    snapshot_from_api,
    snapshot_from_sqlite,
    snapshot_to_json_dict,
    tick_cooldowns,
    truncate_cell_width,
)

runner = CliRunner()


def _write_test_env(tmp_path: Path, sqlite_path: Path) -> Path:
    env_file = tmp_path / ".env"
    sqlite_literal = sqlite_path.as_posix()
    env_file.write_text(
        "\n".join(
            [
                'GATEWAY_API_KEY="mgw-tui-test-secret-0001"',
                f'GATEWAY_SQLITE_PATH="{sqlite_literal}"',
                'LANGFUSE_ENABLED="false"',
                'GEMINI_API_URL="https://gemini.mock/v1beta/openai/"',
                'GEMINI_API_KEYS="AIzaTuiTestKey00001"',
                'NVIDIA_BASE_URL="https://nvidia.mock/v1"',
                'NVIDIA_API_KEY="nvapi-tui-test-key-0001,nvapi-tui-test-key-0002"',
                'OPENCODE_API_KEY="oc_sk_tui_test_key_0001"',
                'CLOUDFLARE_API_KEY="cfut_tui_test_secret_0001"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    return env_file


def _load_tui_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[GatewayConfig, Path, Path]:
    monkeypatch.delenv("CLOUDFLARE_ACCOUNT_ID", raising=False)
    monkeypatch.delenv("CLOUDFLARE_BASE_URL", raising=False)
    sqlite_path = tmp_path / "tui_ledger.db"
    env_file = _write_test_env(tmp_path, sqlite_path)
    cfg = load_config(config_path="gateway.yaml", env_path=env_file, process_env={})
    return cfg, sqlite_path, env_file


async def _seed_real_sqlite(cfg: GatewayConfig, sqlite_path: Path) -> None:
    bus = GatewayEventBus()
    ledger = QuotaLedger(str(sqlite_path), event_bus=bus)
    try:
        lease = await ledger.acquire_next_lease(
            targets=[("gemini", "models/gemini-2.5-flash")],
            config=cfg,
            estimated_tokens=64,
        )
        assert lease is not None
        await ledger.commit_success(lease, actual_tokens=120, ttft_ms=145.0)

        nv_lease = await ledger.acquire_next_lease(
            targets=[("nvidia", "nvidia/nemotron-3-nano-30b-a3b")],
            config=cfg,
            estimated_tokens=48,
        )
        assert nv_lease is not None
        await ledger.commit_success(nv_lease, actual_tokens=80, ttft_ms=210.0)
    finally:
        ledger.close()


def _sample_health_and_quotas(
    *,
    rpm_used: int = 2,
    rpm_remaining: int = 3,
    cooldown: float = 0.0,
    circuit_state: str = "CLOSED",
    requests_total: int = 5,
) -> tuple[dict[str, Any], dict[str, Any]]:
    health: dict[str, Any] = {
        "status": "ok",
        "version": "0.1.0",
        "providers": {"gemini": 1, "nvidia": 2},
        "degraded_providers": [
            {
                "provider": "cloudflare",
                "reason": "Missing required CLOUDFLARE_ACCOUNT_ID",
                "missing_vars": ["CLOUDFLARE_ACCOUNT_ID"],
                "source_var": "CLOUDFLARE_API_KEY",
            }
        ],
        "catalog_model_count": 42,
        "uptime_seconds": 3665.0,
        "requests_total": requests_total,
        "failovers_total": 1,
        "active_requests": 1,
        "langfuse_enabled": False,
    }
    quotas: dict[str, Any] = {
        "pt_date": "2026-11-28",
        "account_count": 3,
        "uptime_seconds": 3665.0,
        "requests_total": requests_total,
        "failovers_total": 1,
        "degraded_providers": health["degraded_providers"],
        "pooled_models": {
            "models/gemini-2.5-flash": {
                "rpm_limit": 5,
                "rpm_remaining": rpm_remaining,
                "tpm_limit": 250000,
                "tpm_remaining": 248000,
                "rpd_limit": 20,
                "rpd_remaining": 18,
            },
            "nvidia/nemotron-3-nano-30b-a3b": {
                "rpm_limit": 80,
                "rpm_remaining": 79,
                "tpm_limit": 200000,
                "tpm_remaining": 199500,
                "rpd_limit": 2000,
                "rpd_remaining": 1999,
            },
            "opencode/idle-only": {
                "rpm_limit": 60,
                "rpm_remaining": 60,
                "tpm_limit": 200000,
                "tpm_remaining": 200000,
                "rpd_limit": 1000,
                "rpd_remaining": 1000,
            },
        },
        "accounts": [
            {
                "id": "gemini-10",
                "provider": "gemini",
                "quota_group": "gemini-proj-10",
                "masked_key": "****0001",
                "key_fingerprint": "aaaa1111",
                "enabled": True,
                "models": {
                    "models/gemini-2.5-flash": {
                        "rpm_used": rpm_used,
                        "rpm_limit": 5,
                        "rpm_remaining": rpm_remaining,
                        "tpm_used": 2000,
                        "tpm_limit": 250000,
                        "tpm_remaining": 248000,
                        "rpd_used": rpm_used,
                        "rpd_limit": 20,
                        "rpd_remaining": 20 - rpm_used,
                        "daily_tokens_used": 2000,
                        "in_flight": 0,
                        "cooldown_seconds": cooldown,
                        "cooldown_reason": "rate_limit" if cooldown > 0 else None,
                        "circuit_state": circuit_state,
                        "consecutive_failures": 1 if cooldown > 0 else 0,
                    }
                },
            },
            {
                "id": "gemini-2",
                "provider": "gemini",
                "quota_group": "gemini-proj-2",
                "masked_key": "****0002",
                "key_fingerprint": "bbbb2222",
                "enabled": True,
                "models": {
                    "models/gemini-2.5-flash": {
                        "rpm_used": 0,
                        "rpm_limit": 5,
                        "rpm_remaining": 5,
                        "tpm_used": 0,
                        "tpm_limit": 250000,
                        "tpm_remaining": 250000,
                        "rpd_used": 0,
                        "rpd_limit": 20,
                        "rpd_remaining": 20,
                        "daily_tokens_used": 0,
                        "in_flight": 0,
                        "cooldown_seconds": 0.0,
                        "cooldown_reason": None,
                        "circuit_state": "CLOSED",
                        "consecutive_failures": 0,
                    }
                },
            },
            {
                "id": "nvidia-0",
                "provider": "nvidia",
                "quota_group": "nvidia-proj-0",
                "masked_key": "****0001",
                "key_fingerprint": "cccc3333",
                "enabled": True,
                "models": {
                    "nvidia/nemotron-3-nano-30b-a3b": {
                        "rpm_used": 1,
                        "rpm_limit": 40,
                        "rpm_remaining": 39,
                        "tpm_used": 500,
                        "tpm_limit": 100000,
                        "tpm_remaining": 99500,
                        "rpd_used": 1,
                        "rpd_limit": 1000,
                        "rpd_remaining": 999,
                        "daily_tokens_used": 500,
                        "in_flight": 1,
                        "cooldown_seconds": 0.0,
                        "cooldown_reason": None,
                        "circuit_state": "CLOSED",
                        "consecutive_failures": 0,
                    }
                },
            },
            {
                "id": "nvidia-1",
                "provider": "nvidia",
                "quota_group": "nvidia-proj-0",
                "masked_key": "****0002",
                "key_fingerprint": "dddd4444",
                "enabled": True,
                "models": {
                    "nvidia/nemotron-3-nano-30b-a3b": {
                        "rpm_used": 1,
                        "rpm_limit": 40,
                        "rpm_remaining": 39,
                        "tpm_used": 500,
                        "tpm_limit": 100000,
                        "tpm_remaining": 99500,
                        "rpd_used": 1,
                        "rpd_limit": 1000,
                        "rpd_remaining": 999,
                        "daily_tokens_used": 500,
                        "in_flight": 1,
                        "cooldown_seconds": 0.0,
                        "cooldown_reason": None,
                        "circuit_state": "CLOSED",
                        "consecutive_failures": 0,
                    }
                },
            },
            {
                "id": "opencode-0",
                "provider": "opencode",
                "quota_group": "opencode-proj-0",
                "masked_key": "****9999",
                "key_fingerprint": "eeee5555",
                "enabled": True,
                "models": {},
            },
        ],
        "model_latencies": {
            "models/gemini-2.5-flash": {
                "ttft_p50_ms": 112.0,
                "ttft_p95_ms": 220.0,
                "ttft_samples": [98.0, 112.0, 220.0],
                "latency_p50_ms": 480.0,
                "latency_p95_ms": 920.0,
                "latency_samples": [410.0, 480.0, 920.0],
            }
        },
    }
    return health, quotas


def test_tui_sources_have_no_inline_imports_or_forbidden_chars() -> None:
    tui_dir = Path("minusgateway/tui")
    files = sorted(list(tui_dir.rglob("*.py")) + [Path(__file__)])
    for py_file in files:
        content = py_file.read_text(encoding="utf-8")
        assert "\u2014" not in content, f"Em-dash found in {py_file}"
        assert not any(ord(ch) > 0x1F300 for ch in content), f"Emoji/high symbol found in {py_file}"
        tree = ast.parse(content, filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                for child in ast.walk(node):
                    assert not isinstance(child, (ast.Import, ast.ImportFrom)), (
                        f"Inline import in {py_file} inside {node.name}"
                    )


def test_state_formatters_width_badges_and_numbers() -> None:
    wide_text = "models/gemini-\u4e2d\u6587\u6d4b\u8bd5-long-name"
    truncated = truncate_cell_width(wide_text, 16)
    assert cell_len(truncated) <= 16
    assert truncated.endswith("...")
    assert cell_len(truncate_cell_width("abcdef", 2)) <= 2

    assert format_circuit_badge("CLOSED") == "[OK] CLOSED"
    assert format_circuit_badge("HALF_OPEN") == "[~] HALF"
    assert format_circuit_badge("OPEN") == "[X] OPEN"
    assert format_connection_badge("LIVE") == "[*] LIVE"
    assert format_connection_badge("OFFLINE (SQLite RO)") == "[o] OFFLINE"
    assert format_connection_badge("RETRYING") == "[!] RETRYING"

    assert format_compact_number(None) == "n/a"
    assert format_compact_number(1500) == "1.5k"
    assert format_compact_number(250000) == "250k"
    assert format_quota_triplet(None, 5, None) == "n/a"
    assert format_quota_triplet(2, 5, 3) == "2/5 (3)"
    assert format_quota_triplet(1500, 250000, 248500, compact=True) == "1.5k/250k (248k)"

    assert format_cooldown(0.0) == "-"
    assert format_cooldown(75.0, "rate_limit") == "1m15s (rate_limit)"
    assert format_uptime(3665.0) == "1h01m"
    assert format_ms(None) == "n/a"
    assert format_ms(125.4) == "125.4ms"
    assert format_ms(1450.0) == "1450ms"


def test_snapshot_from_api_dedups_groups_sorts_slots_and_filters() -> None:
    health, quotas = _sample_health_and_quotas(cooldown=25.0, circuit_state="OPEN")
    events = [
        {
            "seq_id": 1,
            "ts": 1764300000.0,
            "event_type": "request_completed",
            "provider": "gemini",
            "account_id": "gemini-10",
            "resolved_model": "models/gemini-2.5-flash",
            "status_code": 200,
            "latency_ms": 480.0,
            "reason": "Bearer AIzaLeakedSecret1234567890",
        }
    ]
    snap = snapshot_from_api(
        health,
        quotas,
        events=events,
        base_url="http://127.0.0.1:8000",
        configured_models={"models/gemini-2.5-flash"},
    )
    assert snap.mode == "LIVE"
    assert snap.catalog_model_count == 42
    assert snap.degraded_providers[0].provider == "cloudflare"
    assert "CLOUDFLARE_ACCOUNT_ID" in snap.degraded_providers[0].reason
    assert "AIzaLeakedSecret1234567890" not in snap.events[0].reason

    slot_ids = [s.slot_id for s in snap.account_slots if s.provider == "gemini"]
    assert slot_ids == ["gemini-2", "gemini-10"]

    pools = {p.model: p for p in snap.model_pools}
    # nvidia-0 and nvidia-1 share nvidia-proj-0, so usage must NOT be double counted
    assert pools["nvidia/nemotron-3-nano-30b-a3b"].rpm_used == 1
    assert pools["nvidia/nemotron-3-nano-30b-a3b"].daily_tokens_used == 500
    assert pools["nvidia/nemotron-3-nano-30b-a3b"].in_flight == 1

    active_pools = filter_model_pools(snap, show_all=False)
    assert any(p.model == "models/gemini-2.5-flash" for p in active_pools)
    assert any(p.model == "nvidia/nemotron-3-nano-30b-a3b" for p in active_pools)
    assert len(filter_model_pools(snap, show_all=True)) == 3

    narrowed_slots = filter_account_slots(snap, show_all=False, selected_model="nvidia/nemotron-3-nano-30b-a3b")
    assert all(s.slot_id for s in narrowed_slots)
    assert len(filter_events(snap.events, query="gemini")) == 1

    ticked = tick_cooldowns(snap, 5.0)
    gemini10 = next(s for s in ticked.account_slots if s.slot_id == "gemini-10")
    assert gemini10.cooldown_seconds == 20.0
    as_json = snapshot_to_json_dict(ticked)
    assert json.dumps(as_json)


async def test_snapshot_from_sqlite_reads_real_wal_ro_and_handles_missing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg, sqlite_path, _ = _load_tui_config(tmp_path, monkeypatch)

    missing_snap = snapshot_from_sqlite(str(sqlite_path), cfg)
    assert missing_snap.mode == "OFFLINE (SQLite RO)"
    assert "SQLite file not found" in (missing_snap.error_message or "")

    await _seed_real_sqlite(cfg, sqlite_path)
    snap = snapshot_from_sqlite(str(sqlite_path), cfg, base_url="http://127.0.0.1:8000")
    assert snap.mode == "OFFLINE (SQLite RO)"
    assert snap.error_message is None
    assert any(d.provider == "cloudflare" for d in snap.degraded_providers)

    pools = {row.model: row for row in snap.model_pools}
    flash = pools["models/gemini-2.5-flash"]
    assert flash.rpm_used is None
    assert flash.rpm_remaining is None
    assert flash.tpm_used is None
    assert flash.in_flight is None
    assert flash.rpd_used == 1
    assert flash.daily_tokens_used == 120
    assert flash.rpd_limit > 0


async def test_tui_client_live_sse_and_sqlite_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg, sqlite_path, _ = _load_tui_config(tmp_path, monkeypatch)
    await _seed_real_sqlite(cfg, sqlite_path)
    health, quotas = _sample_health_and_quotas()
    seen_last_ids: list[str | None] = []
    seen_auth: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_auth.append(request.headers.get("authorization"))
        if request.url.path == "/health":
            return httpx.Response(200, json=health)
        if request.url.path == "/v1/quotas":
            return httpx.Response(200, json=quotas)
        if request.url.path == "/v1/events":
            seen_last_ids.append(request.headers.get("last-event-id"))
            sse_body = (
                'id: 7\nevent: lease_acquired\ndata: {"seq_id": 7, "ts": 1764300100.0, '
                '"event_type": "lease_acquired", "provider": "gemini", '
                '"account_id": "gemini-2", "resolved_model": "models/gemini-2.5-flash"}\n\n'
                'id: 8\nevent: request_completed\ndata: {"seq_id": 8, "ts": 1764300101.0, '
                '"event_type": "request_completed", "provider": "nvidia", '
                '"account_id": "nvidia-0", "resolved_model": "nvidia/nemotron-3-nano-30b-a3b", '
                '"status_code": 200, "latency_ms": 345.0}\n\n'
            )
            return httpx.Response(200, content=sse_body.encode("utf-8"), headers={"content-type": "text/event-stream"})
        return httpx.Response(404)

    async with GatewayTuiClient(
        "http://gateway.local",
        api_key="mgw-secret-client",
        sqlite_path=sqlite_path,
        config=cfg,
        transport=httpx.MockTransport(handler),
    ) as client:
        snap = await client.fetch_snapshot()
        assert snap.mode == "LIVE"
        assert all(hdr == "Bearer mgw-secret-client" for hdr in seen_auth)
        events = await client.fetch_recent_events(tail=10)
        assert [ev["seq_id"] for ev in events] == [7, 8]
        assert client.last_event_id == 8

        events_again = await client.fetch_recent_events(tail=10)
        assert len(events_again) == 2
        assert seen_last_ids == [None, "8"]

        next_batch = [
            item
            async for item in client.stream_events(last_event_id=client.last_event_id, follow=False)
        ]
        assert len(next_batch) == 2
        assert seen_last_ids[-1] == "8"

    def down_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("Connection refused for mgw-secret-client", request=request)

    async with GatewayTuiClient(
        "http://gateway.local",
        api_key="mgw-secret-client",
        sqlite_path=sqlite_path,
        config=cfg,
        transport=httpx.MockTransport(down_handler),
    ) as offline_client:
        fallback = await offline_client.fetch_snapshot()
        assert fallback.mode == "OFFLINE (SQLite RO)"
        assert "mgw-secret-client" not in (fallback.error_message or "")


async def test_tui_app_pilot_wide_diffing_cursor_pause_filter_help(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg, sqlite_path, _ = _load_tui_config(tmp_path, monkeypatch)
    poll_count = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal poll_count
        if request.url.path == "/health":
            health, _ = _sample_health_and_quotas(requests_total=5 + poll_count)
            return httpx.Response(200, json=health)
        if request.url.path == "/v1/quotas":
            poll_count += 1
            _, quotas = _sample_health_and_quotas(
                rpm_used=min(4, poll_count),
                rpm_remaining=max(1, 5 - poll_count),
                cooldown=30.0 if poll_count >= 2 else 0.0,
                circuit_state="OPEN" if poll_count >= 2 else "CLOSED",
                requests_total=5 + poll_count,
            )
            return httpx.Response(200, json=quotas)
        if request.url.path == "/v1/events":
            sse_body = (
                'id: 1\nevent: request_completed\ndata: {"seq_id": 1, "ts": 1764300100.0, '
                '"event_type": "request_completed", "provider": "gemini", '
                '"account_id": "gemini-2", "resolved_model": "models/gemini-2.5-flash", '
                '"status_code": 200, "latency_ms": 250.0}\n\n'
            )
            return httpx.Response(200, content=sse_body.encode("utf-8"), headers={"content-type": "text/event-stream"})
        return httpx.Response(404)

    client = GatewayTuiClient(
        "http://gateway.local",
        api_key="mgw-secret-client",
        sqlite_path=sqlite_path,
        config=cfg,
        transport=httpx.MockTransport(handler),
    )
    tui_app = MinusGatewayTuiApp(client, refresh_interval=60.0, enable_sse=False)

    async with tui_app.run_test(size=(120, 36)) as pilot:
        await pilot.pause(0.15)
        assert not tui_app.is_compact
        assert not tui_app.is_too_small

        status_text = str(tui_app.query_one("#status-bar", Static).content)
        assert "[*] LIVE" in status_text
        degraded_banner = tui_app.query_one("#degraded-banner", Static)
        assert not degraded_banner.has_class("hidden")
        assert "cloudflare" in str(degraded_banner.content)

        pools_table = tui_app.query_one("#pools-table", DataTable)
        assert pools_table.row_count >= 2
        ttft_spark = tui_app.query_one("#ttft-sparkline", Sparkline)
        lat_spark = tui_app.query_one("#latency-sparkline", Sparkline)
        assert list(ttft_spark.data) == [98.0, 112.0, 220.0]
        assert list(lat_spark.data) == [410.0, 480.0, 920.0]

        await pilot.press("j")
        await pilot.pause(0.05)
        selected_before = list(pools_table.rows.keys())[pools_table.cursor_row].value

        # Inject two events cleanly without network loop and test deduplication + pause/resume
        ev1 = event_row_from_dict(
            {
                "seq_id": 10,
                "ts": 1764300100.0,
                "event_type": "request_completed",
                "provider": "gemini",
                "account_id": "gemini-2",
                "resolved_model": "models/gemini-2.5-flash",
                "status_code": 200,
                "latency_ms": 210.0,
            }
        )
        assert tui_app._append_event(tui_app._event_buffer, ev1) is True
        assert tui_app._append_event(tui_app._event_buffer, ev1) is False
        tui_app._sync_events_table()
        assert tui_app.query_one("#events-table", DataTable).row_count == 1

        # Trigger second refresh and ensure cursor stays on selected_before without clear
        await pilot.press("r")
        await pilot.pause(0.15)
        selected_after = list(pools_table.rows.keys())[pools_table.cursor_row].value
        assert selected_after == selected_before

        # Toggle Pause events, buffer event 11, then resume
        await pilot.press("p")
        await pilot.pause(0.05)
        assert tui_app.events_paused is True
        ev2 = event_row_from_dict(
            {
                "seq_id": 11,
                "ts": 1764300105.0,
                "event_type": "cooldown_set",
                "provider": "gemini",
                "account_id": "gemini-10",
                "resolved_model": "models/gemini-2.5-flash",
                "cooldown_seconds": 30.0,
            }
        )
        assert tui_app._append_event(tui_app._pending_paused_events, ev2) is True
        await pilot.press("p")
        await pilot.pause(0.05)
        assert tui_app.events_paused is False
        assert tui_app.query_one("#events-table", DataTable).row_count == 2

        # All/Active toggle
        count_active = pools_table.row_count
        await pilot.press("a")
        await pilot.pause(0.05)
        assert tui_app.show_all is True
        assert pools_table.row_count >= count_active

        # Filter bar
        await pilot.press("slash")
        await pilot.pause(0.05)
        assert not tui_app.query_one("#filter-bar").has_class("hidden")
        await pilot.press("n", "v", "i", "d", "i", "a")
        await pilot.pause(0.05)
        assert pools_table.row_count == 1
        await pilot.press("escape")
        await pilot.pause(0.05)
        assert tui_app.filter_query == ""

        # Help modal
        await pilot.press("question_mark")
        await pilot.pause(0.05)
        assert isinstance(tui_app.screen, HelpModal)
        await pilot.press("escape")
        await pilot.pause(0.05)
        assert not isinstance(tui_app.screen, HelpModal)

        await pilot.press("q")
        await pilot.pause(0.05)

    assert client.http_client.is_closed


async def test_tui_app_compact_80x24_resize_guard_offline_and_no_color(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg, sqlite_path, _ = _load_tui_config(tmp_path, monkeypatch)
    await _seed_real_sqlite(cfg, sqlite_path)
    monkeypatch.setenv("NO_COLOR", "1")

    client = GatewayTuiClient(
        "http://127.0.0.1:9",
        sqlite_path=sqlite_path,
        config=cfg,
        force_offline=True,
    )
    tui_app = MinusGatewayTuiApp(
        client,
        refresh_interval=60.0,
        initial_offline=True,
        enable_sse=False,
    )
    assert tui_app.no_color is True
    assert any(isinstance(flt, (NoColor, Monochrome)) for flt in tui_app._filters)

    async with tui_app.run_test(size=(80, 24)) as pilot:
        await pilot.pause(0.15)
        assert tui_app.is_compact is True
        assert tui_app.is_too_small is False
        assert not tui_app.query_one("#tab-bar").has_class("hidden")
        assert "[o] OFFLINE" in str(tui_app.query_one("#status-bar", Static).content)

        await pilot.press("2")
        await pilot.pause(0.05)
        assert tui_app.active_view == "slots"
        assert tui_app.query_one("#left-pane").has_class("hidden")
        assert not tui_app.query_one("#slots-section").has_class("hidden")
        assert tui_app.query_one("#events-section").has_class("hidden")

        await pilot.press("3")
        await pilot.pause(0.05)
        assert tui_app.active_view == "events"
        assert tui_app.query_one("#slots-section").has_class("hidden")
        assert not tui_app.query_one("#events-section").has_class("hidden")

        await pilot.press("1")
        await pilot.pause(0.05)
        assert tui_app.active_view == "pools"
        assert not tui_app.query_one("#left-pane").has_class("hidden")

        # Below minimum terminal size triggers overlay cleanly without crashing
        await pilot.resize_terminal(60, 16)
        await pilot.pause(0.15)
        assert tui_app.is_too_small is True
        assert not tui_app.query_one("#min-size-overlay").has_class("hidden")
        assert tui_app.query_one("#main-workspace").has_class("hidden")

        await pilot.resize_terminal(96, 28)
        await pilot.pause(0.15)
        assert tui_app.is_too_small is False
        assert tui_app.is_compact is True
        assert not tui_app.query_one("#main-workspace").has_class("hidden")

        await pilot.press("q")


def test_cli_tui_json_plain_and_non_tty_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg, sqlite_path, env_file = _load_tui_config(tmp_path, monkeypatch)
    asyncio.run(_seed_real_sqlite(cfg, sqlite_path))

    res_json = runner.invoke(
        app,
        [
            "tui",
            "--json",
            "--offline",
            "--config-path",
            "gateway.yaml",
            "--env-path",
            str(env_file),
        ],
    )
    assert res_json.exit_code == 0, res_json.output
    assert "\x1b" not in res_json.stdout
    assert "AIzaTuiTestKey00001" not in res_json.stdout
    assert "nvapi-tui-test-key" not in res_json.stdout
    payload = json.loads(res_json.stdout)
    assert payload["mode"] == "OFFLINE (SQLite RO)"
    assert any(d["provider"] == "cloudflare" for d in payload["degraded_providers"])
    flash_pool = next(p for p in payload["model_pools"] if p["model"] == "models/gemini-2.5-flash")
    assert flash_pool["rpm_used"] is None
    assert flash_pool["rpd_used"] == 1
    assert flash_pool["daily_tokens_used"] == 120

    res_plain = runner.invoke(
        app,
        [
            "tui",
            "--plain",
            "--no-color",
            "--offline",
            "--config-path",
            "gateway.yaml",
            "--env-path",
            str(env_file),
        ],
    )
    assert res_plain.exit_code == 0, res_plain.output
    assert "\x1b" not in res_plain.stdout
    assert "[o] OFFLINE" in res_plain.stdout
    assert "Degraded Providers" in res_plain.stdout
    assert "Model Pools" in res_plain.stdout
    assert "Account Slots" in res_plain.stdout
    assert "120" in res_plain.stdout
    assert "n/a" in res_plain.stdout

    # Wide COLUMNS env shows untruncated model IDs in plain mode
    res_plain_wide = runner.invoke(
        app,
        [
            "tui",
            "--plain",
            "--no-color",
            "--offline",
            "--config-path",
            "gateway.yaml",
            "--env-path",
            str(env_file),
        ],
        env={"COLUMNS": "180"},
    )
    assert res_plain_wide.exit_code == 0, res_plain_wide.output
    assert "models/gemini-2.5-flash" in res_plain_wide.stdout

    # Without --plain/--json in non-TTY CliRunner, command exits cleanly via plain fallback
    res_nontty = runner.invoke(
        app,
        [
            "tui",
            "--offline",
            "--no-color",
            "--config-path",
            "gateway.yaml",
            "--env-path",
            str(env_file),
        ],
    )
    assert res_nontty.exit_code == 0, res_nontty.output
    assert "[o] OFFLINE" in res_nontty.stdout


def test_search_reveals_all_matching_idle_models_and_cli_search_flag(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    snap = TuiSnapshot(
        mode="LIVE",
        base_url="http://127.0.0.1:8000",
        model_pools=[
            ModelPoolRow(model="@cf/meta/llama-3.1-8b", providers=["cloudflare"], is_active=False),
            ModelPoolRow(model="@cf/meta/llama-3.3-70b", providers=["cloudflare"], is_active=False),
            ModelPoolRow(model="models/gemini-2.5-flash", providers=["gemini"], is_active=True),
        ],
        account_slots=[
            AccountSlotRow(
                slot_id="cloudflare-0",
                provider="cloudflare",
                quota_group="cf-0",
                model="@cf/meta/llama-3.1-8b",
                masked_key="****0001",
                key_fingerprint="cf1",
                is_active=False,
            ),
            AccountSlotRow(
                slot_id="cloudflare-0",
                provider="cloudflare",
                quota_group="cf-0",
                model="@cf/meta/llama-3.3-70b",
                masked_key="****0001",
                key_fingerprint="cf1",
                is_active=False,
            ),
        ],
    )
    assert len(filter_model_pools(snap, show_all=False, query="llama")) == 2
    assert len(filter_account_slots(snap, show_all=False, query="llama")) == 2

    cfg, sqlite_path, env_file = _load_tui_config(tmp_path, monkeypatch)
    asyncio.run(_seed_real_sqlite(cfg, sqlite_path))

    async def _run_pilot_prefilter() -> None:
        client = GatewayTuiClient("http://127.0.0.1:9", sqlite_path=sqlite_path, config=cfg, force_offline=True)
        tui_app = MinusGatewayTuiApp(
            client,
            refresh_interval=60.0,
            initial_offline=True,
            enable_sse=False,
            initial_filter="gemini",
        )
        async with tui_app.run_test(size=(120, 36)) as pilot:
            await pilot.pause(0.15)
            assert not tui_app.query_one("#filter-bar").has_class("hidden")
            assert "Model Pools [SEARCH]" in str(tui_app.query_one("#pools-title", Static).content)
            assert tui_app.query_one("#pools-table", DataTable).row_count >= 1
            await pilot.press("q")

    asyncio.run(_run_pilot_prefilter())

    search_json = runner.invoke(
        app,
        [
            "tui",
            "--json",
            "--offline",
            "--search",
            "nvidia",
            "--config-path",
            "gateway.yaml",
            "--env-path",
            str(env_file),
        ],
    )
    assert search_json.exit_code == 0, search_json.output
    data = json.loads(search_json.stdout)
    assert data["model_pools"]
    assert all("nvidia" in item["model"] or "nvidia" in item["providers"] for item in data["model_pools"])

    search_plain = runner.invoke(
        app,
        [
            "tui",
            "--plain",
            "--no-color",
            "--offline",
            "--search",
            "nvidia",
            "--config-path",
            "gateway.yaml",
            "--env-path",
            str(env_file),
        ],
        env={"COLUMNS": "180"},
    )
    assert search_plain.exit_code == 0, search_plain.output
    assert "search=nvidia" in search_plain.stdout
    assert "nvidia/nemotron-3-nano-30b-a3b" in search_plain.stdout

