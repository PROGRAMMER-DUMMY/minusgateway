"""Regression tests for unlimited-token request counting, token policy persistence, and SSE usage chunks."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from minusgateway.app import create_app
from minusgateway.db_schema import SCHEMA_VERSION, migrate_and_create_schema_sync
from minusgateway.mcp_proxy import McpServerSpec
from minusgateway.models import (
    AccountSlot,
    GatewayConfig,
    LangfuseSettings,
    ModelQuotaSpec,
    ServerSettings,
)
from minusgateway.pricing import ModelPriceSpec
from minusgateway.providers.registry import BUILTIN_PROVIDER_SPECS
from minusgateway.quota_ledger import QuotaLedger
from minusgateway.security import ClientPrincipal
from minusgateway.sse import SSEDoneSplitter


class _ChunkedAsyncStream(httpx.AsyncByteStream):
    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = chunks

    async def __aiter__(self):
        for chunk in self._chunks:
            yield chunk

    async def aclose(self) -> None:
        return None


def _build_test_config(
    tmp_path: Path,
    *,
    client_keys: tuple[str, ...] = ("static-admin-key-123",),
    admin_keys: tuple[str, ...] = ("admin-master-key-123",),
    model_pricing: dict[str, ModelPriceSpec] | None = None,
    mcp_servers: dict[str, McpServerSpec] | None = None,
) -> GatewayConfig:
    spec = BUILTIN_PROVIDER_SPECS["nvidia"]
    return GatewayConfig(
        server=ServerSettings(
            host="127.0.0.1",
            port=8000,
            sqlite_path=str(tmp_path / "ledger.db"),
            request_timeout_seconds=10.0,
            stream_total_timeout_seconds=10.0,
            max_failover_attempts=2,
            catalog_ttl_seconds=300.0,
            metrics_enabled=False,
        ),
        accounts=(
            AccountSlot(
                id="nvidia-0",
                provider="nvidia",
                base_url="https://integrate.api.nvidia.com/v1",
                api_key="nvapi-test-key",
                quota_group="nvidia-0",
                priority=1,
                source_var="NVIDIA_API_KEY",
            ),
        ),
        client_keys=client_keys,
        admin_keys=admin_keys,
        langfuse=LangfuseSettings(enabled=False),
        model_limits={"nvidia/test-model": ModelQuotaSpec(rpm=100, tpm=500000, rpd=1000)},
        provider_defaults={"nvidia": ModelQuotaSpec(rpm=100, tpm=500000, rpd=1000)},
        providers={"nvidia": spec},
        model_pricing=model_pricing or {},
        mcp_servers=mcp_servers or {},
    )


async def test_unlimited_dynamic_token_counts_and_rolls_back_requests(tmp_path: Path) -> None:
    ledger = QuotaLedger(sqlite_path=str(tmp_path / "quota.db"))
    try:
        created = await ledger.create_api_token(
            name="unlimited-bench",
            role="inference",
            lifetime_kind="long",
            ttl_seconds=None,
        )
        token_id = created["token_id"]
        principal = ClientPrincipal(key_id=token_id, role="inference")

        ok, info = await ledger.check_and_reserve_client_token(
            principal=principal,
            estimated_tokens=50,
        )
        assert ok is True
        assert info is not None
        assert info["reservation_id"] is None
        assert info["reserved_tokens"] == 0

        await ledger.record_client_token_usage(token_id=token_id, total_tokens=42)
        listed = await ledger.list_api_tokens()
        assert listed[0]["requests_used_total"] == 1
        assert listed[0]["tokens_used_total"] == 42

        ok2, info2 = await ledger.check_and_reserve_client_token(
            principal=principal,
            estimated_tokens=10,
        )
        assert ok2 is True
        assert info2 is not None
        await ledger.rollback_client_token_reservation(
            token_id=token_id,
            pt_date=info2["pt_date"],
            reservation_id=info2["reservation_id"],
            rollback_request_count=True,
        )

        listed_after = await ledger.list_api_tokens()
        assert listed_after[0]["requests_used_total"] == 1

        conn = sqlite3.connect(str(tmp_path / "quota.db"))
        try:
            daily_reqs = conn.execute(
                "SELECT SUM(requests) FROM client_token_usage WHERE token_id = ?",
                (token_id,),
            ).fetchone()[0]
            gcra_count = conn.execute(
                "SELECT COUNT(*) FROM client_token_gcra WHERE token_id = ?",
                (token_id,),
            ).fetchone()[0]
            res_count = conn.execute(
                "SELECT COUNT(*) FROM client_token_reservations WHERE token_id = ?",
                (token_id,),
            ).fetchone()[0]
            assert daily_reqs == 1
            assert gcra_count == 0
            assert res_count == 0
        finally:
            conn.close()
    finally:
        ledger.close()


def test_schema_v5_migrates_to_v6_with_mcp_and_dlp_columns(tmp_path: Path) -> None:
    db_path = tmp_path / "v5.db"
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("PRAGMA user_version = 5")
        conn.execute(
            """
            CREATE TABLE api_tokens (
                token_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                role TEXT NOT NULL,
                lifetime_kind TEXT NOT NULL,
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
                max_usd_budget REAL,
                cost_usd_used_total REAL NOT NULL DEFAULT 0.0,
                cost_usd_reserved_total REAL NOT NULL DEFAULT 0.0,
                tokens_used_total INTEGER NOT NULL DEFAULT 0,
                tokens_reserved_total INTEGER NOT NULL DEFAULT 0,
                requests_used_total INTEGER NOT NULL DEFAULT 0,
                metadata_json TEXT
            ) STRICT
            """
        )
        migrate_and_create_schema_sync(conn)
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        cols = {row[1] for row in conn.execute("PRAGMA table_info(api_tokens)").fetchall()}
        assert version == SCHEMA_VERSION == 7
        assert "allowed_mcp_tools_json" in cols
        assert "dlp_enabled" in cols
    finally:
        conn.close()


def test_tokens_api_persists_mcp_tools_and_dlp_across_reload(tmp_path: Path) -> None:
    seen_chat_bodies: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/models":
            return httpx.Response(200, json={"data": [{"id": "nvidia/test-model"}]})
        if request.url.path == "/v1/chat/completions":
            seen_chat_bodies.append(json.loads(request.content.decode("utf-8")))
            return httpx.Response(
                200,
                json={
                    "id": "chatcmpl-1",
                    "object": "chat.completion",
                    "created": 1700000000,
                    "model": "nvidia/test-model",
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 5, "completion_tokens": 1, "total_tokens": 6},
                },
            )
        if request.url.host == "mcp.example.test":
            req_body = json.loads(request.content.decode("utf-8"))
            if req_body.get("method") == "tools/list":
                return httpx.Response(
                    200,
                    json={
                        "jsonrpc": "2.0",
                        "id": req_body.get("id"),
                        "result": {
                            "tools": [
                                {"name": "search_docs"},
                                {"name": "delete_all"},
                            ]
                        },
                    },
                )
        return httpx.Response(404, json={"error": {"message": "not found"}})

    cfg = _build_test_config(
        tmp_path,
        mcp_servers={
            "docs": McpServerSpec(
                slug="docs",
                url="https://mcp.example.test/rpc",
                allowed_tools=("search_docs", "delete_all"),
            )
        },
    )
    app = create_app(config=cfg, transport=httpx.MockTransport(handler))
    with TestClient(app) as client:
        bad_dlp = client.post(
            "/v1/tokens",
            headers={"Authorization": "Bearer admin-master-key-123"},
            json={"name": "bad", "role": "inference", "dlp_enabled": "yes"},
        )
        assert bad_dlp.status_code == 422

        created = client.post(
            "/v1/tokens",
            headers={"Authorization": "Bearer admin-master-key-123"},
            json={
                "name": "mcp-dlp-client",
                "role": "inference",
                "lifetime": "long",
                "ttl_seconds": None,
                "allowed_mcp_tools": ["search_docs"],
                "dlp_enabled": True,
            },
        )
        assert created.status_code == 201
        body = created.json()
        token_plaintext = body["token"]
        assert body["allowed_mcp_tools"] == ["search_docs"]
        assert body["dlp_enabled"] is True

        listed = client.get(
            "/v1/tokens",
            headers={"Authorization": "Bearer admin-master-key-123"},
        )
        assert listed.status_code == 200
        row = listed.json()["data"][0]
        assert row["allowed_mcp_tools"] == ["search_docs"]
        assert row["dlp_enabled"] is True

    # Simulate process restart loading token state strictly from SQLite.
    app2 = create_app(config=cfg, transport=httpx.MockTransport(handler))
    with TestClient(app2) as client2:
        chat_resp = client2.post(
            "/v1/chat/completions",
            headers={"Authorization": f"Bearer {token_plaintext}"},
            json={
                "model": "nvidia/test-model",
                "messages": [{"role": "user", "content": "Email me at alice@example.com"}],
            },
        )
        assert chat_resp.status_code == 200
        assert "alice@example.com" not in seen_chat_bodies[-1]["messages"][0]["content"]
        assert "[REDACTED_EMAIL]" in seen_chat_bodies[-1]["messages"][0]["content"]

        mcp_list = client2.post(
            "/v1/mcp/docs",
            headers={"Authorization": f"Bearer {token_plaintext}"},
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        )
        assert mcp_list.status_code == 200
        tools = [t["name"] for t in mcp_list.json()["result"]["tools"]]
        assert tools == ["search_docs"]

        mcp_denied = client2.post(
            "/v1/mcp/docs",
            headers={"Authorization": f"Bearer {token_plaintext}"},
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "delete_all", "arguments": {}},
            },
        )
        assert mcp_denied.status_code == 403


def test_sse_done_splitter_edge_cases() -> None:
    splitter = SSEDoneSplitter()
    b1, d1, a1 = splitter.feed(b'data: {"content":"data: [DONE]"}\n\ndata: [DO')
    assert b1 == b'data: {"content":"data: [DONE]"}\n\n'
    assert d1 is False
    assert a1 == b""

    b2, d2, a2 = splitter.feed(b"NE]\n\n")
    assert b2 == b""
    assert d2 is True
    assert a2 == b"data: [DONE]\n\n"

    splitter_eof = SSEDoneSplitter()
    assert splitter_eof.feed(b"data: [DO") == (b"", False, b"")
    assert splitter_eof.flush_eof() == (b"data: [DO", False, b"")


def _parse_sse_data_events(raw_text: str) -> list[str]:
    events: list[str] = []
    for line in raw_text.splitlines():
        if line.startswith("data: "):
            events.append(line[6:].strip())
    return events


@pytest.mark.parametrize(
    ("chunks", "expected_prompt", "expected_comp", "expected_cached", "expected_cost"),
    [
        (
            [
                b'data: {"id":"cmpl-s1","created":1700000010,"model":"nvidia/test-model","choices":[{"delta":{"content":"hi"}}]}\n\n',
                b'data: {"id":"cmpl-s1","created":1700000010,"model":"nvidia/test-model","choices":[{"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":1000,"completion_tokens":200,"total_tokens":1200,"prompt_tokens_details":{"cached_tokens":400}}}\n\ndata: [DO',
                b"NE]\n\n",
            ],
            1000,
            200,
            400,
            0.00144,
        ),
        (
            [
                b'data: {"id":"cmpl-s2","created":1700000020,"model":"nvidia/test-model","choices":[{"delta":{"content":"ok"}}],"usage":{"prompt_tokens":100,"completion_tokens":20,"total_tokens":120}}',
            ],
            100,
            20,
            0,
            0.00018,
        ),
    ],
)
def test_streaming_final_usage_chunk_includes_cached_tokens_and_cost(
    tmp_path: Path,
    chunks: list[bytes],
    expected_prompt: int,
    expected_comp: int,
    expected_cached: int,
    expected_cost: float,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/models":
            return httpx.Response(200, json={"data": [{"id": "nvidia/test-model"}]})
        if request.url.path == "/v1/chat/completions":
            return httpx.Response(
                200,
                headers={"content-type": "text/event-stream"},
                stream=_ChunkedAsyncStream(chunks),
            )
        return httpx.Response(404)

    cfg = _build_test_config(
        tmp_path,
        model_pricing={
            "nvidia/test-model": ModelPriceSpec(
                input_per_1m=1.0,
                output_per_1m=4.0,
                cached_input_per_1m=0.1,
            )
        },
    )
    app = create_app(config=cfg, transport=httpx.MockTransport(handler))
    with TestClient(app) as client:
        resp = client.post(
            "/v1/chat/completions",
            headers={"Authorization": "Bearer static-admin-key-123"},
            json={
                "model": "nvidia/test-model",
                "messages": [{"role": "user", "content": "hi"}],
                "stream": True,
            },
        )
        assert resp.status_code == 200
        events = _parse_sse_data_events(resp.text)
        json_events = [json.loads(e) for e in events if e != "[DONE]"]
        assert json_events[-1]["choices"] == []
        usage = json_events[-1]["usage"]
        assert usage["prompt_tokens"] == expected_prompt
        assert usage["completion_tokens"] == expected_comp
        assert usage["total_tokens"] == expected_prompt + expected_comp
        assert usage["prompt_tokens_details"]["cached_tokens"] == expected_cached
        assert usage["cost"] == pytest.approx(expected_cost)
