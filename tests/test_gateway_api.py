"""End-to-end FastAPI gateway tests for control plane, SSE events, security, and key rotation."""

from __future__ import annotations

import ast
import asyncio
import json
import re
import socket
import threading
import time
from collections.abc import AsyncIterator
from dataclasses import replace
from pathlib import Path
from typing import Any

import httpx
import pytest
from opentelemetry.sdk.trace.export import SimpleSpanProcessor, SpanExportResult
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

import minusgateway.app as app_mod
from minusgateway import __version__
from minusgateway.app import create_app
from minusgateway.catalog import ModelCatalog
from minusgateway.config import load_config
from minusgateway.models import GatewayConfig, LangfuseSettings, ServerSettings
from minusgateway.security import (
    SSRFBlockedError,
    SSRFPinnedTransport,
    SyncSSRFPinnedTransport,
    build_hardened_async_client,
    build_hardened_sync_client,
)
from minusgateway.telemetry import TelemetryRecorder

MOCK_GEMINI_MODELS = [
    {"id": "models/gemini-3.5-flash-lite", "object": "model", "owned_by": "google"},
    {"id": "models/gemini-4-hydrogen", "object": "model", "owned_by": "google"},
    {"id": "models/gemini-2.5-pro", "object": "model", "owned_by": "google"},
    {"id": "models/gemini-embedding-2", "object": "model", "owned_by": "google"},
]

MOCK_NVIDIA_MODELS = [
    {"id": "nvidia/nemotron-3.5-lightning-30b-a3b", "object": "model", "owned_by": "nvidia"},
    {
        "id": "moonshotai/kimi-k3.1-pro",
        "object": "model",
        "owned_by": "moonshotai",
        "context_window": 1048576,
    },
    {"id": "z-ai/glm-5.3-flash", "object": "model", "owned_by": "z-ai"},
]


def _build_test_config(tmp_path: Path, extra_env_lines: list[str] | None = None) -> GatewayConfig:
    lines = [
        'GATEWAY_API_KEY="mgw-test-key"',
        'GATEWAY_SQLITE_PATH=":memory:"',
        'LANGFUSE_ENABLED="false"',
        'GEMINI_API_URL="https://gemini.mock/v1beta/openai/"',
        'GEMINI_API_KEYS="AIzaMock0,AIzaMock1"',
        'NVIDIA_BASE_URL="https://nvidia.mock/v1"',
        'NVIDIA_API_KEY="nvapi-mock-0, nvapi-mock-1"',
    ]
    if extra_env_lines:
        lines.extend(extra_env_lines)
    env_file = tmp_path / ".env"
    env_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return load_config(config_path="gateway.yaml", env_path=env_file, process_env={})


def _mock_models_route(request: httpx.Request) -> httpx.Response | None:
    if request.method == "GET" and str(request.url).endswith("/models"):
        if "gemini.mock" in str(request.url):
            return httpx.Response(200, json={"object": "list", "data": MOCK_GEMINI_MODELS})
        if "nvidia.mock" in str(request.url):
            return httpx.Response(200, json={"object": "list", "data": MOCK_NVIDIA_MODELS})
    return None


def _parse_sse_events(raw_text: str) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    blocks = [block for block in raw_text.replace("\r\n", "\n").split("\n\n") if block.strip()]
    for block in blocks:
        ev_id: str | None = None
        ev_name: str | None = None
        data_lines: list[str] = []
        for line in block.splitlines():
            if line.startswith(":"):
                continue
            if line.startswith("id:"):
                ev_id = line[3:].strip()
            elif line.startswith("event:"):
                ev_name = line[6:].strip()
            elif line.startswith("data:"):
                data_lines.append(line[5:].strip())
        if data_lines:
            events.append(
                {
                    "id": ev_id,
                    "event": ev_name,
                    "data": json.loads("\n".join(data_lines)),
                }
            )
    return events


def _assert_no_inline_imports(source_path: Path) -> None:
    tree = ast.parse(source_path.read_text(encoding="utf-8"), filename=str(source_path))
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            for child in ast.walk(node):
                assert not isinstance(child, (ast.Import, ast.ImportFrom)), (
                    f"Inline import found inside {node.name} in {source_path}"
                )


def test_app_and_auth_have_no_inline_imports_or_em_dashes() -> None:
    for path in (Path("minusgateway/app.py"), Path("minusgateway/auth.py"), Path(__file__)):
        _assert_no_inline_imports(path)
        text = path.read_text(encoding="utf-8")
        assert "\u2014" not in text
        assert "\u2013" not in text


async def test_livez_readyz_and_health_auth_split_with_degraded_cloudflare(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("CLOUDFLARE_ACCOUNT_ID", raising=False)
    monkeypatch.delenv("CLOUDFLARE_BASE_URL", raising=False)

    cfg = _build_test_config(tmp_path, extra_env_lines=['CLOUDFLARE_API_KEY="cfut_missing_acct_99"'])

    def handler(request: httpx.Request) -> httpx.Response:
        models_resp = _mock_models_route(request)
        if models_resp is not None:
            return models_resp
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-1",
                "object": "chat.completion",
                "model": "models/gemini-3.5-flash-lite",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 4, "completion_tokens": 2, "total_tokens": 6},
            },
        )

    app = create_app(config=cfg, transport=httpx.MockTransport(handler))
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://gateway.local"
        ) as client:
            live = await client.get("/livez")
            assert live.status_code == 200
            assert live.json() == {"status": "alive", "version": __version__}

            ready = await client.get("/readyz")
            assert ready.status_code == 200
            assert ready.json() == {"status": "ready", "active_requests": 0}

            health_anon = await client.get("/health")
            assert health_anon.status_code == 200
            assert health_anon.json() == {"status": "ok", "version": __version__}

            health_bad = await client.get("/health", headers={"Authorization": "Bearer wrong"})
            assert health_bad.status_code == 200
            assert health_bad.json() == {"status": "ok", "version": __version__}

            chat_resp = await client.post(
                "/v1/chat/completions",
                headers={"x-api-key": "mgw-test-key"},
                json={
                    "model": "models/gemini-3.5-flash-lite",
                    "messages": [{"role": "user", "content": "ping"}],
                },
            )
            assert chat_resp.status_code == 200

            health_auth = await client.get("/health", headers={"x-api-key": "mgw-test-key"})
            assert health_auth.status_code == 200
            hdata = health_auth.json()
            assert hdata["status"] == "ok"
            assert hdata["version"] == __version__
            assert hdata["providers"] == {"gemini": 2, "nvidia": 2}
            assert hdata["catalog_model_count"] == 7
            assert hdata["requests_total"] == 1
            assert hdata["failovers_total"] == 0
            assert hdata["active_requests"] == 0
            assert hdata["langfuse_enabled"] is False
            assert isinstance(hdata["uptime_seconds"], float)
            assert hdata["degraded_providers"] == [
                {
                    "provider": "cloudflare",
                    "reason": "Missing required environment variable(s): CLOUDFLARE_ACCOUNT_ID",
                    "missing_vars": ["CLOUDFLARE_ACCOUNT_ID"],
                    "source_var": "CLOUDFLARE_API_KEY",
                }
            ]

            app.state.runtime.shutting_down = True
            ready_down = await client.get("/readyz")
            assert ready_down.status_code == 503
            assert ready_down.json()["status"] == "shutting_down"
            app.state.runtime.shutting_down = False

    empty_env = tmp_path / "empty.env"
    empty_env.write_text('GATEWAY_API_KEY="mgw-only-key"\nGATEWAY_SQLITE_PATH=":memory:"\n', encoding="utf-8")
    empty_cfg = load_config(config_path="gateway.yaml", env_path=empty_env, process_env={})
    empty_app = create_app(config=empty_cfg, transport=httpx.MockTransport(handler))
    async with empty_app.router.lifespan_context(empty_app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=empty_app), base_url="http://gateway.local"
        ) as client:
            ready_empty = await client.get("/readyz")
            assert ready_empty.status_code == 503
            assert ready_empty.json()["reason"] == "no_enabled_accounts"


async def test_auth_and_full_catalog_exposed_on_v1_models_and_model_lookup(tmp_path: Path) -> None:
    cfg = _build_test_config(tmp_path)

    def handler(request: httpx.Request) -> httpx.Response:
        models_resp = _mock_models_route(request)
        if models_resp is not None:
            return models_resp
        return httpx.Response(404)

    app = create_app(config=cfg, transport=httpx.MockTransport(handler))
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://gateway.local"
        ) as client:
            no_auth = await client.get("/v1/models")
            assert no_auth.status_code == 401
            assert no_auth.json()["error"]["code"] == "missing_api_key"

            bad_auth = await client.get("/v1/models", headers={"Authorization": "Bearer wrong"})
            assert bad_auth.status_code == 401
            assert bad_auth.json()["error"]["code"] == "invalid_api_key"

            ok_auth = await client.get("/v1/models", headers={"Authorization": "Bearer mgw-test-key"})
            assert ok_auth.status_code == 200
            data = ok_auth.json()["data"]
            ids = {item["id"] for item in data}
            assert ids == {
                "models/gemini-3.5-flash-lite",
                "models/gemini-4-hydrogen",
                "models/gemini-2.5-pro",
                "models/gemini-embedding-2",
                "nvidia/nemotron-3.5-lightning-30b-a3b",
                "moonshotai/kimi-k3.1-pro",
                "z-ai/glm-5.3-flash",
            }
            kimi = next(item for item in data if item["id"] == "moonshotai/kimi-k3.1-pro")
            assert kimi["context_window"] == 1048576
            assert kimi["providers"] == ["nvidia"]

            slash_path = await client.get(
                "/v1/models/models/gemini-3.5-flash-lite",
                headers={"Authorization": "Bearer mgw-test-key"},
            )
            assert slash_path.status_code == 200
            assert slash_path.json()["id"] == "models/gemini-3.5-flash-lite"

            encoded_slash = await client.get(
                "/v1/models/models%2Fgemini-3.5-flash-lite",
                headers={"x-api-key": "mgw-test-key"},
            )
            assert encoded_slash.status_code == 200
            assert encoded_slash.json()["id"] == "models/gemini-3.5-flash-lite"

            trailing_slash = await client.get(
                "/v1/models/",
                headers={"Authorization": "Bearer mgw-test-key"},
            )
            assert trailing_slash.status_code == 200
            assert trailing_slash.json()["object"] == "list"
            assert {item["id"] for item in trailing_slash.json()["data"]} == ids

            missing_model = await client.get(
                "/v1/models/does-not-exist",
                headers={"Authorization": "Bearer mgw-test-key"},
            )
            assert missing_model.status_code == 404
            assert missing_model.json()["error"]["code"] == "model_not_found"
            assert missing_model.json()["error"]["type"] == "invalid_request_error"


async def test_metrics_quotas_enrichment_and_sse_events_replay(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("CLOUDFLARE_ACCOUNT_ID", raising=False)
    monkeypatch.delenv("CLOUDFLARE_BASE_URL", raising=False)

    cfg = _build_test_config(tmp_path, extra_env_lines=['CLOUDFLARE_API_KEY="cfut_degraded_quotas"'])

    def handler(request: httpx.Request) -> httpx.Response:
        models_resp = _mock_models_route(request)
        if models_resp is not None:
            return models_resp
        token = request.headers["Authorization"].replace("Bearer ", "")
        body = json.loads(request.content.decode("utf-8"))
        if token == "nvapi-mock-0":
            return httpx.Response(429, json={"error": {"message": "rate limited"}})
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-metrics",
                "object": "chat.completion",
                "model": body["model"],
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 6, "completion_tokens": 3, "total_tokens": 9},
            },
        )

    app = create_app(config=cfg, transport=httpx.MockTransport(handler))
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://gateway.local"
        ) as client:
            headers = {"Authorization": "Bearer mgw-test-key"}

            unauth_metrics = await client.get("/metrics")
            assert unauth_metrics.status_code == 401

            r1 = await client.post(
                "/v1/chat/completions",
                headers=headers,
                json={"model": "moonshotai/kimi-k3.1-pro", "messages": [{"role": "user", "content": "nvidia"}]},
            )
            assert r1.status_code == 200

            r2 = await client.post(
                "/v1/chat/completions",
                headers=headers,
                json={"model": "models/gemini-3.5-flash-lite", "messages": [{"role": "user", "content": "gemini"}]},
            )
            assert r2.status_code == 200

            metrics_resp = await client.get("/metrics", headers=headers)
            assert metrics_resp.status_code == 200
            assert "minusgateway_requests_total" in metrics_resp.text
            assert "minusgateway_failovers_total" in metrics_resp.text

            quotas_resp = await client.get("/v1/quotas", headers=headers)
            assert quotas_resp.status_code == 200
            qdata = quotas_resp.json()
            assert qdata["requests_total"] == 2
            assert qdata["failovers_total"] == 1
            assert isinstance(qdata["uptime_seconds"], float)
            assert len(qdata["degraded_providers"]) == 1
            assert qdata["degraded_providers"][0]["provider"] == "cloudflare"
            assert set(qdata["model_latencies"].keys()) == set(qdata["pooled_models"].keys())
            kimi_lat = qdata["model_latencies"]["moonshotai/kimi-k3.1-pro"]
            assert len(kimi_lat["latency_samples"]) == 1
            assert kimi_lat["latency_p50_ms"] is not None

            async with asyncio.timeout(5.0):
                async with client.stream("GET", "/v1/events?follow=false", headers=headers) as sse_all:
                    assert sse_all.status_code == 200
                    body_all = (await sse_all.aread()).decode("utf-8")
            parsed_all = _parse_sse_events(body_all)
            assert len(parsed_all) >= 4
            all_seq_ids = [int(ev["id"]) for ev in parsed_all]
            assert all_seq_ids == sorted(all_seq_ids)

            cutoff_id = parsed_all[1]["id"]
            async with asyncio.timeout(5.0):
                async with client.stream(
                    "GET",
                    "/v1/events?follow=false",
                    headers={**headers, "Last-Event-ID": str(cutoff_id)},
                ) as sse_since:
                    assert sse_since.status_code == 200
                    body_since = (await sse_since.aread()).decode("utf-8")
            parsed_since = _parse_sse_events(body_since)
            assert all(int(ev["id"]) > int(cutoff_id) for ev in parsed_since)
            assert len(parsed_since) == len(parsed_all) - 2

            async with asyncio.timeout(5.0):
                async with client.stream(
                    "GET",
                    "/v1/events?follow=false&provider=nvidia",
                    headers=headers,
                ) as sse_nv:
                    body_nv = (await sse_nv.aread()).decode("utf-8")
            parsed_nv = _parse_sse_events(body_nv)
            assert parsed_nv
            assert all(ev["data"]["provider"] in ("", "nvidia") for ev in parsed_nv)
            assert not any(ev["data"]["provider"] == "gemini" for ev in parsed_nv)

            async with asyncio.timeout(5.0):
                async with client.stream(
                    "GET",
                    "/v1/events?follow=false&max_events=2",
                    headers=headers,
                ) as sse_capped:
                    body_capped = (await sse_capped.aread()).decode("utf-8")
            assert len(_parse_sse_events(body_capped)) == 2

            bus = app.state.runtime.event_bus

            async def _publish_live() -> None:
                await asyncio.sleep(0.03)
                bus.publish("request.completed", provider="nvidia", resolved_model="moonshotai/kimi-k3.1-pro")
                bus.publish("request.completed", provider="nvidia", resolved_model="moonshotai/kimi-k3.1-pro")

            pub_task = asyncio.create_task(_publish_live())
            async with asyncio.timeout(5.0):
                async with client.stream(
                    "GET",
                    "/v1/events?follow=true&tail=0&max_events=2&provider=nvidia",
                    headers=headers,
                ) as sse_live:
                    body_live = (await sse_live.aread()).decode("utf-8")
            await pub_task
            parsed_live = _parse_sse_events(body_live)
            assert len(parsed_live) == 2
            assert len(bus._subscribers) == 0

    no_metrics_cfg = replace(cfg, server=replace(cfg.server, metrics_enabled=False))
    no_metrics_app = create_app(config=no_metrics_cfg, transport=httpx.MockTransport(handler))
    async with no_metrics_app.router.lifespan_context(no_metrics_app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=no_metrics_app), base_url="http://gateway.local"
        ) as client:
            disabled_resp = await client.get("/metrics", headers={"Authorization": "Bearer mgw-test-key"})
            assert disabled_resp.status_code == 404


async def test_request_hardening_body_limit_json_errors_request_id_hop_and_cors(tmp_path: Path) -> None:
    base_cfg = _build_test_config(tmp_path)
    cfg = replace(
        base_cfg,
        server=replace(
            base_cfg.server,
            max_request_body_bytes=256,
            cors_origins=("https://console.example",),
        ),
    )
    seen_request_ids: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        models_resp = _mock_models_route(request)
        if models_resp is not None:
            return models_resp
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-hard",
                "object": "chat.completion",
                "model": "models/gemini-3.5-flash-lite",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 2, "completion_tokens": 1, "total_tokens": 3},
            },
        )

    app = create_app(config=cfg, transport=httpx.MockTransport(handler))
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://gateway.local"
        ) as client:
            headers = {
                "Authorization": "Bearer mgw-test-key",
                "Origin": "https://console.example",
            }

            oversized = await client.post(
                "/v1/chat/completions",
                headers=headers,
                json={"model": "models/gemini-3.5-flash-lite", "messages": [{"role": "user", "content": "x" * 400}]},
            )
            assert oversized.status_code == 413
            assert oversized.json()["error"]["code"] == "payload_too_large"
            assert oversized.headers.get("access-control-allow-origin") == "https://console.example"
            assert oversized.headers.get("access-control-allow-credentials") == "true"
            assert re.fullmatch(r"req_[0-9a-f]{12}", oversized.headers["x-request-id"])

            async def _chunked_big_body() -> AsyncIterator[bytes]:
                yield b'{"model":"models/gemini-3.5-flash-lite","messages":[{"role":"user","content":"'
                yield b"a" * 300
                yield b'"}]}'

            chunked_oversized = await client.post(
                "/v1/chat/completions",
                headers={**headers, "Content-Type": "application/json"},
                content=_chunked_big_body(),
            )
            assert chunked_oversized.status_code == 413

            bad_utf8 = await client.post(
                "/v1/chat/completions",
                headers={**headers, "Content-Type": "application/json"},
                content=b"\xff\xfe\xfd",
            )
            assert bad_utf8.status_code == 400
            assert bad_utf8.json()["error"]["type"] == "invalid_request_error"

            bad_json = await client.post(
                "/v1/embeddings",
                headers={**headers, "Content-Type": "application/json"},
                content=b"{broken-json",
            )
            assert bad_json.status_code == 400
            assert bad_json.json()["error"]["type"] == "invalid_request_error"

            non_dict = await client.post(
                "/v1/chat/completions",
                headers={**headers, "Content-Type": "application/json"},
                content=b"[1, 2, 3]",
            )
            assert non_dict.status_code == 400
            assert non_dict.json()["error"]["type"] == "invalid_request_error"

            valid_req_id = await client.post(
                "/v1/chat/completions",
                headers={**headers, "X-Request-ID": "trace-abc_123"},
                json={"model": "models/gemini-3.5-flash-lite", "messages": [{"role": "user", "content": "hi"}]},
            )
            assert valid_req_id.status_code == 200
            assert valid_req_id.headers["x-request-id"] == "trace-abc_123"
            seen_request_ids.extend(
                ev["request_id"] for ev in app.state.runtime.event_bus.recent(limit=20) if ev["request_id"]
            )
            assert "trace-abc_123" in seen_request_ids

            for bad_id in ("bad space", "../traversal", "a" * 65):
                replaced = await client.get("/livez", headers={"X-Request-ID": bad_id})
                assert replaced.status_code == 200
                assert replaced.headers["x-request-id"] != bad_id
                assert re.fullmatch(r"req_[0-9a-f]{12}", replaced.headers["x-request-id"])

            hop_chat = await client.post(
                "/v1/chat/completions",
                headers={**headers, "X-MinusGateway-Hop": "1"},
                json={"model": "models/gemini-3.5-flash-lite", "messages": [{"role": "user", "content": "loop"}]},
            )
            assert hop_chat.status_code == 508
            assert hop_chat.json()["error"]["code"] == "loop_detected"

            hop_emb = await client.post(
                "/v1/embeddings",
                headers={**headers, "X-MinusGateway-Hop": "1"},
                json={"model": "models/gemini-embedding-2", "input": "loop"},
            )
            assert hop_emb.status_code == 508
            assert hop_emb.json()["error"]["code"] == "loop_detected"

    wildcard_cfg = replace(base_cfg, server=replace(base_cfg.server, cors_origins=("*",)))
    wildcard_app = create_app(config=wildcard_cfg, transport=httpx.MockTransport(handler))
    async with wildcard_app.router.lifespan_context(wildcard_app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=wildcard_app), base_url="http://gateway.local"
        ) as client:
            cors_resp = await client.get("/livez", headers={"Origin": "https://any.origin"})
            assert cors_resp.headers.get("access-control-allow-origin") == "*"
            assert cors_resp.headers.get("access-control-allow-credentials") != "true"


async def test_admin_vs_inference_role_split_and_refresh_gating(tmp_path: Path) -> None:
    base_cfg = _build_test_config(tmp_path)
    cfg = replace(
        base_cfg,
        client_keys={"mgw-infer-only", "mgw-admin-only"},
        admin_keys={"mgw-admin-only"},
    )
    model_fetch_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal model_fetch_calls
        if request.method == "GET" and str(request.url).endswith("/models"):
            model_fetch_calls += 1
        models_resp = _mock_models_route(request)
        if models_resp is not None:
            return models_resp
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-role",
                "object": "chat.completion",
                "model": "models/gemini-3.5-flash-lite",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 2, "completion_tokens": 1, "total_tokens": 3},
            },
        )

    app = create_app(config=cfg, transport=httpx.MockTransport(handler))
    async with app.router.lifespan_context(app):
        initial_fetches = model_fetch_calls
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://gateway.local"
        ) as client:
            infer_headers = {"Authorization": "Bearer mgw-infer-only"}
            admin_headers = {"Authorization": "Bearer mgw-admin-only"}

            assert (await client.get("/health", headers=infer_headers)).status_code == 200
            assert "providers" in (await client.get("/health", headers=infer_headers)).json()
            assert (await client.get("/metrics", headers=infer_headers)).status_code == 200

            infer_models = await client.get("/v1/models?refresh=true", headers=infer_headers)
            assert infer_models.status_code == 200
            assert model_fetch_calls == initial_fetches

            infer_chat = await client.post(
                "/v1/chat/completions",
                headers=infer_headers,
                json={"model": "models/gemini-3.5-flash-lite", "messages": [{"role": "user", "content": "ok"}]},
            )
            assert infer_chat.status_code == 200

            infer_quotas = await client.get("/v1/quotas", headers=infer_headers)
            assert infer_quotas.status_code == 403
            assert infer_quotas.json()["error"]["code"] == "admin_required"

            infer_events = await client.get("/v1/events?follow=false", headers=infer_headers)
            assert infer_events.status_code == 403
            assert infer_events.json()["error"]["code"] == "admin_required"

            admin_models = await client.get("/v1/models?refresh=true", headers=admin_headers)
            assert admin_models.status_code == 200
            assert model_fetch_calls > initial_fetches

            assert (await client.get("/v1/quotas", headers=admin_headers)).status_code == 200
            async with asyncio.timeout(5.0):
                async with client.stream("GET", "/v1/events?follow=false", headers=admin_headers) as sse_admin:
                    assert sse_admin.status_code == 200


async def test_429_failover_rotates_across_provider_keys_for_selected_model(tmp_path: Path) -> None:
    cfg = _build_test_config(tmp_path)
    seen_calls: list[tuple[str, str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        models_resp = _mock_models_route(request)
        if models_resp is not None:
            return models_resp

        token = request.headers["Authorization"].replace("Bearer ", "")
        body = json.loads(request.content.decode("utf-8"))
        seen_calls.append((str(request.url), token, body["model"]))

        if token == "nvapi-mock-0":
            return httpx.Response(429, json={"error": {"message": "rate limit"}})
        if token == "nvapi-mock-1":
            return httpx.Response(
                200,
                json={
                    "id": "chatcmpl-kimi-1",
                    "object": "chat.completion",
                    "model": body["model"],
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": "from kimi key 2"}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
                },
            )
        return httpx.Response(500, text="unexpected")

    app = create_app(config=cfg, transport=httpx.MockTransport(handler))
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://gateway.local"
        ) as client:
            resp = await client.post(
                "/v1/chat/completions",
                headers={"Authorization": "Bearer mgw-test-key"},
                json={
                    "model": "moonshotai/kimi-k3.1-pro",
                    "messages": [{"role": "user", "content": "hello"}],
                },
            )
            assert resp.status_code == 200
            assert resp.json()["choices"][0]["message"]["content"] == "from kimi key 2"
            assert resp.headers["x-gateway-provider"] == "nvidia"
            assert resp.headers["x-gateway-model"] == "moonshotai/kimi-k3.1-pro"
            assert resp.headers["x-gateway-account"] == "nvidia-1"
            assert [(c[1], c[2]) for c in seen_calls] == [
                ("nvapi-mock-0", "moonshotai/kimi-k3.1-pro"),
                ("nvapi-mock-1", "moonshotai/kimi-k3.1-pro"),
            ]


async def test_streaming_429_failover_and_active_requests_tracking(tmp_path: Path) -> None:
    cfg = _build_test_config(tmp_path)
    calls: list[tuple[str, str]] = []
    observed_active_during_stream: list[int] = []
    app_ref: dict[str, Any] = {}

    class _ObservableStream(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            observed_active_during_stream.append(app_ref["app"].state.runtime.active_requests)
            yield b'data: {"id":"c1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"role":"assistant","content":"hi "}}]}\n\n'
            await asyncio.sleep(0.01)
            observed_active_during_stream.append(app_ref["app"].state.runtime.active_requests)
            yield b'data: {"id":"c1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"there"},"finish_reason":"stop"}],"usage":{"prompt_tokens":8,"completion_tokens":2,"total_tokens":10}}\n\n'
            yield b"data: [DONE]\n\n"

    def handler(request: httpx.Request) -> httpx.Response:
        models_resp = _mock_models_route(request)
        if models_resp is not None:
            return models_resp

        token = request.headers["Authorization"].replace("Bearer ", "")
        body = json.loads(request.content.decode("utf-8"))
        calls.append((token, body["model"]))
        if token == "AIzaMock0":
            return httpx.Response(429, json={"error": {"message": "busy"}})

        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            stream=_ObservableStream(),
        )

    app = create_app(config=cfg, transport=httpx.MockTransport(handler))
    app_ref["app"] = app
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://gateway.local"
        ) as client:
            async with asyncio.timeout(5.0):
                resp = await client.post(
                    "/v1/chat/completions",
                    headers={"Authorization": "Bearer mgw-test-key"},
                    json={
                        "model": "gemini-4-hydrogen",
                        "stream": True,
                        "messages": [{"role": "user", "content": "stream test"}],
                    },
                )
            assert resp.status_code == 200
            assert resp.headers["x-gateway-account"] == "gemini-1"
            assert resp.headers["x-gateway-model"] == "models/gemini-4-hydrogen"
            assert "hi " in resp.text
            assert "[DONE]" in resp.text
            assert observed_active_during_stream == [1, 1]
            assert app.state.runtime.active_requests == 0
            assert app.state.runtime._drained.is_set()
            assert calls == [
                ("AIzaMock0", "models/gemini-4-hydrogen"),
                ("AIzaMock1", "models/gemini-4-hydrogen"),
            ]


async def test_embeddings_endpoint_routes_across_keys(tmp_path: Path) -> None:
    cfg = _build_test_config(tmp_path)

    def handler(request: httpx.Request) -> httpx.Response:
        models_resp = _mock_models_route(request)
        if models_resp is not None:
            return models_resp
        body: dict[str, Any] = json.loads(request.content.decode("utf-8"))
        return httpx.Response(
            200,
            json={
                "object": "list",
                "model": body["model"],
                "data": [{"object": "embedding", "index": 0, "embedding": [0.1, 0.2, 0.3]}],
                "usage": {"prompt_tokens": 4, "total_tokens": 4},
            },
        )

    app = create_app(config=cfg, transport=httpx.MockTransport(handler))
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://gateway.local"
        ) as client:
            resp = await client.post(
                "/v1/embeddings",
                headers={"Authorization": "Bearer mgw-test-key"},
                json={"model": "models/gemini-embedding-2", "input": "embed me"},
            )
            assert resp.status_code == 200
            assert resp.json()["data"][0]["embedding"] == [0.1, 0.2, 0.3]
            assert app.state.runtime.active_requests == 0


def test_catalog_resolve_supports_provider_prefix_and_openrouter(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n".join(
            [
                'GATEWAY_API_KEY="mgw-test-key"',
                'NVIDIA_API_KEY="nvapi-0"',
                'OPENROUTER_API_KEY="sk-or-0"',
                'GEMINI_API_KEYS="AIza0"',
            ]
        ),
        encoding="utf-8",
    )
    cfg = load_config(config_path="gateway.yaml", env_path=env_file, process_env={})
    catalog = ModelCatalog()

    assert catalog.resolve("nvidia/nemotron-3.5-lightning-30b-a3b", cfg.accounts) == [
        ("nvidia", "nvidia/nemotron-3.5-lightning-30b-a3b")
    ]
    assert catalog.resolve("meta-llama/llama-3.3-70b-instruct:free", cfg.accounts) == [
        ("openrouter", "meta-llama/llama-3.3-70b-instruct:free")
    ]
    assert catalog.resolve("openrouter:google/gemini-2.5-flash", cfg.accounts) == [
        ("openrouter", "google/gemini-2.5-flash")
    ]
    assert catalog.resolve("gemini-3.5-flash-lite", cfg.accounts) == [
        ("gemini", "models/gemini-3.5-flash-lite")
    ]


async def test_lifespan_shutdown_unblocks_sse_and_waits_for_drain(tmp_path: Path) -> None:
    cfg = _build_test_config(tmp_path)

    def handler(request: httpx.Request) -> httpx.Response:
        models_resp = _mock_models_route(request)
        if models_resp is not None:
            return models_resp
        return httpx.Response(404)

    app = create_app(config=cfg, transport=httpx.MockTransport(handler))
    sse_status: list[int] = []

    async with app.router.lifespan_context(app):
        runtime = app.state.runtime
        runtime.acquire()

        async def _release_soon() -> None:
            await asyncio.sleep(0.03)
            runtime.release()

        async def _consume_sse() -> None:
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://gateway.local"
            ) as client:
                async with asyncio.timeout(5.0):
                    async with client.stream(
                        "GET",
                        "/v1/events?follow=true&tail=0",
                        headers={"Authorization": "Bearer mgw-test-key"},
                    ) as resp:
                        sse_status.append(resp.status_code)
                        await resp.aread()

        release_task = asyncio.create_task(_release_soon())
        sse_task = asyncio.create_task(_consume_sse())

        for _ in range(50):
            if len(runtime.event_bus._subscribers) == 1:
                break
            await asyncio.sleep(0.01)
        assert len(runtime.event_bus._subscribers) == 1

    await release_task
    await sse_task
    assert sse_status == [200]
    assert runtime.shutting_down is True
    assert runtime.active_requests == 0
    assert len(runtime.event_bus._subscribers) == 0


async def test_ssrf_pinned_transport_real_tcp_roundtrip_and_self_port_guard() -> None:
    async def _handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await reader.readuntil(b"\r\n\r\n")
            body = b'{"ok":true}'
            header = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: application/json\r\n"
                + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii")
            )
            writer.write(header + body)
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    tcp_server = await asyncio.start_server(_handle_client, "127.0.0.1", 0)
    try:
        port = int(tcp_server.sockets[0].getsockname()[1])
        async with build_hardened_async_client(
            timeout=httpx.Timeout(5.0, connect=2.0),
            allow_local=True,
            gateway_port=port + 1,
        ) as ok_client:
            resp = await ok_client.get(f"http://127.0.0.1:{port}/ping")
            assert isinstance(resp.stream, httpx.AsyncByteStream)
            assert resp.status_code == 200
            assert resp.json() == {"ok": True}

        async with build_hardened_async_client(
            timeout=httpx.Timeout(5.0, connect=2.0),
            allow_local=True,
            gateway_port=port,
        ) as blocked_client:
            with pytest.raises(SSRFBlockedError):
                await blocked_client.get(f"http://127.0.0.1:{port}/ping")
    finally:
        tcp_server.close()
        await tcp_server.wait_closed()


async def test_nim_alias_strict_prefix_error_headers_and_runtime_admin_controls(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    db_path = (tmp_path / "runtime_controls.db").resolve()
    env_file.write_text(
        "\n".join(
            [
                'GATEWAY_API_KEY="mgw-client-test"',
                'GATEWAY_ADMIN_KEYS="mgw-admin-test"',
                f'GATEWAY_SQLITE_PATH="{db_path.as_posix()}"',
                'LANGFUSE_ENABLED="false"',
                'GEMINI_API_URL="https://gemini.mock/v1beta/openai/"',
                'GEMINI_API_KEYS="AIzaRuntime0"',
                'NVIDIA_BASE_URL="https://nim.mock/v1"',
                'NVIDIA_API_KEY="nvapi-nim-a"',
                'NVIDIA_API_KEY="nvapi-nim-b"',
            ]
        ),
        encoding="utf-8",
    )

    seen_tokens: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and request.url.path.endswith("/models"):
            return httpx.Response(
                200,
                json={"object": "list", "data": [{"id": "meta/llama-3.3-70b-instruct", "owned_by": "nvidia"}]},
            )
        token = request.headers["Authorization"].replace("Bearer ", "")
        body = json.loads(request.content.decode("utf-8"))
        seen_tokens.append((token, body["model"]))
        if body["model"] == "unknown-upstream-model":
            return httpx.Response(404, json={"error": {"message": "Not found upstream"}})
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-nim",
                "object": "chat.completion",
                "model": body["model"],
                "choices": [{"index": 0, "message": {"role": "assistant", "content": token}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 5, "completion_tokens": 2, "total_tokens": 7},
            },
        )

    admin_headers = {"Authorization": "Bearer mgw-admin-test"}
    client_headers = {"Authorization": "Bearer mgw-client-test"}

    cfg = load_config(config_path="gateway.yaml", env_path=env_file, process_env={})
    app = create_app(config=cfg, transport=httpx.MockTransport(handler))
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://gateway.local"
        ) as client:
            # Explicit unconfigured provider prefix fails cleanly with 400 instead of falling back
            unconf = await client.post(
                "/v1/chat/completions",
                headers=admin_headers,
                json={"model": "openrouter:google/gemini-2.5-flash", "messages": [{"role": "user", "content": "hi"}]},
            )
            assert unconf.status_code == 400
            assert unconf.json()["error"]["code"] == "model_not_found"

            # 'nim:' alias routes cleanly across nvidia-0 and nvidia-1 and strips prefix upstream
            r1 = await client.post(
                "/v1/chat/completions",
                headers=admin_headers,
                json={"model": "nim:meta/llama-3.3-70b-instruct", "messages": [{"role": "user", "content": "hi"}]},
            )
            r2 = await client.post(
                "/v1/chat/completions",
                headers=admin_headers,
                json={"model": "nim:meta/llama-3.3-70b-instruct", "messages": [{"role": "user", "content": "hi2"}]},
            )
            assert r1.status_code == 200 and r2.status_code == 200
            assert {r1.headers["x-gateway-account"], r2.headers["x-gateway-account"]} == {"nvidia-0", "nvidia-1"}
            assert seen_tokens[:2] == [
                (seen_tokens[0][0], "meta/llama-3.3-70b-instruct"),
                (seen_tokens[1][0], "meta/llama-3.3-70b-instruct"),
            ]

            # 404 upstream preserves X-Gateway-* headers
            err404 = await client.post(
                "/v1/chat/completions",
                headers=admin_headers,
                json={"model": "nim:unknown-upstream-model", "messages": [{"role": "user", "content": "x"}]},
            )
            assert err404.status_code == 404
            assert err404.headers["x-gateway-provider"] == "nvidia"
            assert err404.headers["x-gateway-model"] == "unknown-upstream-model"

            # Client key cannot mutate slots/limits/circuits
            assert (
                await client.patch("/v1/slots/nvidia-0", headers=client_headers, json={"enabled": False})
            ).status_code == 403
            assert (
                await client.put("/v1/limits", headers=client_headers, json={"provider": "nvidia", "rpm": 12})
            ).status_code == 403
            assert (await client.post("/v1/circuits/reset", headers=client_headers, json={})).status_code == 403

            # Admin can disable nvidia-0 and update limits + reset circuits, persisted across restart
            patch_res = await client.patch(
                "/v1/slots/nvidia-0",
                headers=admin_headers,
                json={"enabled": False, "priority": 4},
            )
            assert patch_res.status_code == 200
            assert patch_res.json()["enabled"] is False
            assert patch_res.json()["priority"] == 4

            limit_res = await client.put(
                "/v1/limits",
                headers=admin_headers,
                json={"provider": "nim", "model": "meta/llama-3.3-70b-instruct", "rpm": 17, "rpd": 333},
            )
            assert limit_res.status_code == 200
            assert limit_res.json()["provider"] == "nvidia"
            assert limit_res.json()["rpm"] == 17
            assert limit_res.json()["rpd"] == 333

            r3 = await client.post(
                "/v1/chat/completions",
                headers=admin_headers,
                json={"model": "nvidia:meta/llama-3.3-70b-instruct", "messages": [{"role": "user", "content": "only 1"}]},
            )
            assert r3.status_code == 200
            assert r3.headers["x-gateway-account"] == "nvidia-1"

            reset_res = await client.post("/v1/circuits/reset", headers=admin_headers, json={"provider": "nim"})
            assert reset_res.status_code == 200
            assert "reset_circuits" in reset_res.json()

    cfg_restarted = load_config(config_path="gateway.yaml", env_path=env_file, process_env={})
    app_restarted = create_app(config=cfg_restarted, transport=httpx.MockTransport(handler))
    async with app_restarted.router.lifespan_context(app_restarted):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_restarted), base_url="http://gateway.local"
        ) as client:
            quotas_after = await client.get("/v1/quotas", headers=admin_headers)
            assert quotas_after.status_code == 200
            acc_map = {a["id"]: a for a in quotas_after.json()["accounts"]}
            assert acc_map["nvidia-0"]["enabled"] is False
            assert acc_map["nvidia-0"]["priority"] == 4
            assert acc_map["nvidia-1"]["models"]["meta/llama-3.3-70b-instruct"]["rpm_limit"] == 17


def test_sync_ssrf_pinned_transport_blocks_private_imds_dns_rebinding_and_self_port(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.bind(("127.0.0.1", 0))
    server_sock.listen(4)
    port = int(server_sock.getsockname()[1])
    stop_event = threading.Event()

    def _serve_once() -> None:
        server_sock.settimeout(0.2)
        while not stop_event.is_set():
            try:
                conn, _ = server_sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with conn:
                conn.recv(4096)
                body = b'{"ok":true}'
                resp = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: application/json\r\n"
                    + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii")
                    + body
                )
                conn.sendall(resp)

    srv_thread = threading.Thread(target=_serve_once, daemon=True)
    srv_thread.start()
    try:
        with build_hardened_sync_client(
            httpx.Timeout(3.0, connect=2.0),
            allow_local=True,
            gateway_port=port + 1,
        ) as ok_client:
            assert ok_client.trust_env is False
            assert ok_client.follow_redirects is False
            assert isinstance(ok_client._transport, SyncSSRFPinnedTransport)
            resp = ok_client.get(f"http://127.0.0.1:{port}/ping")
            assert resp.status_code == 200
            assert resp.json() == {"ok": True}

        with build_hardened_sync_client(
            httpx.Timeout(3.0, connect=2.0),
            allow_local=True,
            gateway_port=port,
        ) as self_port_client:
            with pytest.raises(SSRFBlockedError):
                self_port_client.get(f"http://127.0.0.1:{port}/ping")

        with build_hardened_sync_client(
            httpx.Timeout(2.0, connect=1.0),
            allow_local=False,
        ) as strict_client:
            for blocked_url in (
                "http://169.254.169.254/latest/meta-data",
                "https://10.0.0.1/v1/models",
                f"http://127.0.0.1:{port}/ping",
            ):
                with pytest.raises(SSRFBlockedError):
                    strict_client.get(blocked_url)

            def _rebound_getaddrinfo(
                host: str,
                target_port: Any,
                family: int = 0,
                type: int = 0,
                proto: int = 0,
                flags: int = 0,
            ) -> list[Any]:
                if host == "rebind.example":
                    return [
                        (
                            socket.AF_INET,
                            socket.SOCK_STREAM,
                            socket.IPPROTO_TCP,
                            "",
                            ("169.254.169.254", int(target_port)),
                        )
                    ]
                if host == "mixed.example":
                    return [
                        (
                            socket.AF_INET,
                            socket.SOCK_STREAM,
                            socket.IPPROTO_TCP,
                            "",
                            ("93.184.216.34", int(target_port)),
                        ),
                        (
                            socket.AF_INET,
                            socket.SOCK_STREAM,
                            socket.IPPROTO_TCP,
                            "",
                            ("10.0.0.5", int(target_port)),
                        ),
                    ]
                return []

            monkeypatch.setattr(socket, "getaddrinfo", _rebound_getaddrinfo)
            with pytest.raises(SSRFBlockedError):
                strict_client.get("https://rebind.example/v1/models")
            with pytest.raises(SSRFBlockedError):
                strict_client.get("https://mixed.example/v1/models")
    finally:
        stop_event.set()
        server_sock.close()
        srv_thread.join(timeout=2.0)


async def test_telemetry_recorder_aclose_bounded_and_otlp_transport_hardened() -> None:
    release_flush = threading.Event()
    flush_entered = threading.Event()

    class _BlockingLangfuseClient:
        def flush(self) -> None:
            flush_entered.set()
            release_flush.wait(timeout=10.0)

        def shutdown(self) -> None:
            flush_entered.set()
            release_flush.wait(timeout=10.0)

    rec_hung = TelemetryRecorder(LangfuseSettings(enabled=False))
    rec_hung._client = _BlockingLangfuseClient()  # type: ignore[assignment]

    started = time.monotonic()
    try:
        await rec_hung.aclose(timeout=0.25, final_exit=True)
        elapsed = time.monotonic() - started
        assert flush_entered.is_set()
        assert elapsed < 1.0
    finally:
        release_flush.set()

    rec_ssrf = TelemetryRecorder(
        LangfuseSettings(
            enabled=True,
            public_key="pk-lf-t011-ssrf-check",
            secret_key="sk-lf-t011-ssrf-check",
            base_url="http://169.254.169.254",
            capture_content=False,
        ),
        allow_local=False,
        gateway_port=8000,
    )
    try:
        assert rec_ssrf.enabled is True
        assert rec_ssrf._http_client is not None
        assert rec_ssrf._http_client.trust_env is False
        assert isinstance(rec_ssrf._http_client._transport, SyncSSRFPinnedTransport)
        assert rec_ssrf.tracer_provider is not None

        mem_exp = InMemorySpanExporter()
        rec_ssrf.tracer_provider.add_span_processor(SimpleSpanProcessor(mem_exp))
        rec_ssrf.record_generation(
            name="chat.completions",
            requested_model="m",
            resolved_model="m",
            provider="gemini",
            account_id="gemini-0",
            quota_group="g0",
            input_payload=None,
            output_payload=None,
            prompt_tokens=1,
            completion_tokens=1,
            total_tokens=2,
            latency_ms=10.0,
            ttft_ms=None,
            attempts=1,
            stream=False,
            error=None,
        )
        rec_ssrf._drain_queue_sync()
        finished_spans = mem_exp.get_finished_spans()
        assert len(finished_spans) == 1

        langfuse_proc = rec_ssrf.tracer_provider._active_span_processor._span_processors[0]  # type: ignore[union-attr]
        otlp_exporter = langfuse_proc.span_exporter._exporter  # type: ignore[attr-defined]
        otlp_transport = otlp_exporter._client._transport  # type: ignore[attr-defined]
        direct_res = otlp_transport.request(
            "POST",
            "http://169.254.169.254/api/public/otel/v1/traces",
            data=b"{}",
        )
        assert isinstance(direct_res.error, SSRFBlockedError)
        export_start = time.monotonic()
        otlp_result = langfuse_proc.span_exporter.export(finished_spans)  # type: ignore[union-attr]
        assert otlp_result == SpanExportResult.FAILURE
        assert (time.monotonic() - export_start) < 1.0
    finally:
        await rec_ssrf.aclose(timeout=1.0, final_exit=True)


async def test_health_off_loop_uncached_dynamic_token_scoping_and_non_loopback_keystore(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("CLOUDFLARE_ACCOUNT_ID", raising=False)
    monkeypatch.delenv("CLOUDFLARE_BASE_URL", raising=False)

    non_loopback_env = tmp_path / "non_loopback.env"
    non_loopback_env.write_text(
        "\n".join(
            [
                'GATEWAY_HOST="0.0.0.0"',
                'GATEWAY_API_KEY="mgw-remote-static"',
                f'GATEWAY_SQLITE_PATH="{(tmp_path / "nonloopback.db").as_posix()}"',
                'LANGFUSE_ENABLED="false"',
                'GEMINI_API_URL="https://gemini.mock/v1beta/openai/"',
                'GEMINI_API_KEYS="AIzaNonLoop0"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    non_loopback_cfg = load_config(config_path="gateway.yaml", env_path=non_loopback_env, process_env={})
    assert non_loopback_cfg.server.host == "0.0.0.0"
    assert non_loopback_cfg.admin_keys == set()

    def handler(request: httpx.Request) -> httpx.Response:
        models_resp = _mock_models_route(request)
        if models_resp is not None:
            return models_resp
        return httpx.Response(404)

    non_loopback_app = create_app(config=non_loopback_cfg, transport=httpx.MockTransport(handler))
    async with non_loopback_app.router.lifespan_context(non_loopback_app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=non_loopback_app),
            base_url="http://gateway.local",
        ) as client:
            remote_headers = {"Authorization": "Bearer mgw-remote-static"}
            remote_health = await client.get("/health", headers=remote_headers)
            assert remote_health.status_code == 200
            assert remote_health.json()["role"] == "inference"
            assert (await client.get("/v1/models", headers=remote_headers)).status_code == 200
            assert (await client.get("/v1/quotas", headers=remote_headers)).status_code == 403
            assert (await client.get("/v1/tokens", headers=remote_headers)).status_code == 403

    loopback_env = tmp_path / "scoped_health.env"
    loopback_env.write_text(
        "\n".join(
            [
                'GATEWAY_API_KEY="mgw-admin-seed"',
                'GATEWAY_ADMIN_KEYS="mgw-admin-seed"',
                f'GATEWAY_SQLITE_PATH="{(tmp_path / "scoped_health.db").as_posix()}"',
                'LANGFUSE_ENABLED="false"',
                'GEMINI_API_URL="https://gemini.mock/v1beta/openai/"',
                'GEMINI_API_KEYS="AIzaScoped0,AIzaScoped1"',
                'NVIDIA_BASE_URL="https://nvidia.mock/v1"',
                'NVIDIA_API_KEY="nvapi-scoped-0,nvapi-scoped-1"',
                'CLOUDFLARE_API_KEY="cfut_degraded_scope"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    scoped_cfg = load_config(config_path="gateway.yaml", env_path=loopback_env, process_env={})
    scoped_app = create_app(config=scoped_cfg, transport=httpx.MockTransport(handler))
    admin_headers = {"Authorization": "Bearer mgw-admin-seed"}

    async with scoped_app.router.lifespan_context(scoped_app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=scoped_app),
            base_url="http://gateway.local",
        ) as client:
            created_tok = await client.post(
                "/v1/tokens",
                headers=admin_headers,
                json={
                    "name": "gemini-only-health",
                    "lifetime": "short",
                    "role": "inference",
                    "allowed_providers": ["gemini"],
                },
            )
            assert created_tok.status_code == 201
            tok_data = created_tok.json()
            token_id = tok_data["token_id"]
            token_secret = tok_data["token"]

            # Evict token from in-memory cache so /health exercises SQLite dynamic_lookup off-loop.
            with scoped_app.state.runtime.key_store._lock:
                scoped_app.state.runtime.key_store._dynamic_tokens.pop(token_id, None)

            main_thread_id = threading.get_ident()
            verify_threads: list[int] = []
            orig_try_verify = app_mod.try_verify_gateway_key

            def _spy_try_verify(
                request: Any,
                authorization: str | None = None,
                x_api_key: str | None = None,
            ) -> Any:
                verify_threads.append(threading.get_ident())
                return orig_try_verify(request, authorization, x_api_key)

            monkeypatch.setattr(app_mod, "try_verify_gateway_key", _spy_try_verify)

            scoped_health = await client.get(
                "/health",
                headers={"Authorization": f"Bearer {token_secret}"},
            )
            assert scoped_health.status_code == 200
            assert verify_threads and verify_threads[0] != main_thread_id
            sdata = scoped_health.json()
            assert sdata["role"] == "inference"
            assert sdata["providers"] == {"gemini": 2}
            assert sdata["degraded_providers"] == []
            assert sdata["catalog_model_count"] == len(MOCK_GEMINI_MODELS)

            admin_health = await client.get("/health", headers=admin_headers)
            assert admin_health.status_code == 200
            adata = admin_health.json()
            assert adata["providers"] == {"gemini": 2, "nvidia": 2}
            assert len(adata["degraded_providers"]) == 1
            assert adata["degraded_providers"][0]["provider"] == "cloudflare"

    strict_cfg = replace(
        scoped_cfg,
        client_keys={"mgw-admin-seed", "mgw-infer-strict"},
        admin_keys={"mgw-admin-seed"},
        server=replace(scoped_cfg.server, strict_admin_telemetry=True),
    )
    strict_app = create_app(config=strict_cfg, transport=httpx.MockTransport(handler))
    async with strict_app.router.lifespan_context(strict_app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=strict_app),
            base_url="http://gateway.local",
        ) as client:
            infer_headers = {"Authorization": "Bearer mgw-infer-strict"}
            infer_health = await client.get("/health", headers=infer_headers)
            assert infer_health.status_code == 200
            ih = infer_health.json()
            assert "providers" in ih
            assert "catalog_model_count" in ih
            assert "requests_total" not in ih
            assert "failovers_total" not in ih
            assert "active_requests" not in ih
            assert "degraded_providers" not in ih
            assert (await client.get("/metrics", headers=infer_headers)).status_code == 403

            adm_health = await client.get("/health", headers=admin_headers)
            assert adm_health.status_code == 200
            assert "requests_total" in adm_health.json()
            assert (await client.get("/metrics", headers=admin_headers)).status_code == 200


async def test_http_pool_sizing_exceeds_uvicorn_limit_concurrency(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    defaults = ServerSettings()
    assert defaults.http_max_connections >= 512

    async with build_hardened_async_client(timeout=httpx.Timeout(5.0)) as direct_client:
        assert isinstance(direct_client._transport, SSRFPinnedTransport)
        assert direct_client._transport._pool._max_connections >= 512

    cfg = _build_test_config(tmp_path)
    custom_cfg = replace(cfg, server=replace(cfg.server, http_max_connections=640))

    async def _noop_ensure_fresh(*args: Any, **kwargs: Any) -> dict[str, Any]:
        return {}

    monkeypatch.setattr(ModelCatalog, "ensure_fresh", _noop_ensure_fresh)

    app_default = create_app(config=cfg)
    async with app_default.router.lifespan_context(app_default):
        assert isinstance(app_default.state.http_client._transport, SSRFPinnedTransport)
        assert app_default.state.http_client._transport._pool._max_connections >= 512

    app_custom = create_app(config=custom_cfg)
    async with app_custom.router.lifespan_context(app_custom):
        assert isinstance(app_custom.state.http_client._transport, SSRFPinnedTransport)
        assert app_custom.state.http_client._transport._pool._max_connections == 640


