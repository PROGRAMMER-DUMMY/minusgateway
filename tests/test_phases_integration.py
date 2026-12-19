"""End-to-end integration tests for Phases 1-3 wired through create_app and GatewayRouter."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from minusgateway.app import create_app
from minusgateway.config import load_config


def _write_phase_yaml(tmp_path: Path, *, dlp_enabled: bool = False, cache_enabled: bool = True) -> Path:
    cfg_yaml = tmp_path / "gateway.yaml"
    cfg_yaml.write_text(
        "\n".join(
            [
                "server:",
                f"  response_cache_enabled: {'true' if cache_enabled else 'false'}",
                f"  dlp_enabled: {'true' if dlp_enabled else 'false'}",
                '  routing_strategy: "strict_priority"',
                "model_limits:",
                '  "models/gemini-2.5-flash":',
                "    rpm: 100",
                "    tpm: 500000",
                "    rpd: 1000",
                "    context_window: 1048576",
                "model_aliases:",
                "  fast-pool:",
                '    - "models/gemini-2.5-flash"',
                '    - "meta/llama-3.3-70b-instruct"',
                "model_pricing:",
                '  "gemini:models/gemini-2.5-flash":',
                "    input_per_1m: 1000.0",
                "    output_per_1m: 2000.0",
                "mcp_servers:",
                "  docs:",
                '    url: "https://mcp.mock/rpc"',
                '    auth_env_var: "MCP_DOCS_TOKEN"',
                '    allowed_tools: ["search_docs", "read_doc"]',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    return cfg_yaml


def _write_phase_env(tmp_path: Path, extra: list[str] | None = None) -> Path:
    db_path = (tmp_path / "phases.db").as_posix()
    lines = [
        'GATEWAY_API_KEY="phase-client-key-a"',
        'GATEWAY_API_KEYS="phase-client-key-b"',
        'GATEWAY_ADMIN_KEY="phase-admin-key-001"',
        f'GATEWAY_SQLITE_PATH="{db_path}"',
        'LANGFUSE_ENABLED="false"',
        'GEMINI_API_URL="https://gemini.mock/v1beta/openai/"',
        'GEMINI_API_KEY="AIzaPhaseGem00001"',
        'NVIDIA_BASE_URL="https://nvidia.mock/v1"',
        'NVIDIA_API_KEY="nvapi-phase-nv-0001"',
        'AWS_BEARER_TOKEN_BEDROCK="bedrock-phase-token-0001"',
        'AWS_REGION="eu-west-1"',
        'MCP_DOCS_TOKEN="mcp-secret-token-xyz"',
    ]
    if extra:
        lines.extend(extra)
    env_file = tmp_path / ".env"
    env_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return env_file


async def test_bedrock_config_alias_fallback_cache_audit_and_budget(tmp_path: Path) -> None:
    cfg_yaml = _write_phase_yaml(tmp_path, dlp_enabled=False, cache_enabled=True)
    env_file = _write_phase_env(tmp_path)
    cfg = load_config(config_path=cfg_yaml, env_path=env_file, process_env={})

    bedrock_slots = [a for a in cfg.accounts if a.provider == "bedrock"]
    assert len(bedrock_slots) == 1
    assert bedrock_slots[0].base_url == "https://bedrock-runtime.eu-west-1.amazonaws.com/openai/v1"
    assert bedrock_slots[0].protocol == "bedrock-openai"

    chat_calls: list[tuple[str, dict[str, Any]]] = []
    alias_fail_primary = {"enabled": True}

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if request.method == "GET" and url.endswith("/models"):
            if "gemini.mock" in url:
                return httpx.Response(200, json={"object": "list", "data": [{"id": "models/gemini-2.5-flash"}]})
            if "nvidia.mock" in url:
                return httpx.Response(200, json={"object": "list", "data": [{"id": "meta/llama-3.3-70b-instruct"}]})
            return httpx.Response(200, json={"object": "list", "data": []})

        body = json.loads(request.content.decode("utf-8"))
        chat_calls.append((url, body))
        if body["model"] == "models/gemini-2.5-flash" and alias_fail_primary["enabled"]:
            return httpx.Response(503, json={"error": {"message": "temporary outage"}})
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-phase",
                "object": "chat.completion",
                "model": body["model"],
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "pong"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150},
            },
        )

    app = create_app(config=cfg, env_path=env_file, transport=httpx.MockTransport(handler))
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://gateway.local",
        ) as client:
            admin_h = {"Authorization": "Bearer phase-admin-key-001"}
            client_a = {"Authorization": "Bearer phase-client-key-a"}
            client_b = {"Authorization": "Bearer phase-client-key-b"}

            # Virtual alias appears in /v1/models and falls back from Gemini 503 -> NVIDIA 200.
            models_resp = await client.get("/v1/models", headers=client_a)
            assert models_resp.status_code == 200
            assert any(m["id"] == "fast-pool" for m in models_resp.json()["data"])

            alias_resp = await client.post(
                "/v1/chat/completions",
                headers=client_a,
                json={
                    "model": "fast-pool",
                    "messages": [{"role": "user", "content": "ping"}],
                    "temperature": 0,
                },
            )
            assert alias_resp.status_code == 200
            assert alias_resp.headers["x-gateway-provider"] == "nvidia"
            assert alias_resp.headers["x-gateway-cache"] == "MISS"

            # Same principal hits exact cache with zero extra upstream call.
            calls_before_hit = len(chat_calls)
            cache_hit = await client.post(
                "/v1/chat/completions",
                headers=client_a,
                json={
                    "model": "fast-pool",
                    "messages": [{"role": "user", "content": "ping"}],
                    "temperature": 0,
                },
            )
            assert cache_hit.status_code == 200
            assert cache_hit.headers["x-gateway-cache"] == "HIT"
            assert len(chat_calls) == calls_before_hit

            # Different principal is namespace-isolated (cache MISS).
            cache_miss_b = await client.post(
                "/v1/chat/completions",
                headers=client_b,
                json={
                    "model": "fast-pool",
                    "messages": [{"role": "user", "content": "ping"}],
                    "temperature": 0,
                },
            )
            assert cache_miss_b.status_code == 200
            assert cache_miss_b.headers["x-gateway-cache"] == "MISS"

            # USD budget enforcement ($0.05 cap; 100 prompt @ $1000/1M + 50 out @ $2000/1M = $0.20).
            alias_fail_primary["enabled"] = False
            await client.post("/v1/circuits/reset", headers=admin_h, json={})
            tok_resp = await client.post(
                "/v1/tokens",
                headers=admin_h,
                json={"name": "usd-cap", "role": "inference", "lifetime": "short", "max_usd_budget": 0.05},
            )
            assert tok_resp.status_code == 201
            tok_h = {"Authorization": f"Bearer {tok_resp.json()['token']}"}
            first_spend = await client.post(
                "/v1/chat/completions",
                headers=tok_h,
                json={"model": "models/gemini-2.5-flash", "messages": [{"role": "user", "content": "spend"}]},
            )
            assert first_spend.status_code == 200
            blocked_spend = await client.post(
                "/v1/chat/completions",
                headers=tok_h,
                json={"model": "models/gemini-2.5-flash", "messages": [{"role": "user", "content": "over"}]},
            )
            assert blocked_spend.status_code == 429
            assert blocked_spend.json()["error"]["code"] == "budget_exhausted"

            # Cache stats/clear and tamper-evident audit log.
            stats = await client.get("/v1/cache/stats", headers=admin_h)
            assert stats.status_code == 200
            assert stats.json()["hits"] >= 1
            assert (await client.post("/v1/cache/clear", headers=admin_h)).status_code == 200

            audit = await client.get("/v1/audit", headers=admin_h)
            assert audit.status_code == 200
            adata = audit.json()
            assert adata["chain"]["valid"] is True
            actions = {entry["action"] for entry in adata["data"]}
            assert {"token.create", "circuits.reset", "cache.clear"}.issubset(actions)


async def test_protocols_dlp_multimodal_batches_and_mcp_proxy(tmp_path: Path) -> None:
    cfg_yaml = _write_phase_yaml(tmp_path, dlp_enabled=True, cache_enabled=False)
    env_file = _write_phase_env(tmp_path)
    cfg = load_config(config_path=cfg_yaml, env_path=env_file, process_env={})

    seen_prompts: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if request.method == "GET" and url.endswith("/models"):
            if "gemini.mock" in url:
                return httpx.Response(200, json={"object": "list", "data": [{"id": "models/gemini-2.5-flash"}]})
            return httpx.Response(200, json={"object": "list", "data": []})
        if "mcp.mock" in url:
            assert request.headers.get("x-minusgateway-hop") == "1"
            assert request.headers.get("authorization") == "Bearer mcp-secret-token-xyz"
            assert "cookie" not in request.headers
            rpc = json.loads(request.content.decode("utf-8"))
            if rpc.get("method") == "tools/list":
                return httpx.Response(
                    200,
                    json={
                        "jsonrpc": "2.0",
                        "id": rpc.get("id"),
                        "result": {
                            "tools": [
                                {"name": "search_docs"},
                                {"name": "read_doc"},
                                {"name": "delete_prod"},
                            ]
                        },
                    },
                )
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": rpc.get("id"), "result": {"ok": True}})
        if url.endswith("/rerank"):
            return httpx.Response(200, json={"results": [{"index": 0, "relevance_score": 0.9}]})
        if url.endswith("/images/generations"):
            return httpx.Response(200, json={"data": [{"url": "https://img.mock/1.png"}]})
        if url.endswith("/audio/transcriptions"):
            return httpx.Response(200, json={"text": "hello audio"})

        body = json.loads(request.content.decode("utf-8"))
        seen_prompts.append(json.dumps(body.get("messages", [])))
        if body.get("stream"):
            sse = (
                b'data: {"id":"cmpl-s","choices":[{"index":0,"delta":{"role":"assistant","content":"hi"}}]}\n\n'
                b'data: {"id":"cmpl-s","choices":[{"index":0,"delta":{},"finish_reason":"stop"}],'
                b'"usage":{"prompt_tokens":3,"completion_tokens":1,"total_tokens":4}}\n\n'
                b"data: [DONE]\n\n"
            )
            return httpx.Response(200, content=sse, headers={"content-type": "text/event-stream"})
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-p3",
                "object": "chat.completion",
                "model": body["model"],
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 4, "completion_tokens": 2, "total_tokens": 6},
            },
        )

    app = create_app(config=cfg, env_path=env_file, transport=httpx.MockTransport(handler))
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://gateway.local",
        ) as client:
            h = {"Authorization": "Bearer phase-client-key-a"}

            # Anthropic /v1/messages non-stream + DLP redaction of email.
            msg_resp = await client.post(
                "/v1/messages",
                headers=h,
                json={
                    "model": "models/gemini-2.5-flash",
                    "max_tokens": 32,
                    "messages": [{"role": "user", "content": "Contact alice@example.com"}],
                },
            )
            assert msg_resp.status_code == 200
            assert msg_resp.json()["type"] == "message"
            assert "alice@example.com" not in seen_prompts[-1]
            assert "[REDACTED_EMAIL]" in seen_prompts[-1]

            # Anthropic /v1/messages streaming SSE.
            async with client.stream(
                "POST",
                "/v1/messages",
                headers=h,
                json={
                    "model": "models/gemini-2.5-flash",
                    "max_tokens": 32,
                    "stream": True,
                    "messages": [{"role": "user", "content": "stream"}],
                },
            ) as sresp:
                assert sresp.status_code == 200
                text = (await sresp.aread()).decode("utf-8")
                assert "message_start" in text
                assert "message_stop" in text

            # OpenAI /v1/responses non-stream + streaming SSE.
            r_resp = await client.post(
                "/v1/responses",
                headers=h,
                json={"model": "models/gemini-2.5-flash", "input": "hello"},
            )
            assert r_resp.status_code == 200
            assert r_resp.json()["object"] == "response"

            async with client.stream(
                "POST",
                "/v1/responses",
                headers=h,
                json={"model": "models/gemini-2.5-flash", "input": "hello", "stream": True},
            ) as rs_resp:
                assert rs_resp.status_code == 200
                rtext = (await rs_resp.aread()).decode("utf-8")
                assert "response.created" in rtext
                assert "response.completed" in rtext

            # /v1/rerank, /v1/images/generations, /v1/audio/transcriptions.
            rr = await client.post(
                "/v1/rerank",
                headers=h,
                json={"model": "models/gemini-2.5-flash", "query": "q", "documents": ["a"]},
            )
            assert rr.status_code == 200 and rr.json()["results"][0]["index"] == 0

            im = await client.post(
                "/v1/images/generations",
                headers=h,
                json={"model": "models/gemini-2.5-flash", "prompt": "cat"},
            )
            assert im.status_code == 200 and im.json()["data"][0]["url"] == "https://img.mock/1.png"

            au = await client.post(
                "/v1/audio/transcriptions",
                headers=h,
                data={"model": "models/gemini-2.5-flash"},
                files={"file": ("clip.wav", b"RIFF0000WAVE", "audio/wav")},
            )
            assert au.status_code == 200 and au.json()["text"] == "hello audio"

            # /v1/batches async execution.
            b_create = await client.post(
                "/v1/batches",
                headers=h,
                json={
                    "endpoint": "/v1/chat/completions",
                    "model": "models/gemini-2.5-flash",
                    "requests": [
                        {"custom_id": "r1", "body": {"messages": [{"role": "user", "content": "one"}]}},
                        {"custom_id": "r2", "body": {"messages": [{"role": "user", "content": "two"}]}},
                    ],
                },
            )
            assert b_create.status_code == 202
            batch_id = b_create.json()["batch_id"]
            job: dict[str, Any] = {}
            for _ in range(50):
                poll = await client.get(f"/v1/batches/{batch_id}", headers=h)
                assert poll.status_code == 200
                job = poll.json()
                if job["status"] in ("completed", "failed"):
                    break
                await asyncio.sleep(0.05)
            assert job["status"] == "completed"
            assert job["completed_requests"] == 2

            # HTTP-only MCP proxy: tools/list filtering, tools/call allow/deny, header stripping.
            mcp_list = await client.post(
                "/v1/mcp/docs",
                headers={**h, "Cookie": "sid=secret"},
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
            )
            assert mcp_list.status_code == 200
            tool_names = [t["name"] for t in mcp_list.json()["result"]["tools"]]
            assert tool_names == ["search_docs", "read_doc"]

            mcp_denied = await client.post(
                "/v1/mcp/docs",
                headers=h,
                json={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "delete_prod"}},
            )
            assert mcp_denied.status_code == 403
            assert mcp_denied.json()["error"]["code"] == "mcp_tool_forbidden"

            mcp_ok = await client.post(
                "/v1/mcp/docs",
                headers=h,
                json={"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "search_docs"}},
            )
            assert mcp_ok.status_code == 200
