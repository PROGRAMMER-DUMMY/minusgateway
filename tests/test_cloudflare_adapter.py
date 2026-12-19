"""Tests for Cloudflare Workers AI tool-call normalization, translation, cumulative SSE usage, and pricing."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from minusgateway.app import create_app
from minusgateway.config import load_config
from minusgateway.models import (
    AccountSlot,
    GatewayConfig,
    LangfuseSettings,
    ModelQuotaSpec,
    ServerSettings,
)
from minusgateway.pricing import ModelPriceSpec
from minusgateway.providers.adapters.cloudflare import (
    CloudflareAIAdapter,
    CloudflareToolCallStreamTranslator,
    extract_allowed_tool_names,
    parse_text_tool_calls,
)
from minusgateway.providers.registry import BUILTIN_PROVIDER_SPECS
from minusgateway.sse import _SSEState


class _ChunkedAsyncStream(httpx.AsyncByteStream):
    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = chunks

    async def __aiter__(self):
        for chunk in self._chunks:
            yield chunk

    async def aclose(self) -> None:
        return None


def _build_cf_config(tmp_path: Path) -> GatewayConfig:
    spec = BUILTIN_PROVIDER_SPECS["cloudflare"]
    return GatewayConfig(
        server=ServerSettings(
            host="127.0.0.1",
            port=8000,
            sqlite_path=str(tmp_path / "cf.db"),
            request_timeout_seconds=10.0,
            stream_total_timeout_seconds=10.0,
            max_failover_attempts=2,
            catalog_ttl_seconds=300.0,
            metrics_enabled=False,
        ),
        accounts=(
            AccountSlot(
                id="cloudflare-0",
                provider="cloudflare",
                base_url="https://api.cloudflare.com/client/v4/accounts/acct123/ai/v1",
                api_key="cf-test-key",
                quota_group="cloudflare-0",
                priority=1,
                source_var="CLOUDFLARE_API_KEY",
                protocol="cloudflare-ai",
            ),
        ),
        client_keys=("client-key-123",),
        admin_keys=("admin-key-123",),
        langfuse=LangfuseSettings(enabled=False),
        model_limits={
            "@cf/qwen/qwen2.5-coder-32b-instruct": ModelQuotaSpec(rpm=100, tpm=500000, rpd=1000)
        },
        provider_defaults={"cloudflare": ModelQuotaSpec(rpm=100, tpm=500000, rpd=1000)},
        providers={"cloudflare": spec},
        model_pricing={
            "cloudflare:@cf/qwen/qwen2.5-coder-32b-instruct": ModelPriceSpec(
                input_per_1m=0.66,
                output_per_1m=1.00,
            )
        },
    )


def test_build_chat_request_normalizes_assistant_null_content_without_mutating() -> None:
    adapter = CloudflareAIAdapter()
    slot = AccountSlot(
        id="cloudflare-0",
        provider="cloudflare",
        base_url="https://api.cloudflare.com/client/v4/accounts/acct123/ai/v1",
        api_key="cf-test-key",
        quota_group="cloudflare-0",
        priority=1,
        source_var="CLOUDFLARE_API_KEY",
    )
    payload = {
        "model": "@cf/qwen/qwen2.5-coder-32b-instruct",
        "messages": [
            {"role": "user", "content": "Weather?"},
            {
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    {
                        "id": "call_1",
                        "type": "function",
                        "function": {"name": "get_weather", "arguments": '{"city":"Paris"}'},
                    }
                ],
            },
            {"role": "tool", "tool_call_id": "call_1", "content": "22C"},
        ],
    }

    req = adapter.build_chat_request(
        payload,
        slot,
        BUILTIN_PROVIDER_SPECS["cloudflare"],
        "@cf/qwen/qwen2.5-coder-32b-instruct",
        include_stream_usage=True,
    )
    assert req.json_body is not None
    assert req.json_body["messages"][1]["content"] == ""
    assert payload["messages"][1]["content"] is None


@pytest.mark.parametrize(
    ("raw_text", "expected_prose", "expected_name", "expected_args"),
    [
        ('{"name": "get_weather", "arguments": {"city": "Paris"}}', "", "get_weather", {"city": "Paris"}),
        ('Checking now.\n{"name": "get_weather", "arguments": {"city": "Tokyo"}}', "Checking now.", "get_weather", {"city": "Tokyo"}),
        ('<tools>\n{"name": "get_weather", "arguments": {"city": "Paris"}}\n</tools>', "", "get_weather", {"city": "Paris"}),
        ('Sure!\n<tool_call>{"name": "get_weather", "arguments": "{\\"city\\": \\"Rome\\"}"}</tool_call>', "Sure!", "get_weather", {"city": "Rome"}),
        ('```json\n{"name": "get_weather", "arguments": {"city": "Berlin"}}\n```', "", "get_weather", {"city": "Berlin"}),
    ],
)
def test_parse_text_tool_calls_supported_formats(
    raw_text: str,
    expected_prose: str,
    expected_name: str,
    expected_args: dict[str, Any],
) -> None:
    prose, calls = parse_text_tool_calls(raw_text, frozenset({"get_weather"}))
    assert prose == expected_prose
    assert len(calls) == 1
    assert calls[0]["type"] == "function"
    assert calls[0]["function"]["name"] == expected_name
    assert json.loads(calls[0]["function"]["arguments"]) == expected_args


def test_parse_text_tool_calls_rejects_unlisted_tool_names() -> None:
    raw = '<tools>{"name": "evil_shell", "arguments": {"cmd": "id"}}</tools>'
    prose, calls = parse_text_tool_calls(raw, frozenset({"get_weather"}))
    assert calls == []
    assert prose == raw


def test_stream_translator_passes_through_structured_tool_calls() -> None:
    translator = CloudflareToolCallStreamTranslator(frozenset({"get_weather"}))
    chunk = (
        b'data: {"id":"id-1","created":1700000000,"model":"@cf/qwen/qwen2.5-coder-32b-instruct",'
        b'"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_9",'
        b'"type":"function","function":{"name":"get_weather","arguments":"{}"}}]},"finish_reason":null}]}\n\n'
    )
    out = translator.feed(chunk) + translator.flush()
    events = [json.loads(line[6:]) for line in out.decode("utf-8").splitlines() if line.startswith("data: ")]
    assert events[0]["choices"][0]["delta"]["tool_calls"][0]["id"] == "call_9"


def test_sse_state_preserves_cumulative_prompt_and_reasoning_tokens() -> None:
    state = _SSEState(t_start=0.0)
    state.feed_chunk(
        b'data: {"id":"id-r","created":1700000000,"model":"m","choices":[{"delta":{"content":""}}],'
        b'"usage":{"prompt_tokens":350,"completion_tokens":0,"total_tokens":350}}\n\n'
    )
    state.feed_chunk(
        b'data: {"id":"id-r","created":1700000000,"model":"m","choices":[{"delta":{"content":"ok"}}],'
        b'"usage":{"prompt_tokens":0,"completion_tokens":20,"total_tokens":20,'
        b'"completion_tokens_details":{"reasoning_tokens":12}}}\n\n'
    )
    state.finish_eof()
    final = json.loads(
        state.build_final_usage_chunk_bytes(fallback_id="f", fallback_model="m", cost_usd=0.000251)
        .decode("utf-8")
        .strip()[6:]
    )
    usage = final["usage"]
    assert usage["prompt_tokens"] == 350
    assert usage["completion_tokens"] == 20
    assert usage["total_tokens"] == 370
    assert usage["prompt_tokens_details"]["cached_tokens"] == 0
    assert usage["completion_tokens_details"]["reasoning_tokens"] == 12
    assert usage["cost"] == pytest.approx(0.000251)


def test_cloudflare_streaming_tool_calls_usage_and_cost_end_to_end(tmp_path: Path) -> None:
    seen_upstream: list[dict[str, Any]] = []
    chunks = [
        b'data: {"id":"cf-1","created":1700000100,"model":"@cf/qwen/qwen2.5-coder-32b-instruct","choices":[{"index":0,"delta":{"role":"assistant","content":""},"finish_reason":null}],"usage":{"prompt_tokens":350,"completion_tokens":0,"total_tokens":350,"prompt_tokens_details":{"cached_tokens":0}}}\n\n',
        b'data: {"id":"cf-1","created":1700000100,"model":"@cf/qwen/qwen2.5-coder-32b-instruct","choices":[{"index":0,"delta":{"content":"Sure, checking. <tools>\\n{\\"name\\": \\"get_"}}],"usage":{"prompt_tokens":0,"completion_tokens":10,"total_tokens":10,"prompt_tokens_details":{"cached_tokens":0}}}\n\n',
        b'data: {"id":"cf-1","created":1700000100,"model":"@cf/qwen/qwen2.5-coder-32b-instruct","choices":[{"index":0,"delta":{"content":"weather\\", \\"arguments\\": {\\"city\\": \\"Paris\\"}}\\n</tools>"}}],"usage":{"prompt_tokens":0,"completion_tokens":15,"total_tokens":15,"prompt_tokens_details":{"cached_tokens":0}}}\n\n',
        b'data: {"id":"cf-1","created":1700000100,"model":"@cf/qwen/qwen2.5-coder-32b-instruct","choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0,"prompt_tokens_details":{"cached_tokens":0}}}\n\n',
        b"data: [DONE]\n\n",
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        if "/models" in request.url.path:
            return httpx.Response(
                200,
                json={"data": [{"id": "@cf/qwen/qwen2.5-coder-32b-instruct"}]},
            )
        if request.url.path.endswith("/chat/completions"):
            seen_upstream.append(json.loads(request.content.decode("utf-8")))
            return httpx.Response(
                200,
                headers={"content-type": "text/event-stream"},
                stream=_ChunkedAsyncStream(chunks),
            )
        return httpx.Response(404)

    app = create_app(config=_build_cf_config(tmp_path), transport=httpx.MockTransport(handler))
    with TestClient(app) as client:
        resp = client.post(
            "/v1/chat/completions",
            headers={"Authorization": "Bearer client-key-123"},
            json={
                "model": "@cf/qwen/qwen2.5-coder-32b-instruct",
                "messages": [
                    {"role": "user", "content": "Weather?"},
                    {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "call_0",
                                "type": "function",
                                "function": {"name": "get_weather", "arguments": '{"city":"NYC"}'},
                            }
                        ],
                    },
                    {"role": "tool", "tool_call_id": "call_0", "content": "15C"},
                    {"role": "user", "content": "Now Paris."},
                ],
                "tools": [
                    {
                        "type": "function",
                        "function": {
                            "name": "get_weather",
                            "parameters": {"type": "object", "properties": {"city": {"type": "string"}}},
                        },
                    }
                ],
                "stream": True,
            },
        )
        assert resp.status_code == 200
        assert seen_upstream[0]["messages"][1]["content"] == ""

        data_lines = [line[6:].strip() for line in resp.text.splitlines() if line.startswith("data: ")]
        assert data_lines[-1] == "[DONE]"
        events = [json.loads(line) for line in data_lines[:-1]]

        tool_events = [e for e in events if e.get("choices") and e["choices"][0].get("delta", {}).get("tool_calls")]
        assert len(tool_events) == 1
        tc = tool_events[0]["choices"][0]["delta"]["tool_calls"][0]
        assert tc["function"]["name"] == "get_weather"
        assert json.loads(tc["function"]["arguments"]) == {"city": "Paris"}

        finish_events = [e for e in events if e.get("choices") and e["choices"][0].get("finish_reason")]
        assert finish_events[-1]["choices"][0]["finish_reason"] == "tool_calls"

        prose_events = [e for e in events if e.get("choices") and e["choices"][0].get("delta", {}).get("content")]
        assert prose_events[0]["choices"][0]["delta"]["content"] == "Sure, checking."

        final_usage = events[-1]["usage"]
        assert final_usage["prompt_tokens"] == 350
        assert final_usage["completion_tokens"] == 15
        assert final_usage["total_tokens"] == 365
        assert final_usage["prompt_tokens_details"]["cached_tokens"] == 0
        expected_cost = round((350 * 0.66 + 15 * 1.00) / 1_000_000.0, 10)
        assert final_usage["cost"] == pytest.approx(expected_cost)


def test_cloudflare_non_stream_tool_call_normalization() -> None:
    adapter = CloudflareAIAdapter()
    allowed = extract_allowed_tool_names([{"type": "function", "function": {"name": "get_weather"}}])
    data = {
        "choices": [
            {
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": '{"name": "get_weather", "arguments": {"city": "London"}}',
                },
                "finish_reason": "stop",
            }
        ]
    }
    normalized = adapter.normalize_chat_response(data, allowed)
    choice = normalized["choices"][0]
    assert choice["finish_reason"] == "tool_calls"
    assert choice["message"]["content"] is None
    assert choice["message"]["tool_calls"][0]["function"]["name"] == "get_weather"


def test_repo_gateway_yaml_loads_configured_pricing() -> None:
    cfg = load_config(config_path=Path("gateway.yaml"), env_path=Path(".env"))
    assert "cloudflare:@cf/qwen/qwen2.5-coder-32b-instruct" in cfg.model_pricing
    assert "nvidia:nvidia/nemotron-3.5-super-vl-120b-a12b" in cfg.model_pricing
