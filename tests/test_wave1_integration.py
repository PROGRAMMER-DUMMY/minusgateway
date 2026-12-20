"""End-to-end integration tests for Wave 1: tracing, billing parity, affinity, loop guard, and USD hydration."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from minusgateway.app import create_app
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


class _ChunkedAsyncStream(httpx.AsyncByteStream):
    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = chunks

    async def __aiter__(self):
        for chunk in self._chunks:
            yield chunk

    async def aclose(self) -> None:
        return None


def _build_wave1_config(
    tmp_path: Path,
    *,
    routing_strategy: str = "headroom",
    loop_guard_enabled: bool = False,
    loop_guard_max_repeats: int = 3,
    accounts: tuple[AccountSlot, ...] | None = None,
    model_pricing: dict[str, ModelPriceSpec] | None = None,
    response_cache_enabled: bool = False,
) -> GatewayConfig:
    spec = BUILTIN_PROVIDER_SPECS["nvidia"]
    default_accounts = accounts or (
        AccountSlot(
            id="nvidia-0",
            provider="nvidia",
            base_url="https://integrate.api.nvidia.com/v1",
            api_key="nv-test-0",
            quota_group="nvidia-0",
            priority=1,
            source_var="NVIDIA_API_KEY",
        ),
    )
    return GatewayConfig(
        server=ServerSettings(
            host="127.0.0.1",
            port=8000,
            sqlite_path=str(tmp_path / "wave1.db"),
            request_timeout_seconds=10.0,
            stream_total_timeout_seconds=10.0,
            max_failover_attempts=4,
            catalog_ttl_seconds=300.0,
            metrics_enabled=False,
            routing_strategy=routing_strategy,
            loop_guard_enabled=loop_guard_enabled,
            loop_guard_max_repeats=loop_guard_max_repeats,
            response_cache_enabled=response_cache_enabled,
        ),
        accounts=default_accounts,
        client_keys=("client-key-wave1",),
        admin_keys=("admin-key-wave1",),
        langfuse=LangfuseSettings(enabled=False),
        model_limits={"nvidia/test-model": ModelQuotaSpec(rpm=100, tpm=500000, rpd=1000)},
        provider_defaults={"nvidia": ModelQuotaSpec(rpm=100, tpm=500000, rpd=1000)},
        providers={"nvidia": spec},
        model_pricing=model_pricing
        if model_pricing is not None
        else {
            "nvidia/test-model": ModelPriceSpec(
                input_per_1m=1.0,
                output_per_1m=2.0,
                source="estimated",
            )
        },
    )


def test_nonstream_and_stream_billing_parity_and_cost_source(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/models":
            return httpx.Response(200, json={"data": [{"id": "nvidia/test-model"}]})
        if request.url.path == "/v1/chat/completions":
            body = json.loads(request.content.decode("utf-8"))
            if body.get("stream"):
                chunks = [
                    b'data: {"id":"s1","created":1700000000,"model":"nvidia/test-model","choices":[{"index":0,"delta":{"content":"hi"}}]}\n\n',
                    b'data: {"id":"s1","created":1700000000,"model":"nvidia/test-model","choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":100,"completion_tokens":50,"total_tokens":150,"completion_tokens_details":{"reasoning_tokens":10}}}\n\n',
                    b"data: [DONE]\n\n",
                ]
                return httpx.Response(
                    200,
                    headers={"content-type": "text/event-stream"},
                    stream=_ChunkedAsyncStream(chunks),
                )
            return httpx.Response(
                200,
                json={
                    "id": "n1",
                    "object": "chat.completion",
                    "created": 1700000000,
                    "model": "nvidia/test-model",
                    "choices": [
                        {
                            "index": 0,
                            "message": {"role": "assistant", "content": "ok"},
                            "finish_reason": "stop",
                        }
                    ],
                    "usage": {
                        "prompt_tokens": 1000,
                        "completion_tokens": 500,
                        "total_tokens": 1500,
                        "completion_tokens_details": {"reasoning_tokens": 40},
                    },
                },
            )
        return httpx.Response(404)

    app = create_app(config=_build_wave1_config(tmp_path), transport=httpx.MockTransport(handler))
    with TestClient(app) as client:
        ns_resp = client.post(
            "/v1/chat/completions",
            headers={
                "Authorization": "Bearer client-key-wave1",
                "traceparent": "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                "X-MinusGateway-Session-Id": "sess_abc",
            },
            json={
                "model": "nvidia/test-model",
                "messages": [{"role": "user", "content": "hello"}],
            },
        )
        assert ns_resp.status_code == 200
        ns_usage = ns_resp.json()["usage"]
        assert ns_usage["cost"] == pytest.approx(0.002)
        assert ns_usage["cost_source"] == "estimated"
        assert ns_usage["prompt_tokens_details"]["cached_tokens"] == 0
        assert ns_usage["completion_tokens_details"]["reasoning_tokens"] == 40

        st_resp = client.post(
            "/v1/chat/completions",
            headers={"Authorization": "Bearer client-key-wave1"},
            json={
                "model": "nvidia/test-model",
                "messages": [{"role": "user", "content": "hello"}],
                "stream": True,
            },
        )
        assert st_resp.status_code == 200
        data_events = [
            line[6:].strip()
            for line in st_resp.text.splitlines()
            if line.startswith("data: ")
        ]
        assert data_events[-1] == "[DONE]"
        final_chunk = json.loads(data_events[-2])
        st_usage = final_chunk["usage"]
        assert st_usage["cost"] == pytest.approx(0.0002)
        assert st_usage["cost_source"] == "estimated"
        assert st_usage["completion_tokens_details"]["reasoning_tokens"] == 10


def test_loop_guard_blocks_repeated_identical_session_turns(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/models":
            return httpx.Response(200, json={"data": [{"id": "nvidia/test-model"}]})
        return httpx.Response(
            200,
            json={
                "id": "n1",
                "object": "chat.completion",
                "created": 1700000000,
                "model": "nvidia/test-model",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 5, "completion_tokens": 1, "total_tokens": 6},
            },
        )

    cfg = _build_wave1_config(tmp_path, loop_guard_enabled=True, loop_guard_max_repeats=3)
    app = create_app(config=cfg, transport=httpx.MockTransport(handler))
    with TestClient(app) as client:
        req_kwargs = {
            "headers": {
                "Authorization": "Bearer client-key-wave1",
                "X-MinusGateway-Session-Id": "run-loop-1",
            },
            "json": {
                "model": "nvidia/test-model",
                "messages": [{"role": "user", "content": "same prompt"}],
            },
        }
        assert client.post("/v1/chat/completions", **req_kwargs).status_code == 200
        assert client.post("/v1/chat/completions", **req_kwargs).status_code == 200
        blocked = client.post("/v1/chat/completions", **req_kwargs)
        assert blocked.status_code == 429
        assert blocked.json()["error"]["code"] == "agent_loop_detected"


def test_free_then_paid_routing_prefers_free_tier_account(tmp_path: Path) -> None:
    accounts = (
        AccountSlot(
            id="paid-0",
            provider="nvidia",
            base_url="https://integrate.api.nvidia.com/v1",
            api_key="nv-paid-0",
            quota_group="paid-0",
            priority=1,
            is_free_tier=False,
            source_var="NVIDIA_API_KEY",
        ),
        AccountSlot(
            id="free-0",
            provider="nvidia",
            base_url="https://integrate.api.nvidia.com/v1",
            api_key="nv-free-0",
            quota_group="free-0",
            priority=5,
            is_free_tier=True,
            source_var="NVIDIA_API_KEY",
        ),
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/models":
            return httpx.Response(200, json={"data": [{"id": "nvidia/test-model"}]})
        return httpx.Response(
            200,
            json={
                "id": "n1",
                "object": "chat.completion",
                "created": 1700000000,
                "model": "nvidia/test-model",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 5, "completion_tokens": 1, "total_tokens": 6},
            },
        )

    cfg = _build_wave1_config(tmp_path, routing_strategy="free_then_paid", accounts=accounts)
    app = create_app(config=cfg, transport=httpx.MockTransport(handler))
    with TestClient(app) as client:
        resp = client.post(
            "/v1/chat/completions",
            headers={
                "Authorization": "Bearer client-key-wave1",
                "X-MinusGateway-Session-Id": "sess-tier",
            },
            json={
                "model": "nvidia/test-model",
                "messages": [{"role": "user", "content": "hello"}],
            },
        )
        assert resp.status_code == 200
        assert resp.headers["x-gateway-account"] == "free-0"


async def test_max_usd_budget_hydrated_in_auth_record_and_reload(tmp_path: Path) -> None:
    ledger = QuotaLedger(sqlite_path=str(tmp_path / "usd.db"))
    try:
        created = await ledger.create_api_token(
            name="usd-cap",
            role="inference",
            lifetime_kind="long",
            ttl_seconds=None,
            max_usd_budget=1.25,
        )
        assert created["_auth_record"]["max_usd_budget"] == pytest.approx(1.25)

        loaded = ledger.load_active_tokens_sync()
        assert len(loaded) == 1
        assert loaded[0]["max_usd_budget"] == pytest.approx(1.25)

        principal = ledger.verify_and_record_dynamic_token_sync(created["token"])
        assert principal is not None
        assert principal.max_usd_budget == pytest.approx(1.25)
    finally:
        ledger.close()
