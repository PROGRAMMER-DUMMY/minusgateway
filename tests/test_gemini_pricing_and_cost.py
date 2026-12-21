"""Regression tests for Gemini pricing resolution and finite numeric usage.cost output."""

from __future__ import annotations

import json
import math
from pathlib import Path

import httpx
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
from minusgateway.pricing import CostResult, PricingTable, enrich_usage_dict
from minusgateway.sse import _SSEState


def test_gateway_yaml_gemini_pricing_matches_eval_v11_models() -> None:
    cfg = load_config(config_path=Path("gateway.yaml"), env_path=None, process_env={})
    pricing = PricingTable(cfg.model_pricing)

    # Exact eval-v11-live-postfix.json token counts: 9,828 prompt / 1,476 completion.
    for model_id in ("models/gemini-3.1-flash-lite", "gemini-3.1-flash-lite"):
        res = pricing.compute_cost(
            "gemini",
            model_id,
            prompt_tokens=9828,
            completion_tokens=1476,
        )
        assert res.cost_source == "estimated"
        assert math.isfinite(res.cost_usd)
        assert res.cost_usd == 0.004671

    res_35 = pricing.compute_cost(
        "gemini",
        "models/gemini-3.5-flash-lite",
        prompt_tokens=1000,
        completion_tokens=200,
        cached_tokens=500,
    )
    assert res_35.cost_source == "estimated"
    assert math.isfinite(res_35.cost_usd)
    assert res_35.cost_usd == 0.000665


def test_cost_sanitization_rejects_nan_inf_negative_in_json_and_sse() -> None:
    for bad_val in (float("nan"), float("inf"), float("-inf"), -0.5):
        enriched = enrich_usage_dict(
            {"usage": {"prompt_tokens": 10, "completion_tokens": 5}},
            prompt_tokens=10,
            completion_tokens=5,
            cost_result=CostResult(bad_val, "estimated"),
        )
        cost = enriched["usage"]["cost"]
        assert type(cost) is float
        assert cost == 0.0

        state = _SSEState(t_start=0.0)
        state.prompt_tokens = 10
        state.completion_tokens = 5
        chunk = state.build_final_usage_chunk_bytes(
            fallback_id="id-1",
            fallback_model="models/gemini-3.1-flash-lite",
            cost_usd=bad_val,
            cost_source="estimated",
        )
        parsed = json.loads(chunk.decode("utf-8").removeprefix("data: ").strip())
        assert type(parsed["usage"]["cost"]) is float
        assert parsed["usage"]["cost"] == 0.0
        assert parsed["usage"]["prompt_tokens"] == 10
        assert parsed["usage"]["completion_tokens"] == 5


def test_gemini_streaming_and_non_streaming_emit_numeric_usage_cost(tmp_path: Path) -> None:
    yaml_cfg = load_config(config_path=Path("gateway.yaml"), env_path=None, process_env={})

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/models"):
            return httpx.Response(
                200,
                json={"data": [{"id": "models/gemini-3.1-flash-lite"}]},
            )
        payload = json.loads(request.content.decode("utf-8"))
        if payload.get("stream"):
            sse = (
                b'data: {"id":"g1","object":"chat.completion.chunk","created":1700000000,'
                b'"model":"models/gemini-3.1-flash-lite","choices":[{"index":0,'
                b'"delta":{"role":"assistant","content":"OK"}}],'
                b'"usage":{"prompt_tokens":9828,"completion_tokens":1476,"total_tokens":11304}}\n\n'
                b"data: [DONE]\n\n"
            )
            return httpx.Response(
                200,
                headers={"content-type": "text/event-stream"},
                content=sse,
            )
        return httpx.Response(
            200,
            json={
                "id": "g2",
                "object": "chat.completion",
                "created": 1700000000,
                "model": "models/gemini-3.1-flash-lite",
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": "OK"},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {
                    "prompt_tokens": 9828,
                    "completion_tokens": 1476,
                    "total_tokens": 11304,
                },
            },
        )

    cfg = GatewayConfig(
        server=ServerSettings(sqlite_path=str(tmp_path / "gw.db"), max_failover_attempts=1),
        client_keys={"client-key-gemini"},
        admin_keys={"admin-key-gemini"},
        accounts=[
            AccountSlot(
                id="gemini-0",
                provider="gemini",
                base_url="https://generativelanguage.googleapis.com/v1beta/openai",
                api_key="AIzaMockGeminiKey00001",
                quota_group="gemini-g0",
            )
        ],
        provider_defaults={"gemini": ModelQuotaSpec(rpm=100, tpm=250000, rpd=1000)},
        model_limits={},
        langfuse=LangfuseSettings(),
        model_pricing=yaml_cfg.model_pricing,
    )
    app = create_app(config=cfg, transport=httpx.MockTransport(handler))
    with TestClient(app) as client:
        h = {"Authorization": "Bearer client-key-gemini"}

        non_stream = client.post(
            "/v1/chat/completions",
            headers=h,
            json={
                "model": "models/gemini-3.1-flash-lite",
                "messages": [{"role": "user", "content": "OK"}],
                "stream": False,
            },
        )
        assert non_stream.status_code == 200
        usage_ns = non_stream.json()["usage"]
        assert usage_ns["prompt_tokens"] == 9828
        assert usage_ns["completion_tokens"] == 1476
        assert isinstance(usage_ns["cost"], (int, float))
        assert math.isfinite(usage_ns["cost"]) and usage_ns["cost"] == 0.004671
        assert usage_ns["cost_source"] == "estimated"

        stream_resp = client.post(
            "/v1/chat/completions",
            headers=h,
            json={
                "model": "models/gemini-3.1-flash-lite",
                "messages": [{"role": "user", "content": "OK"}],
                "stream": True,
            },
        )
        assert stream_resp.status_code == 200
        events = [
            line.removeprefix("data: ").strip()
            for line in stream_resp.text.splitlines()
            if line.startswith("data: ")
        ]
        assert events[-1] == "[DONE]"
        final_chunk = json.loads(events[-2])
        usage_s = final_chunk["usage"]
        assert usage_s["prompt_tokens"] == 9828
        assert usage_s["completion_tokens"] == 1476
        assert isinstance(usage_s["cost"], (int, float))
        assert math.isfinite(usage_s["cost"]) and usage_s["cost"] == 0.004671
        assert usage_s["cost_source"] == "estimated"
