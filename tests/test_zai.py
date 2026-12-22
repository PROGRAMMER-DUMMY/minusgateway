"""Hermetic tests for the Z.ai OpenAI-compatible provider (Tier 2 YAML config)."""

from __future__ import annotations

import json
from pathlib import Path

import httpx

from minusgateway.app import create_app
from minusgateway.config import infer_provider_for_model, load_config, normalize_model_for_provider
from minusgateway.pricing import PricingTable
from minusgateway.providers.registry import ProviderRegistry

PROVIDER_SLUG = "zai"
ENV_VAR_NAME = "ZAI_API_KEYS"
DUMMY_KEY_0 = "zai_id0.dummy_secret_0001"
DUMMY_KEY_1 = "zai_id1.dummy_secret_0002"
SAMPLE_MODEL = "glm-4.7-flash"
EXPECTED_HOST = "api.z.ai"


def _write_test_env(tmp_path: Path, *, var_name: str = ENV_VAR_NAME, value: str | None = None) -> Path:
    env_file = tmp_path / ".env"
    key_val = value if value is not None else f"{DUMMY_KEY_0},{DUMMY_KEY_1}"
    env_file.write_text(
        "\n".join(
            [
                'GATEWAY_API_KEY="mgw-zai-client-key"',
                'GATEWAY_SQLITE_PATH=":memory:"',
                'LANGFUSE_ENABLED="false"',
                f'{var_name}="{key_val}"',
            ]
        ),
        encoding="utf-8",
    )
    return env_file


def test_provider_config_normalization_and_adapter(tmp_path: Path) -> None:
    env_file = _write_test_env(tmp_path)
    cfg = load_config(config_path="gateway.yaml", env_path=env_file, process_env={})

    assert cfg.degraded_providers == []
    slots = [acc for acc in cfg.accounts if acc.provider == PROVIDER_SLUG]
    assert len(slots) == 2

    registry = ProviderRegistry(specs=cfg.providers)
    spec = registry.get_spec(PROVIDER_SLUG)
    assert spec is not None
    assert spec.base_url == "https://api.z.ai/api/paas/v4"
    adapter = registry.adapter_for_provider(PROVIDER_SLUG)

    assert infer_provider_for_model(SAMPLE_MODEL, {PROVIDER_SLUG}, registry=registry) == PROVIDER_SLUG
    assert infer_provider_for_model(f"{PROVIDER_SLUG}:{SAMPLE_MODEL}", {PROVIDER_SLUG}, registry=registry) == PROVIDER_SLUG
    canonical = normalize_model_for_provider(PROVIDER_SLUG, f"{PROVIDER_SLUG}:{SAMPLE_MODEL}", registry=registry)
    assert canonical == SAMPLE_MODEL

    models_req = adapter.build_models_request(slots[0], spec)
    assert models_req.method == "GET"
    assert EXPECTED_HOST in models_req.url
    assert "/api/paas/v4/models" in models_req.url
    assert models_req.headers["X-MinusGateway-Hop"] == "1"

    parsed = adapter.parse_models_response(
        {"data": [{"id": canonical, "owned_by": PROVIDER_SLUG}]},
        spec,
    )
    assert len(parsed) == 1
    assert parsed[0].id == canonical
    assert parsed[0].providers == [PROVIDER_SLUG]


def test_provider_single_env_var_and_free_pricing_scope(tmp_path: Path) -> None:
    env_file = _write_test_env(tmp_path, var_name="ZAI_API_KEY", value=DUMMY_KEY_0)
    cfg = load_config(config_path="gateway.yaml", env_path=env_file, process_env={})

    slots = [acc for acc in cfg.accounts if acc.provider == PROVIDER_SLUG]
    assert len(slots) == 1

    pricing = PricingTable(cfg.model_pricing)
    for free_model in ("glm-4.7-flash", "glm-4.5-flash", "glm-4.6v-flash", "glm-4.6V-flash"):
        res = pricing.compute_cost(PROVIDER_SLUG, free_model, prompt_tokens=5000, completion_tokens=1000)
        assert res.cost_source == "free"
        assert res.cost_usd == 0.0

    # Paid variant must stay unconfigured rather than inheriting a free wildcard rate.
    paid = pricing.compute_cost(PROVIDER_SLUG, "glm-4.7-flashx", prompt_tokens=5000, completion_tokens=1000)
    assert paid.cost_source == "unconfigured"


async def test_provider_e2e_mock_transport_and_quota_redaction(tmp_path: Path) -> None:
    env_file = _write_test_env(tmp_path)
    cfg = load_config(config_path="gateway.yaml", env_path=env_file, process_env={})

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and str(request.url).endswith("/models"):
            return httpx.Response(
                200,
                json={"object": "list", "data": [{"id": SAMPLE_MODEL, "owned_by": PROVIDER_SLUG}]},
            )
        token = request.headers.get("Authorization", "").replace("Bearer ", "")
        body = json.loads(request.content.decode("utf-8"))
        if token == DUMMY_KEY_0:
            return httpx.Response(429, json={"error": {"message": "rate limited"}})
        if body.get("stream"):
            sse = (
                b'data: {"id":"chatcmpl-zai-s1","object":"chat.completion.chunk","created":1700000000,'
                b'"model":"glm-4.7-flash","choices":[{"index":0,"delta":{"role":"assistant","content":"ok"}}],'
                b'"usage":{"prompt_tokens":12,"completion_tokens":3,"total_tokens":15}}\n\n'
                b"data: [DONE]\n\n"
            )
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=sse)
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-zai-1",
                "object": "chat.completion",
                "model": body["model"],
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 5, "completion_tokens": 2, "total_tokens": 7},
            },
        )

    app = create_app(config=cfg, transport=httpx.MockTransport(handler))
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://gateway.local",
        ) as client:
            headers = {"Authorization": "Bearer mgw-zai-client-key"}
            models_resp = await client.get("/v1/models", headers=headers)
            assert models_resp.status_code == 200
            assert any(item["id"] == SAMPLE_MODEL for item in models_resp.json()["data"])

            chat_resp = await client.post(
                "/v1/chat/completions",
                headers=headers,
                json={"model": f"{PROVIDER_SLUG}:{SAMPLE_MODEL}", "messages": [{"role": "user", "content": "hi"}]},
            )
            assert chat_resp.status_code == 200
            assert chat_resp.headers["x-gateway-provider"] == PROVIDER_SLUG
            assert chat_resp.headers["x-gateway-account"] == f"{PROVIDER_SLUG}-1"
            assert chat_resp.json()["usage"]["cost"] == 0.0
            assert chat_resp.json()["usage"]["cost_source"] == "free"

            stream_resp = await client.post(
                "/v1/chat/completions",
                headers=headers,
                json={"model": SAMPLE_MODEL, "messages": [{"role": "user", "content": "hi"}], "stream": True},
            )
            assert stream_resp.status_code == 200
            events = [
                ln.removeprefix("data: ").strip()
                for ln in stream_resp.text.splitlines()
                if ln.startswith("data: ")
            ]
            assert events[-1] == "[DONE]"
            final_usage = json.loads(events[-2])["usage"]
            assert final_usage["prompt_tokens"] == 12
            assert final_usage["completion_tokens"] == 3
            assert final_usage["cost"] == 0.0
            assert final_usage["cost_source"] == "free"

            quotas_resp = await client.get("/v1/quotas", headers=headers)
            assert quotas_resp.status_code == 200
            raw_quotas = quotas_resp.text
            assert DUMMY_KEY_0 not in raw_quotas
            assert DUMMY_KEY_1 not in raw_quotas
            assert all("key_fingerprint" in acc for acc in quotas_resp.json()["accounts"])
