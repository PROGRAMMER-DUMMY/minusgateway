"""Hermetic test template for a minusgateway provider using MockTransport and ASGITransport."""

from __future__ import annotations

import json
from pathlib import Path

import httpx

from minusgateway.app import create_app
from minusgateway.config import infer_provider_for_model, load_config, normalize_model_for_provider
from minusgateway.providers.registry import ProviderRegistry

PROVIDER_SLUG = "opencode"
ENV_VAR_NAME = "OPENCODE_API_KEY"
DUMMY_KEY_0 = "oc_sk_template_dummy_0001"
DUMMY_KEY_1 = "oc_sk_template_dummy_0002"
SAMPLE_MODEL = "big-pickle"
EXPECTED_HOST = "opencode.ai"


def _write_test_env(tmp_path: Path) -> Path:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n".join(
            [
                'GATEWAY_API_KEY="mgw-template-client-key"',
                'GATEWAY_SQLITE_PATH=":memory:"',
                'LANGFUSE_ENABLED="false"',
                f'{ENV_VAR_NAME}="{DUMMY_KEY_0},{DUMMY_KEY_1}"',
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
    adapter = registry.adapter_for_provider(PROVIDER_SLUG)

    assert infer_provider_for_model(f"{PROVIDER_SLUG}:{SAMPLE_MODEL}", {PROVIDER_SLUG}, registry=registry) == PROVIDER_SLUG
    canonical = normalize_model_for_provider(PROVIDER_SLUG, f"{PROVIDER_SLUG}:{SAMPLE_MODEL}", registry=registry)

    models_req = adapter.build_models_request(slots[0], spec)
    assert models_req.method == "GET"
    assert EXPECTED_HOST in models_req.url
    assert models_req.headers["X-MinusGateway-Hop"] == "1"

    parsed = adapter.parse_models_response(
        {"data": [{"id": canonical, "owned_by": PROVIDER_SLUG}]},
        spec,
    )
    assert len(parsed) == 1
    assert parsed[0].id == canonical
    assert parsed[0].providers == [PROVIDER_SLUG]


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
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-template-1",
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
            headers = {"Authorization": "Bearer mgw-template-client-key"}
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

            quotas_resp = await client.get("/v1/quotas", headers=headers)
            assert quotas_resp.status_code == 200
            raw_quotas = quotas_resp.text
            assert DUMMY_KEY_0 not in raw_quotas
            assert DUMMY_KEY_1 not in raw_quotas
            assert all("key_fingerprint" in acc for acc in quotas_resp.json()["accounts"])
