"""End-to-end FastAPI gateway tests for full live model catalog and key rotation."""

from __future__ import annotations

import json
from typing import Any

import httpx

from minusgateway.app import create_app
from minusgateway.catalog import ModelCatalog
from minusgateway.config import load_config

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


def _build_test_config(tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n".join(
            [
                'GATEWAY_API_KEY="mgw-test-key"',
                'GATEWAY_SQLITE_PATH=":memory:"',
                'LANGFUSE_ENABLED="false"',
                'GEMINI_API_URL="https://gemini.mock/v1beta/openai/"',
                'GEMINI_API_KEYS="AIzaMock0,AIzaMock1"',
                'NVIDIA_BASE_URL="https://nvidia.mock/v1"',
                'NVIDIA_API_KEY="nvapi-mock-0, nvapi-mock-1"',
            ]
        ),
        encoding="utf-8",
    )
    return load_config(config_path="gateway.yaml", env_path=env_file, process_env={})


def _mock_models_route(request: httpx.Request) -> httpx.Response | None:
    if request.method == "GET" and str(request.url).endswith("/models"):
        if "gemini.mock" in str(request.url):
            return httpx.Response(200, json={"object": "list", "data": MOCK_GEMINI_MODELS})
        if "nvidia.mock" in str(request.url):
            return httpx.Response(200, json={"object": "list", "data": MOCK_NVIDIA_MODELS})
    return None


async def test_auth_and_full_catalog_exposed_on_v1_models(tmp_path) -> None:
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
            health = await client.get("/health")
            assert health.status_code == 200
            assert health.json()["providers"] == {"gemini": 2, "nvidia": 2}
            assert health.json()["catalog_model_count"] == 7

            no_auth = await client.get("/v1/models")
            assert no_auth.status_code == 401

            bad_auth = await client.get("/v1/models", headers={"Authorization": "Bearer wrong"})
            assert bad_auth.status_code == 401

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


async def test_429_failover_rotates_across_provider_keys_for_selected_model(tmp_path) -> None:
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


async def test_streaming_429_failover_with_gemini_shorthand_model(tmp_path) -> None:
    cfg = _build_test_config(tmp_path)
    calls: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        models_resp = _mock_models_route(request)
        if models_resp is not None:
            return models_resp

        token = request.headers["Authorization"].replace("Bearer ", "")
        body = json.loads(request.content.decode("utf-8"))
        calls.append((token, body["model"]))
        if token == "AIzaMock0":
            return httpx.Response(429, json={"error": {"message": "busy"}})

        sse = (
            'data: {"id":"c1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"role":"assistant","content":"hi "}}]}\n\n'
            'data: {"id":"c1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"there"},"finish_reason":"stop"}],"usage":{"prompt_tokens":8,"completion_tokens":2,"total_tokens":10}}\n\n'
            "data: [DONE]\n\n"
        ).encode("utf-8")
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=sse)

    app = create_app(config=cfg, transport=httpx.MockTransport(handler))
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://gateway.local"
        ) as client:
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
            assert calls == [
                ("AIzaMock0", "models/gemini-4-hydrogen"),
                ("AIzaMock1", "models/gemini-4-hydrogen"),
            ]


async def test_embeddings_endpoint_routes_across_keys(tmp_path) -> None:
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


def test_catalog_resolve_supports_provider_prefix_and_openrouter(tmp_path) -> None:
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
