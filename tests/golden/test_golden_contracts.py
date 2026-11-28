"""Immutable golden acceptance contracts for minusgateway wire formats and safety invariants."""

from __future__ import annotations

import json
from pathlib import Path

import httpx

from minusgateway.app import create_app
from minusgateway.config import load_config
from minusgateway.security import SSRFBlockedError, scrub_secrets, validate_provider_url


def _golden_config(tmp_path: Path):
    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n".join(
            [
                'GATEWAY_API_KEY="mgw-golden-test-key"',
                'GATEWAY_SQLITE_PATH=":memory:"',
                'LANGFUSE_ENABLED="false"',
                'GEMINI_API_URL="https://gemini.mock/v1beta/openai/"',
                'GEMINI_API_KEYS="AIzaGoldenKey00001"',
                'NVIDIA_BASE_URL="https://nvidia.mock/v1"',
                'NVIDIA_API_KEY="nvapi-golden-key-0001"',
            ]
        ),
        encoding="utf-8",
    )
    return load_config(config_path="gateway.yaml", env_path=env_file, process_env={})


def test_golden_secret_scrubbing_contract() -> None:
    raw = (
        "Error from https://user:pass@api.example.com/v1?key=AIzaSySecret1234567890 "
        "with nvapi-abc1234567890 cfut_xyz987654321 oc_sk_1234567890abcd Bearer sk-proj-9999999999"
    )
    cleaned = scrub_secrets(raw, known_secrets=["custom-token-secret"])
    assert "AIzaSySecret1234567890" not in cleaned
    assert "nvapi-abc1234567890" not in cleaned
    assert "cfut_xyz987654321" not in cleaned
    assert "oc_sk_1234567890abcd" not in cleaned
    assert "sk-proj-9999999999" not in cleaned
    assert "user:pass" not in cleaned


def test_golden_ssrf_url_guard_contract() -> None:
    assert validate_provider_url("https://api.openai.com/v1") == "https://api.openai.com/v1"
    for bad in (
        "http://api.openai.com/v1",
        "https://169.254.169.254/latest",
        "https://[::127.0.0.1]/v1",
        "https://[64:ff9b::169.254.169.254]/v1",
        "https://127.0.0.1/v1",
        "https://user:pass@api.openai.com/v1",
        "https://api.openai.com/v1#frag",
        "https://0x7f000001/v1",
    ):
        try:
            validate_provider_url(bad, allow_local=False)
        except SSRFBlockedError:
            continue
        raise AssertionError(f"Expected SSRFBlockedError for {bad}")


async def test_golden_openai_wire_contracts(tmp_path: Path) -> None:
    cfg = _golden_config(tmp_path)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and str(request.url).endswith("/models"):
            if "gemini.mock" in str(request.url):
                return httpx.Response(
                    200,
                    json={"object": "list", "data": [{"id": "models/gemini-3.5-flash-lite", "owned_by": "google"}]},
                )
            return httpx.Response(
                200,
                json={"object": "list", "data": [{"id": "nvidia/nemotron-3.5-lightning-30b-a3b", "owned_by": "nvidia"}]},
            )
        body = json.loads(request.content.decode("utf-8"))
        if str(request.url).endswith("/embeddings"):
            return httpx.Response(
                200,
                json={
                    "object": "list",
                    "model": body["model"],
                    "data": [{"object": "embedding", "index": 0, "embedding": [0.5, 0.5]}],
                    "usage": {"prompt_tokens": 3, "total_tokens": 3},
                },
            )
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-golden",
                "object": "chat.completion",
                "model": body["model"],
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 5, "completion_tokens": 1, "total_tokens": 6},
            },
        )

    app = create_app(config=cfg, transport=httpx.MockTransport(handler))
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://gateway.local"
        ) as client:
            headers = {"Authorization": "Bearer mgw-golden-test-key"}
            models = await client.get("/v1/models", headers=headers)
            assert models.status_code == 200
            assert models.json()["object"] == "list"
            assert len(models.json()["data"]) >= 2

            chat = await client.post(
                "/v1/chat/completions",
                headers=headers,
                json={"model": "models/gemini-3.5-flash-lite", "messages": [{"role": "user", "content": "hi"}]},
            )
            assert chat.status_code == 200
            assert chat.json()["choices"][0]["message"]["content"] == "ok"

            emb = await client.post(
                "/v1/embeddings",
                headers=headers,
                json={"model": "models/gemini-embedding-2", "input": "hi"},
            )
            assert emb.status_code == 200
            assert emb.json()["data"][0]["embedding"] == [0.5, 0.5]
