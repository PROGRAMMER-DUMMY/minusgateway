"""Unit tests for ProviderRegistry, OpenAICompatAdapter, OpenCode, Cloudflare, and auth safety."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest
from pydantic import ValidationError

from minusgateway.catalog import ModelCatalog
from minusgateway.config import infer_provider_for_model, load_config, normalize_model_for_provider
from minusgateway.models import AccountSlot, ModelQuotaSpec, ProviderSpec
from minusgateway.providers import (
    BUILTIN_ADAPTERS,
    CloudflareAIAdapter,
    GatewayYamlSchema,
    OpenAICompatAdapter,
    ProviderAdapter,
    ProviderRegistry,
)
from minusgateway.security import SSRFBlockedError


def test_yaml_schema_rejects_typos_and_unknown_protocol(tmp_path: Path) -> None:
    assert "openai-compat" in BUILTIN_ADAPTERS

    bad_server_yaml = tmp_path / "bad_server.yaml"
    bad_server_yaml.write_text("server:\n  hosst: '127.0.0.1'\n", encoding="utf-8")
    with pytest.raises(ValidationError):
        load_config(config_path=bad_server_yaml, env_path=None, process_env={"GATEWAY_API_KEY": "mgw-test"})

    bad_adapter_class_yaml = tmp_path / "bad_rce.yaml"
    bad_adapter_class_yaml.write_text(
        "\n".join(
            [
                "providers:",
                "  custom:",
                "    protocol: openai-compat",
                "    adapter_class: os:system",
                "    base_url: https://api.custom.example/v1",
            ]
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValidationError):
        load_config(config_path=bad_adapter_class_yaml, env_path=None, process_env={"GATEWAY_API_KEY": "mgw-test"})

    unknown_proto_yaml = tmp_path / "bad_proto.yaml"
    unknown_proto_yaml.write_text(
        "\n".join(
            [
                "providers:",
                "  custom:",
                "    protocol: unknown-protocol",
                "    base_url: https://api.custom.example/v1",
            ]
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValidationError):
        load_config(config_path=unknown_proto_yaml, env_path=None, process_env={"GATEWAY_API_KEY": "mgw-test"})

    with pytest.raises(ValidationError):
        GatewayYamlSchema.model_validate({"model_limits": {"m1": {"rmp": 10}}})


def test_shipped_gateway_yaml_validates_with_opencode_and_cloudflare() -> None:
    cfg = load_config(
        config_path="gateway.yaml",
        env_path=None,
        process_env={"GATEWAY_API_KEY": "mgw-shipped-test"},
    )
    assert cfg.server.max_failover_attempts == 24
    assert "opencode" in cfg.providers
    assert "cloudflare" in cfg.providers
    assert cfg.providers["opencode"].defaults == ModelQuotaSpec(
        rpm=20,
        tpm=200000,
        rpd=200,
        context_window=200000,
    )
    assert cfg.providers["cloudflare"].defaults == ModelQuotaSpec(
        rpm=300,
        tpm=250000,
        rpd=1000,
        context_window=131072,
    )


def test_openai_compat_adapter_auth_normalization_ssrf_and_stream_options() -> None:
    adapter = OpenAICompatAdapter()
    assert isinstance(adapter, ProviderAdapter)

    gemini_spec = ProviderRegistry.builtin().get_spec("gemini")
    assert gemini_spec is not None
    assert adapter.normalize_model_id("gemini-2.5-flash", gemini_spec) == "models/gemini-2.5-flash"
    assert adapter.normalize_model_id("gemini:gemini-2.5-flash", gemini_spec) == "models/gemini-2.5-flash"

    slot = AccountSlot(
        id="gemini-0",
        provider="gemini",
        base_url="https://gemini.mock/v1beta/openai/",
        api_key="AIzaMockSecret",
        quota_group="gemini-proj-0",
        headers={"X-Slot-Header": "slot-val"},
    )
    chat_req = adapter.build_chat_request(
        {
            "model": "gemini-2.5-flash",
            "messages": [{"role": "user", "content": "hi"}],
            "stream": True,
            "parallel_tool_calls": True,
            "api_base": "http://169.254.169.254",
            "base_url": "http://127.0.0.1:8000",
            "proxy": "http://evil.proxy:8080",
            "http_proxy": "http://evil.proxy:8080",
        },
        slot,
        gemini_spec,
        "models/gemini-2.5-flash",
        include_stream_usage=True,
    )
    assert chat_req.method == "POST"
    assert chat_req.url == "https://gemini.mock/v1beta/openai/chat/completions"
    assert chat_req.headers["Authorization"] == "Bearer AIzaMockSecret"
    assert chat_req.headers["X-MinusGateway-Hop"] == "1"
    assert chat_req.headers["X-Slot-Header"] == "slot-val"
    assert chat_req.json_body is not None
    assert chat_req.json_body["model"] == "models/gemini-2.5-flash"
    assert chat_req.json_body["stream_options"] == {"include_usage": True}
    assert "parallel_tool_calls" not in chat_req.json_body
    for forbidden in ("api_base", "base_url", "proxy", "http_proxy"):
        assert forbidden not in chat_req.json_body

    no_stream_usage_req = adapter.build_chat_request(
        {
            "model": "gemini-2.5-flash",
            "messages": [{"role": "user", "content": "hi"}],
            "stream": True,
            "stream_options": {"include_usage": True},
        },
        slot,
        gemini_spec,
        "models/gemini-2.5-flash",
        include_stream_usage=False,
    )
    assert no_stream_usage_req.json_body is not None
    assert "stream_options" not in no_stream_usage_req.json_body

    for auth_type, expected_header in (
        ("x-api-key", ("x-api-key", "secret-token")),
        ("api-key", ("api-key", "secret-token")),
    ):
        custom_spec = ProviderSpec(
            slug="custom",
            base_url="https://custom.mock/v1",
            auth_type=auth_type,
            static_headers={"X-Static": "1"},
        )
        custom_slot = AccountSlot(
            id="custom-0",
            provider="custom",
            base_url="https://custom.mock/v1",
            api_key="secret-token",
            quota_group="custom-proj-0",
        )
        headers = adapter.build_headers(custom_slot, custom_spec)
        assert headers[expected_header[0]] == expected_header[1]
        assert headers["X-Static"] == "1"
        assert headers["X-MinusGateway-Hop"] == "1"
        assert "Authorization" not in headers

    none_spec = ProviderSpec(slug="local", base_url="http://127.0.0.1:11434/v1", auth_type="none", allow_local=True)
    none_headers = adapter.build_headers(
        AccountSlot(id="local-0", provider="local", base_url="http://127.0.0.1:11434/v1", api_key="", quota_group="g0"),
        none_spec,
    )
    assert "Authorization" not in none_headers
    assert none_headers["X-MinusGateway-Hop"] == "1"

    parsed = adapter.parse_models_response(
        {"data": [{"id": "big-pickle", "limit": {"context": 200000}}]},
        ProviderRegistry.builtin().get_spec("opencode") or ProviderSpec(slug="opencode"),
    )
    assert len(parsed) == 1
    assert parsed[0].id == "big-pickle"
    assert parsed[0].providers == ["opencode"]
    assert parsed[0].metadata["context_window"] == 200000

    emb_req = adapter.build_embeddings_request(
        {"model": "text-embedding-3-small", "input": "hello", "base_url": "http://127.0.0.1"},
        slot,
        gemini_spec,
        "models/text-embedding-3-small",
    )
    assert emb_req.url == "https://gemini.mock/v1beta/openai/embeddings"
    assert emb_req.headers["X-MinusGateway-Hop"] == "1"
    assert emb_req.json_body == {"model": "models/text-embedding-3-small", "input": "hello"}


def test_opencode_loads_from_dotenv_and_infers_models(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n".join(
            [
                'GATEWAY_API_KEY="mgw-opencode-test"',
                'OPENCODE_API_KEY="oc_sk_1234567890abcd"',
            ]
        ),
        encoding="utf-8",
    )

    cfg = load_config(config_path="gateway.yaml", env_path=env_file, process_env={})
    assert cfg.degraded_providers == []
    assert len(cfg.accounts) == 1
    slot = cfg.accounts[0]
    assert slot.provider == "opencode"
    assert slot.base_url == "https://opencode.ai/inference/v1"
    assert slot.api_key == "oc_sk_1234567890abcd"
    assert slot.source_var == "OPENCODE_API_KEY"
    assert cfg.spec_for("opencode", "big-pickle") == ModelQuotaSpec(
        rpm=20,
        tpm=200000,
        rpd=200,
        context_window=200000,
    )

    available = {"opencode", "openrouter"}
    assert infer_provider_for_model("opencode/gpt-5-nano", available) == "opencode"
    assert infer_provider_for_model("big-pickle", available) == "opencode"
    assert infer_provider_for_model("deepseek-v4.1-flash-free", available) == "opencode"
    assert infer_provider_for_model("meta-llama/llama-3.3-70b-instruct:free", available) == "openrouter"
    assert normalize_model_for_provider("opencode", "opencode:big-pickle") == "big-pickle"


def test_cloudflare_degraded_without_account_id_and_active_with_dotenv_or_os_env(tmp_path: Path) -> None:
    env_missing = tmp_path / "missing.env"
    env_missing.write_text(
        "\n".join(
            [
                'GATEWAY_API_KEY="mgw-cf-test"',
                'CLOUDFLARE_API_KEY="cfut_missing_acct_12345"',
            ]
        ),
        encoding="utf-8",
    )
    cfg_degraded = load_config(config_path="gateway.yaml", env_path=env_missing, process_env={})
    assert cfg_degraded.accounts == []
    assert len(cfg_degraded.degraded_providers) == 1
    assert cfg_degraded.degraded_providers[0].provider == "cloudflare"
    assert cfg_degraded.degraded_providers[0].missing_vars == ("CLOUDFLARE_ACCOUNT_ID",)
    assert cfg_degraded.degraded_providers[0].source_var == "CLOUDFLARE_API_KEY"

    cfg_from_os = load_config(
        config_path="gateway.yaml",
        env_path=env_missing,
        process_env={
            "CLOUDFLARE_ACCOUNT_ID": "acct-os-999",
            "OPENROUTER_API_KEY": "sk-or-must-not-leak",
        },
    )
    assert cfg_from_os.degraded_providers == []
    assert len(cfg_from_os.accounts) == 1
    assert cfg_from_os.accounts[0].provider == "cloudflare"
    assert (
        cfg_from_os.accounts[0].base_url
        == "https://api.cloudflare.com/client/v4/accounts/acct-os-999/ai/v1"
    )
    assert infer_provider_for_model("@cf/meta/llama-3.1-8b-instruct", {"cloudflare"}) == "cloudflare"
    assert infer_provider_for_model("@hf/thebloke/zephyr-7b-beta-awq", {"cloudflare"}) == "cloudflare"

    env_full = tmp_path / "full.env"
    env_full.write_text(
        "\n".join(
            [
                'GATEWAY_API_KEY="mgw-cf-test"',
                'CLOUDFLARE_API_KEY="cfut_full_12345"',
                'CLOUDFLARE_ACCOUNT_ID="acct-dotenv-123"',
            ]
        ),
        encoding="utf-8",
    )
    cfg_from_dotenv = load_config(config_path="gateway.yaml", env_path=env_full, process_env={})
    assert cfg_from_dotenv.degraded_providers == []
    assert len(cfg_from_dotenv.accounts) == 1
    assert (
        cfg_from_dotenv.accounts[0].base_url
        == "https://api.cloudflare.com/client/v4/accounts/acct-dotenv-123/ai/v1"
    )

    cfg_url_override = load_config(
        config_path="gateway.yaml",
        env_path=env_missing,
        process_env={"CLOUDFLARE_BASE_URL": "https://cloudflare.mock/v1"},
    )
    assert cfg_url_override.degraded_providers == []
    assert len(cfg_url_override.accounts) == 1
    assert cfg_url_override.accounts[0].base_url == "https://cloudflare.mock/v1"

    with pytest.raises(SSRFBlockedError):
        load_config(
            config_path="gateway.yaml",
            env_path=env_missing,
            process_env={"CLOUDFLARE_ACCOUNT_ID": "acct/../169.254.169.254"},
        )


def test_non_loopback_bind_requires_configured_client_key_and_loopback_generates_csprng(tmp_path: Path) -> None:
    empty_env = tmp_path / ".env"
    empty_env.write_text('GEMINI_API_KEY="AIzaDummy0001"\n', encoding="utf-8")

    with pytest.raises(ValueError, match="non-loopback"):
        load_config(
            config_path="gateway.yaml",
            env_path=empty_env,
            process_env={"GATEWAY_HOST": "0.0.0.0"},
        )

    non_loopback_yaml = tmp_path / "public.yaml"
    non_loopback_yaml.write_text("server:\n  host: '::'\n", encoding="utf-8")
    with pytest.raises(ValueError, match="non-loopback"):
        load_config(config_path=non_loopback_yaml, env_path=empty_env, process_env={})

    cfg_public_with_key = load_config(
        config_path=non_loopback_yaml,
        env_path=empty_env,
        process_env={"GATEWAY_API_KEY": "mgw-explicit-nonloopback-key"},
    )
    assert cfg_public_with_key.client_keys == {"mgw-explicit-nonloopback-key"}

    cfg_loopback_a = load_config(config_path="gateway.yaml", env_path=empty_env, process_env={})
    cfg_loopback_b = load_config(config_path="gateway.yaml", env_path=empty_env, process_env={})
    assert len(cfg_loopback_a.client_keys) == 1
    assert len(cfg_loopback_b.client_keys) == 1
    key_a = next(iter(cfg_loopback_a.client_keys))
    key_b = next(iter(cfg_loopback_b.client_keys))
    assert key_a.startswith("mgw-dev-")
    assert key_a != "mgw-local-dev-key"
    assert len(key_a) >= 24
    assert key_a != key_b


async def test_cloudflare_ai_adapter_models_search_and_catalog_integration() -> None:
    assert "cloudflare-ai" in BUILTIN_ADAPTERS
    adapter = CloudflareAIAdapter()
    assert isinstance(adapter, ProviderAdapter)

    spec = ProviderRegistry.builtin().get_spec("cloudflare")
    assert spec is not None
    assert spec.protocol == "cloudflare-ai"

    slot = AccountSlot(
        id="cloudflare-0",
        provider="cloudflare",
        protocol="cloudflare-ai",
        base_url="https://api.cloudflare.com/client/v4/accounts/acct-123/ai/v1",
        api_key="cfut_secret_token_9999",
        quota_group="cloudflare-proj-0",
    )
    models_req = adapter.build_models_request(slot, spec)
    assert models_req.method == "GET"
    assert models_req.url == "https://api.cloudflare.com/client/v4/accounts/acct-123/ai/models/search?per_page=100"
    assert models_req.headers["Authorization"] == "Bearer cfut_secret_token_9999"
    assert models_req.headers["X-MinusGateway-Hop"] == "1"

    proxy_slot = AccountSlot(
        id="cloudflare-proxy",
        provider="cloudflare",
        protocol="cloudflare-ai",
        base_url="https://cloudflare.mock/v1",
        api_key="cfut_proxy_0001",
        quota_group="cloudflare-proj-1",
    )
    assert adapter.build_models_request(proxy_slot, spec).url == "https://cloudflare.mock/v1/models"

    parsed = adapter.parse_models_response(
        {
            "success": True,
            "result": [
                {
                    "name": "@cf/meta/llama-3.1-8b-instruct-fast",
                    "description": "Fast Llama 3.1 8B",
                    "task": {"name": "Text Generation"},
                    "properties": [
                        {"property_id": "context_window", "value": "131072"},
                    ],
                },
                {
                    "name": "@cf/baai/bge-base-en-v1.5",
                    "task": {"name": "Text Embeddings"},
                },
            ],
        },
        spec,
    )
    assert [m.id for m in parsed] == [
        "@cf/meta/llama-3.1-8b-instruct-fast",
        "@cf/baai/bge-base-en-v1.5",
    ]
    assert parsed[0].owned_by == "cloudflare"
    assert parsed[0].metadata["context_window"] == 131072
    assert parsed[0].metadata["task"] == "Text Generation"

    fallback_openai = adapter.parse_models_response({"data": [{"id": "@cf/openai/gpt-oss-20b"}]}, spec)
    assert [m.id for m in fallback_openai] == ["@cf/openai/gpt-oss-20b"]

    chat_req = adapter.build_chat_request(
        {"model": "@cf/meta/llama-3.1-8b-instruct-fast", "messages": [{"role": "user", "content": "hi"}]},
        slot,
        spec,
        "@cf/meta/llama-3.1-8b-instruct-fast",
        include_stream_usage=True,
    )
    assert chat_req.url == "https://api.cloudflare.com/client/v4/accounts/acct-123/ai/v1/chat/completions"

    seen_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_urls.append(str(request.url))
        return httpx.Response(
            200,
            json={
                "success": True,
                "result": [
                    {
                        "name": "@cf/meta/llama-3.1-8b-instruct-fast",
                        "task": {"name": "Text Generation"},
                    }
                ],
            },
        )

    catalog = ModelCatalog(registry=ProviderRegistry.builtin())
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        catalog_models = await catalog.ensure_fresh([slot], client, force=True)

    assert seen_urls == [
        "https://api.cloudflare.com/client/v4/accounts/acct-123/ai/models/search?per_page=100"
    ]
    assert "@cf/meta/llama-3.1-8b-instruct-fast" in catalog_models
    assert catalog.resolve("@cf/meta/llama-3.1-8b-instruct-fast", [slot]) == [
        ("cloudflare", "@cf/meta/llama-3.1-8b-instruct-fast")
    ]

