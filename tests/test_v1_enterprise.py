"""End-to-end tests for v1.0.0 opt-in enterprise wiring: guardrails, compliance, replay, webhooks, capabilities."""

from __future__ import annotations

import json
import tomllib
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from minusgateway import __version__
from minusgateway.app import create_app
from minusgateway.compliance import AccountComplianceTags
from minusgateway.guardrails import GuardrailPolicy
from minusgateway.models import (
    AccountSlot,
    GatewayConfig,
    LangfuseSettings,
    ModelQuotaSpec,
    ServerSettings,
)
from minusgateway.pricing import ModelPriceSpec
from minusgateway.providers.registry import BUILTIN_PROVIDER_SPECS
from minusgateway.webhooks import BudgetWebhookDispatcher


def _build_v1_cfg(
    tmp_path: Path,
    *,
    guardrails_policy: GuardrailPolicy | None = None,
    account_compliance: dict[str, AccountComplianceTags] | None = None,
    trace_replay_enabled: bool = False,
    budget_webhook_url: str = "",
) -> GatewayConfig:
    spec = BUILTIN_PROVIDER_SPECS["nvidia"]
    return GatewayConfig(
        server=ServerSettings(
            host="127.0.0.1",
            port=8000,
            sqlite_path=str(tmp_path / "v1.db"),
            request_timeout_seconds=10.0,
            stream_total_timeout_seconds=10.0,
            max_failover_attempts=4,
            catalog_ttl_seconds=300.0,
            metrics_enabled=False,
            trace_replay_enabled=trace_replay_enabled,
            trace_replay_success_sample_rate=1.0,
            trace_replay_error_sample_rate=1.0,
            budget_webhook_url=budget_webhook_url,
        ),
        accounts=(
            AccountSlot(
                id="eu-zdr",
                provider="nvidia",
                base_url="https://integrate.api.nvidia.com/v1",
                api_key="nv-eu-zdr",
                quota_group="eu-zdr",
                priority=5,
                source_var="NVIDIA_API_KEY",
            ),
            AccountSlot(
                id="us-free",
                provider="nvidia",
                base_url="https://integrate.api.nvidia.com/v1",
                api_key="nv-us-free",
                quota_group="us-free",
                priority=1,
                is_free_tier=True,
                source_var="NVIDIA_API_KEY",
            ),
        ),
        client_keys=("client-key-v1",),
        admin_keys=("admin-key-v1",),
        langfuse=LangfuseSettings(enabled=False),
        model_limits={"nvidia/test-model": ModelQuotaSpec(rpm=100, tpm=500000, rpd=1000)},
        provider_defaults={"nvidia": ModelQuotaSpec(rpm=100, tpm=500000, rpd=1000)},
        providers={"nvidia": spec},
        model_pricing={
            "nvidia/test-model": ModelPriceSpec(input_per_1m=10.0, output_per_1m=10.0, source="exact")
        },
        guardrails_policy=guardrails_policy,
        account_compliance=account_compliance or {},
    )


def test_version_1_0_0_parity() -> None:
    pyproject = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))
    assert __version__ == "1.0.0"
    assert pyproject["project"]["version"] == "1.0.0"


def test_guardrails_compliance_replay_and_capabilities_end_to_end(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/models":
            return httpx.Response(200, json={"data": [{"id": "nvidia/test-model"}]})
        return httpx.Response(
            200,
            json={
                "id": "chat-v1",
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
                "usage": {"prompt_tokens": 100, "completion_tokens": 10, "total_tokens": 110},
            },
        )

    cfg = _build_v1_cfg(
        tmp_path,
        guardrails_policy=GuardrailPolicy(
            blocked_regexes=(r"FORBIDDEN_SECRET",),
            max_output_tokens=200,
        ),
        account_compliance={
            "eu-zdr": AccountComplianceTags(
                zero_data_retention=True,
                no_training=True,
                region="eu",
                tier="enterprise",
            ),
            "us-free": AccountComplianceTags(
                zero_data_retention=False,
                no_training=False,
                region="us",
                tier="free",
            ),
        },
        trace_replay_enabled=True,
    )
    app = create_app(config=cfg, transport=httpx.MockTransport(handler))
    with TestClient(app) as client:
        h_client = {"Authorization": "Bearer client-key-v1"}
        h_admin = {"Authorization": "Bearer admin-key-v1"}

        caps = client.get("/v1/enterprise/capabilities", headers=h_client)
        assert caps.status_code == 200
        caps_body = caps.json()
        assert caps_body["version"] == "1.0.0"
        assert caps_body["guardrails_enabled"] is True
        assert caps_body["compliance_tagged_accounts"] == 2
        assert caps_body["trace_replay_enabled"] is True

        blocked = client.post(
            "/v1/chat/completions",
            headers=h_client,
            json={
                "model": "nvidia/test-model",
                "messages": [{"role": "user", "content": "leak FORBIDDEN_SECRET"}],
            },
        )
        assert blocked.status_code == 400
        assert blocked.json()["error"]["code"] == "guardrail_violation"

        no_match = client.post(
            "/v1/chat/completions",
            headers={**h_client, "X-MinusGateway-Compliance": "zdr,region=ap"},
            json={
                "model": "nvidia/test-model",
                "messages": [{"role": "user", "content": "hi"}],
            },
        )
        assert no_match.status_code == 403
        assert no_match.json()["error"]["code"] == "compliance_no_eligible_account"

        compliant = client.post(
            "/v1/chat/completions",
            headers={**h_client, "X-MinusGateway-Compliance": "zdr,no-training,no-free,region=eu"},
            json={
                "model": "nvidia/test-model",
                "messages": [{"role": "user", "content": "zdr confidential payload"}],
            },
        )
        assert compliant.status_code == 200
        assert compliant.headers["x-gateway-account"] == "eu-zdr"

        # Non-admin denied replay endpoints; ZDR request must not be persisted to replay.
        assert client.get("/v1/replay/samples", headers=h_client).status_code == 403
        zdr_samples = client.get("/v1/replay/samples", headers=h_admin)
        assert zdr_samples.status_code == 200
        assert zdr_samples.json()["enabled"] is True
        assert zdr_samples.json()["data"] == []

        # Non-ZDR request is recorded with PII redacted.
        replayable = client.post(
            "/v1/chat/completions",
            headers={**h_client, "X-MinusGateway-Compliance": "no-training,no-free,region=eu"},
            json={
                "model": "nvidia/test-model",
                "messages": [{"role": "user", "content": "email bob@example.com"}],
            },
        )
        assert replayable.status_code == 200
        assert replayable.headers["x-gateway-account"] == "eu-zdr"

        samples = client.get("/v1/replay/samples", headers=h_admin)
        assert samples.status_code == 200
        assert samples.json()["enabled"] is True
        assert len(samples.json()["data"]) >= 1
        assert "bob@example.com" not in json.dumps(samples.json()["data"])
        assert "zdr confidential payload" not in json.dumps(samples.json()["data"])

        fixtures = client.get("/v1/replay/fixtures", headers=h_admin)
        assert fixtures.status_code == 200
        assert fixtures.json()["enabled"] is True
        assert len(fixtures.json()["data"]) >= 1


def test_budget_webhook_fires_via_router_on_token_usage(tmp_path: Path) -> None:
    webhook_events: list[dict[str, object]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/models":
            return httpx.Response(200, json={"data": [{"id": "nvidia/test-model"}]})
        if request.url.host == "hooks.example.test":
            webhook_events.append(json.loads(request.content.decode("utf-8")))
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(
            200,
            json={
                "id": "chat-wh",
                "object": "chat.completion",
                "created": 1700000000,
                "model": "nvidia/test-model",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 50000, "completion_tokens": 40000, "total_tokens": 90000},
            },
        )

    cfg = _build_v1_cfg(tmp_path)
    app = create_app(config=cfg, transport=httpx.MockTransport(handler))
    with TestClient(app) as client:
        dispatcher = BudgetWebhookDispatcher(
            "https://hooks.example.test/budget",
            signing_secret="whsec-test",
            transport=httpx.MockTransport(handler),
        )
        app.state.runtime.router._webhook_dispatcher = dispatcher
        created = client.post(
            "/v1/tokens",
            headers={"Authorization": "Bearer admin-key-v1"},
            json={
                "name": "budget-alert-tok",
                "role": "inference",
                "lifetime": "short",
                "ttl_seconds": 3600,
                "max_usd_budget": 1.0,
            },
        )
        assert created.status_code == 201
        tok_plaintext = created.json()["token"]

        resp = client.post(
            "/v1/chat/completions",
            headers={"Authorization": f"Bearer {tok_plaintext}"},
            json={
                "model": "nvidia/test-model",
                "messages": [{"role": "user", "content": "spend 0.90"}],
            },
        )
        assert resp.status_code == 200
        assert resp.json()["usage"]["cost"] == pytest.approx(0.9)
        assert len(webhook_events) == 1
        assert webhook_events[0]["threshold"] == pytest.approx(0.8)
