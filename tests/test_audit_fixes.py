"""Regression tests covering code-review fixes across config, auth, ledger, router, CLI, TUI, and Web UI."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import sqlite3
import subprocess
import threading
import tomllib
from typing import Any

import httpx
import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from minusgateway import __version__
from minusgateway import quota_ledger as ql_mod
from minusgateway import router as router_mod
from minusgateway import sse as sse_mod
from minusgateway import token_estimation as te_mod
from minusgateway.app import create_app
from minusgateway.cli import app as cli_app
from minusgateway.config import load_config
from minusgateway.events import GatewayEventBus
from minusgateway.models import ModelQuotaSpec, ProviderSpec
from minusgateway.providers.registry import GatewayYamlSchema, ProviderRegistry
from minusgateway.quota_ledger import (
    QuotaLedger,
    _infer_provider_from_config,
    estimate_request_tokens,
    is_model_scoped_403,
    is_per_account_model_404,
)
from minusgateway.router import collect_known_secrets
from minusgateway.tui.state import (
    _infer_provider_simple,
    _pool_circuit_summary,
    format_circuit_badge,
)

runner = CliRunner()


def _make_mock_transport() -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and str(request.url).endswith("/models"):
            if "gemini.mock" in str(request.url):
                return httpx.Response(
                    200,
                    json={
                        "object": "list",
                        "data": [{"id": "models/gemini-2.5-flash", "owned_by": "google"}],
                    },
                )
            return httpx.Response(
                200,
                json={
                    "object": "list",
                    "data": [{"id": "meta/llama-3.3-70b-instruct", "owned_by": "nvidia"}],
                },
            )
        body = json.loads(request.content.decode("utf-8"))
        if str(request.url).endswith("/embeddings"):
            return httpx.Response(
                200,
                json={
                    "object": "list",
                    "model": body["model"],
                    "data": [{"object": "embedding", "index": 0, "embedding": [0.1, 0.2]}],
                    "usage": {"prompt_tokens": 2, "total_tokens": 2},
                },
            )
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-audit",
                "object": "chat.completion",
                "model": body["model"],
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": "ok"},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 3, "completion_tokens": 1, "total_tokens": 4},
            },
        )

    return httpx.MockTransport(handler)


def _write_env(tmp_path: Path, extra_lines: list[str] | None = None) -> Path:
    db_path = (tmp_path / "quotas.db").as_posix()
    lines = [
        'GATEWAY_API_KEY="plain-client-secret-999"',
        'GATEWAY_ADMIN_KEY="plain-admin-secret-888"',
        f'GATEWAY_SQLITE_PATH="{db_path}"',
        'LANGFUSE_ENABLED="false"',
        'GEMINI_API_URL="https://gemini.mock/v1beta/openai/"',
        'GEMINI_API_KEY="AIzaAuditKey00001"',
        'NVIDIA_BASE_URL="https://nvidia.mock/v1"',
        'NVIDIA_API_KEY="nvapi-audit-key-0001"',
    ]
    if extra_lines:
        lines.extend(extra_lines)
    env_file = tmp_path / ".env"
    env_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return env_file


def test_version_synced_and_yaml_server_settings_and_cidr_validation(tmp_path: Path) -> None:
    pyproject = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))
    assert __version__ == pyproject["project"]["version"]

    cfg_yaml = tmp_path / "gateway.yaml"
    cfg_yaml.write_text(
        "\n".join(
            [
                "server:",
                "  strict_admin_telemetry: true",
                "  http_max_connections: 768",
                '  allowed_local_cidrs: ["10.0.0.0/8"]',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    env_file = _write_env(tmp_path)
    cfg = load_config(config_path=cfg_yaml, env_path=env_file, process_env={})
    assert cfg.server.strict_admin_telemetry is True
    assert cfg.server.http_max_connections == 768
    assert cfg.server.allowed_local_cidrs == ("10.0.0.0/8",)

    env_override = _write_env(
        tmp_path,
        [
            'GATEWAY_STRICT_ADMIN_TELEMETRY="false"',
            'GATEWAY_HTTP_MAX_CONNECTIONS="320"',
        ],
    )
    cfg_env = load_config(config_path=cfg_yaml, env_path=env_override, process_env={})
    assert cfg_env.server.strict_admin_telemetry is False
    assert cfg_env.server.http_max_connections == 320

    with pytest.raises(ValidationError):
        GatewayYamlSchema.model_validate({"server": {"allowed_local_cidrs": ["not-a-cidr"]}})


async def test_offline_revocation_invalidates_cached_unrestricted_dynamic_token(tmp_path: Path) -> None:
    env_file = _write_env(tmp_path)
    cfg = load_config(config_path="gateway.yaml", env_path=env_file, process_env={})
    app = create_app(config=cfg, transport=_make_mock_transport())

    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://gateway.local",
        ) as client:
            admin_headers = {"Authorization": "Bearer plain-admin-secret-888"}
            created = await client.post(
                "/v1/tokens",
                headers=admin_headers,
                json={"name": "unrestricted-admin", "role": "admin", "lifetime": "long"},
            )
            assert created.status_code == 201
            tok_data = created.json()
            dyn_headers = {"Authorization": f"Bearer {tok_data['token']}"}

            assert (await client.get("/v1/models", headers=dyn_headers)).status_code == 200
            assert (await client.get("/v1/quotas", headers=dyn_headers)).status_code == 200
            chat_ok = await client.post(
                "/v1/chat/completions",
                headers=dyn_headers,
                json={
                    "model": "models/gemini-2.5-flash",
                    "messages": [{"role": "user", "content": "hi"}],
                },
            )
            assert chat_ok.status_code == 200

            conn = sqlite3.connect(cfg.server.sqlite_path)
            try:
                conn.execute(
                    "UPDATE api_tokens SET revoked_at = 1700000000.0 WHERE token_id = ?",
                    (tok_data["token_id"],),
                )
                conn.commit()
            finally:
                conn.close()

            assert (await client.get("/v1/models", headers=dyn_headers)).status_code == 401
            assert (await client.get("/v1/quotas", headers=dyn_headers)).status_code == 401
            assert (
                await client.post(
                    "/v1/chat/completions",
                    headers=dyn_headers,
                    json={
                        "model": "models/gemini-2.5-flash",
                        "messages": [{"role": "user", "content": "hi again"}],
                    },
                )
            ).status_code == 401
            health = await client.get("/health", headers=dyn_headers)
            assert health.status_code == 200
            assert "providers" not in health.json()


def test_provider_inference_returns_none_and_respects_aliases(tmp_path: Path) -> None:
    env_file = _write_env(tmp_path)
    cfg = load_config(config_path="gateway.yaml", env_path=env_file, process_env={})
    registry = ProviderRegistry.builtin()

    assert registry.infer_provider("completely-unknown-model-xyz", {"gemini", "nvidia"}) is None
    assert registry.infer_provider("foo/unknown-bar", {"gemini", "nvidia"}) is None
    assert registry.infer_provider("gemini:unknown-model", {"nvidia"}) is None
    assert _infer_provider_from_config("nim:meta/llama-3.3-70b-instruct", cfg, {}) == "nvidia"
    assert _infer_provider_simple("completely-unknown-model-xyz", cfg) is None
    assert _infer_provider_simple("nim:meta/llama-3.3-70b-instruct", cfg) == "nvidia"


async def test_limit_overrides_scoped_per_provider_and_normalized(tmp_path: Path) -> None:
    env_file = _write_env(tmp_path)
    cfg = load_config(config_path="gateway.yaml", env_path=env_file, process_env={})
    ledger = QuotaLedger(sqlite_path=str(tmp_path / "limits.db"))
    try:
        cfg.providers["acme"] = ProviderSpec(
            slug="acme",
            base_url="https://acme.mock/v1",
            defaults=ModelQuotaSpec(rpm=50, tpm=100000, rpd=1000),
        )
        cfg.providers["nim"] = ProviderSpec(
            slug="nim",
            base_url="https://nim.custom/v1",
            defaults=ModelQuotaSpec(rpm=50, tpm=100000, rpd=1000),
        )
        cfg.model_limits["models/gemini-2.5-flash"] = ModelQuotaSpec(rpm=15, tpm=250000, rpd=500)

        await ledger.set_limit_override(
            config=cfg,
            provider="gemini",
            model="gemini-2.5-flash",
            rpm=3,
        )
        assert cfg.spec_for("gemini", "models/gemini-2.5-flash").rpm == 3
        assert cfg.model_limits["models/gemini-2.5-flash"].rpm == 15

        await ledger.set_limit_override(
            config=cfg,
            provider="nvidia",
            model="shared/model",
            rpm=7,
        )
        await ledger.set_limit_override(
            config=cfg,
            provider="acme",
            model="shared/model",
            rpm=19,
        )
        assert cfg.spec_for("nvidia", "shared/model").rpm == 7
        assert cfg.spec_for("acme", "shared/model").rpm == 19

        # Ensure custom provider named 'nim' is preserved during reset_circuit_breakers.
        def _seed_cb() -> None:
            ledger._conn.execute(
                """
                INSERT INTO circuit_breakers (provider, quota_group, model, state, consecutive_failures, open_until, reason)
                VALUES ('nim', 'nim-0', 'custom-m', 'OPEN', 3, 9999999999.0, 'err')
                """
            )

        ledger._executor.submit(_seed_cb).result()
        res = await ledger.reset_circuit_breakers(
            provider="nim",
            known_providers=cfg.providers.keys(),
        )
        assert res["reset_circuits"] == 1
    finally:
        ledger.close()


async def test_malformed_payload_400_adapter_error_releases_lease_and_known_secrets(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env_file = _write_env(tmp_path)
    cfg = load_config(config_path="gateway.yaml", env_path=env_file, process_env={})

    assert estimate_request_tokens({"messages": 123}) > 0
    known = collect_known_secrets(cfg)
    assert "plain-client-secret-999" in known
    assert "plain-admin-secret-888" in known

    app = create_app(config=cfg, transport=_make_mock_transport())
    async with app.router.lifespan_context(app):
        assert "plain-client-secret-999" in app.state.runtime.telemetry._known_secrets
        assert "plain-admin-secret-888" in app.state.runtime.telemetry._known_secrets

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://gateway.local",
        ) as client:
            headers = {"Authorization": "Bearer plain-client-secret-999"}
            bad_chat = await client.post(
                "/v1/chat/completions",
                headers=headers,
                json={"model": "models/gemini-2.5-flash", "messages": 123},
            )
            assert bad_chat.status_code == 400

            bad_tools = await client.post(
                "/v1/chat/completions",
                headers=headers,
                json={"model": "models/gemini-2.5-flash", "messages": [], "tools": "bad"},
            )
            assert bad_tools.status_code == 400

            bad_emb = await client.post(
                "/v1/embeddings",
                headers=headers,
                json={"model": "models/gemini-embedding-2", "input": {"bad": 1}},
            )
            assert bad_emb.status_code == 400

        adapter = app.state.runtime.registry.get_adapter("openai-compat")

        def _boom_chat(*args: Any, **kwargs: Any) -> Any:
            raise RuntimeError("boom chat adapter")

        def _boom_emb(*args: Any, **kwargs: Any) -> Any:
            raise RuntimeError("boom emb adapter")

        monkeypatch.setattr(adapter, "build_chat_request", _boom_chat)
        with pytest.raises(RuntimeError, match="boom chat adapter"):
            await app.state.runtime.router.handle_chat_completions(
                {"model": "models/gemini-2.5-flash", "messages": [{"role": "user", "content": "hi"}]},
            )
        row_count = app.state.runtime.ledger._executor.submit(
            lambda: app.state.runtime.ledger._conn.execute("SELECT COUNT(*) FROM inflight_leases").fetchone()[0]
        ).result()
        assert row_count == 0

        monkeypatch.setattr(adapter, "build_embeddings_request", _boom_emb)
        with pytest.raises(RuntimeError, match="boom emb adapter"):
            await app.state.runtime.router.handle_embeddings(
                {"model": "models/gemini-embedding-2", "input": "hi"},
            )
        row_count_emb = app.state.runtime.ledger._executor.submit(
            lambda: app.state.runtime.ledger._conn.execute("SELECT COUNT(*) FROM inflight_leases").fetchone()[0]
        ).result()
        assert row_count_emb == 0


async def test_sse_boot_id_and_stale_last_event_id_replay(tmp_path: Path) -> None:
    bus = GatewayEventBus()
    bus.publish("request.completed", provider="gemini", status_code=200)
    bus.publish("request.completed", provider="nvidia", status_code=200)
    assert len(bus.replay(last_event_id=999999, tail=10)) == 2

    env_file = _write_env(tmp_path)
    cfg = load_config(config_path="gateway.yaml", env_path=env_file, process_env={})
    app = create_app(config=cfg, transport=_make_mock_transport())
    async with app.router.lifespan_context(app):
        app.state.runtime.event_bus.publish("request.completed", provider="gemini", status_code=200)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://gateway.local",
        ) as client:
            headers = {
                "Authorization": "Bearer plain-admin-secret-888",
                "Last-Event-ID": "999999",
            }
            resp = await client.get("/v1/events?follow=false", headers=headers)
            assert resp.status_code == 200
            assert resp.headers.get("x-minusgateway-boot-id") == app.state.runtime.event_bus.boot_id
            assert "request.completed" in resp.text


def test_provider_add_apply_preserves_yaml_comments(tmp_path: Path) -> None:
    cfg_file = tmp_path / "gateway.yaml"
    cfg_file.write_text(
        "# top-level comment\n"
        "server:\n"
        "  port: 8000  # server port comment\n"
        "providers:\n"
        "  # existing provider comment\n"
        "  opencode:\n"
        "    protocol: openai-compat\n"
        '    base_url: "https://opencode.ai/inference/v1"\n'
        "    defaults:\n"
        "      rpm: 20\n"
        "      tpm: 200000\n"
        "      rpd: 200\n"
        "      context_window: 200000\n"
        "model_limits:\n"
        "  # limits comment\n"
        "  models/gemini-2.5-flash:\n"
        "    rpm: 15\n"
        "    tpm: 250000\n"
        "    rpd: 500\n"
        "    context_window: 1048576\n",
        encoding="utf-8",
    )
    env_file = _write_env(tmp_path)
    res = runner.invoke(
        cli_app,
        [
            "provider",
            "add",
            "--slug",
            "deepinfra",
            "--base-url",
            "https://api.deepinfra.com/v1/openai",
            "--env-var",
            "DEEPINFRA_API_KEYS",
            "--apply",
            "--config-path",
            str(cfg_file),
            "--env-path",
            str(env_file),
        ],
    )
    assert res.exit_code == 0, res.output
    updated_text = cfg_file.read_text(encoding="utf-8")
    assert "# top-level comment" in updated_text
    assert "# server port comment" in updated_text
    assert "# existing provider comment" in updated_text
    assert "# limits comment" in updated_text
    assert "deepinfra:" in updated_text


def test_tui_pool_circuit_summary_distinguishes_degraded() -> None:
    assert _pool_circuit_summary(["OPEN", "CLOSED"], [10.0, 0.0]) == ("DEGRADED", 0.0)
    assert _pool_circuit_summary(["HALF_OPEN", "CLOSED"], [0.0, 0.0]) == ("HALF_OPEN", 0.0)
    assert format_circuit_badge("DEGRADED") == "[!] DEGRADED"


def test_web_js_sse_crlf_split_and_python_literal_serializer() -> None:
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")

    js_source = Path("minusgateway/web/app.js").read_text(encoding="utf-8")
    sse_start = js_source.index("function createSSELineParser(")
    py_start = js_source.index("function toPythonLiteral(")
    py_end = js_source.index("function eventRowDetailText(")
    snippet = js_source[sse_start:py_end]
    assert py_start > sse_start

    script = (
        snippet
        + """
const lines = [];
const parser = createSSELineParser((line) => lines.push(line));
parser.push("data: hello\\r");
parser.push("\\n\\ndata: world\\r\\n\\r\\n");
parser.finish();
const py = toPythonLiteral({
  stream: true,
  retry: false,
  opt: null,
  messages: [{ role: "user", content: "is true and false and null" }],
});
console.log(JSON.stringify({ lines, py }));
"""
    )
    proc = subprocess.run([node, "-e", script], capture_output=True, text=True, check=True)
    out = json.loads(proc.stdout)
    assert out["lines"] == ["data: hello", "", "data: world", ""]
    assert '"stream": True' in out["py"]
    assert '"retry": False' in out["py"]
    assert '"opt": None' in out["py"]
    assert '"is true and false and null"' in out["py"]


def test_auth_ro_executor_is_isolated_from_snapshot_ro_executor(tmp_path: Path) -> None:
    db_path = tmp_path / "iso.db"
    ledger = QuotaLedger(sqlite_path=str(db_path))
    try:
        assert ledger._ro_executor is not None
        assert ledger._auth_ro_executor is not None
        assert ledger._auth_ro_executor is not ledger._ro_executor

        gate = threading.Event()
        entered = threading.Event()

        def _block_ro() -> None:
            entered.set()
            gate.wait(timeout=5.0)

        fut = ledger._ro_executor.submit(_block_ro)
        assert entered.wait(timeout=2.0)
        # Dynamic token state check must complete immediately even while _ro_executor is blocked.
        assert ledger.get_dynamic_token_state_sync("tok_missing_id") is None
        gate.set()
        fut.result(timeout=2.0)
    finally:
        ledger.close()


async def test_cloudflare_model_scoped_403_and_gemini_per_key_404_failover(tmp_path: Path) -> None:
    assert is_model_scoped_403("AiError: Model Agreement: Prior to using this model, you must submit 'agree'")
    assert not is_model_scoped_403("Invalid API key")
    assert is_per_account_model_404(404, "This model models/gemini-2.5-flash-lite is no longer available to new users.")
    assert is_per_account_model_404(404, "Function 'abc': Not found for account 'xyz'")
    assert not is_per_account_model_404(404, "Not found upstream")

    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n".join(
            [
                'GATEWAY_API_KEY="plain-client-secret-999"',
                'GATEWAY_ADMIN_KEY="plain-admin-secret-888"',
                f'GATEWAY_SQLITE_PATH="{(tmp_path / "hetero.db").as_posix()}"',
                'LANGFUSE_ENABLED="false"',
                'GEMINI_API_URL="https://gemini.mock/v1beta/openai/"',
                'GEMINI_API_KEYS="AQ.Ab8NewKey0002,AIzaOldKey00001"',
                'CLOUDFLARE_ACCOUNT_ID="cf-acct-123"',
                'CLOUDFLARE_API_KEY="cfut_test_key_0001"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    cfg = load_config(config_path="gateway.yaml", env_path=env_file, process_env={})

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        auth = request.headers.get("authorization", "")
        if request.method == "GET" and "gemini.mock" in url:
            return httpx.Response(
                200,
                json={
                    "object": "list",
                    "data": [
                        {"id": "models/gemini-2.5-flash-lite", "owned_by": "google"},
                        {"id": "models/gemini-3.5-flash-lite", "owned_by": "google"},
                    ],
                },
            )
        if request.method == "GET" and "cloudflare.com" in url:
            return httpx.Response(
                200,
                json={
                    "result": [
                        {"name": "@cf/meta/llama-3.2-11b-vision-instruct"},
                        {"name": "@cf/openai/gpt-oss-120b"},
                    ]
                },
            )
        body = json.loads(request.content.decode("utf-8"))
        model = body["model"]
        if model == "@cf/meta/llama-3.2-11b-vision-instruct":
            return httpx.Response(
                403,
                json={"errors": [{"message": "AiError: Model Agreement: Prior to using this model, you must submit the prompt 'agree'."}]},
            )
        if model == "models/gemini-2.5-flash-lite" and "AQ.Ab8NewKey0002" in auth:
            return httpx.Response(
                404,
                json={"error": {"code": 404, "message": "This model models/gemini-2.5-flash-lite is no longer available to new users."}},
            )
        if model == "models/gemini-missing-global":
            return httpx.Response(404, json={"error": {"message": "Not found upstream"}})
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-ok",
                "object": "chat.completion",
                "model": model,
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 2, "completion_tokens": 1, "total_tokens": 3},
            },
        )

    app = create_app(config=cfg, transport=httpx.MockTransport(handler))
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://gateway.local",
        ) as client:
            headers = {"Authorization": "Bearer plain-client-secret-999"}

            # Cloudflare model-agreement 403 must NOT cool down the whole Cloudflare account.
            cf_bad = await client.post(
                "/v1/chat/completions",
                headers=headers,
                json={"model": "@cf/meta/llama-3.2-11b-vision-instruct", "messages": [{"role": "user", "content": "hi"}]},
            )
            assert cf_bad.status_code == 403
            cf_good = await client.post(
                "/v1/chat/completions",
                headers=headers,
                json={"model": "@cf/openai/gpt-oss-120b", "messages": [{"role": "user", "content": "hi"}]},
            )
            assert cf_good.status_code == 200

            # Per-key Gemini 404 on gemini-0 (AQ.Ab8NewKey0002) fails over cleanly to gemini-1 (200 OK).
            g_ok = await client.post(
                "/v1/chat/completions",
                headers=headers,
                json={"model": "models/gemini-2.5-flash-lite", "messages": [{"role": "user", "content": "hi"}]},
            )
            assert g_ok.status_code == 200
            assert g_ok.headers["x-gateway-account"] == "gemini-1"
            assert g_ok.headers["x-gateway-attempts"] == "2"

            # Generic 404 still returns 404 without failover.
            g_404 = await client.post(
                "/v1/chat/completions",
                headers=headers,
                json={"model": "gemini:models/gemini-missing-global", "messages": [{"role": "user", "content": "hi"}]},
            )
            assert g_404.status_code == 404
            assert g_404.headers["x-gateway-attempts"] == "1"


async def test_nonstream_latency_ewma_and_module_extractions(tmp_path: Path) -> None:
    assert ql_mod.estimate_request_tokens is te_mod.estimate_request_tokens
    assert router_mod.SafeStreamingResponse is sse_mod.SafeStreamingResponse
    assert router_mod._SSEState is sse_mod._SSEState

    env_file = _write_env(tmp_path)
    cfg = load_config(config_path="gateway.yaml", env_path=env_file, process_env={})
    ledger = QuotaLedger(sqlite_path=str(tmp_path / "ewma.db"))
    try:
        lease = await ledger.acquire_next_lease(
            targets=[("gemini", "models/gemini-2.5-flash")],
            config=cfg,
            estimated_tokens=20,
        )
        assert lease is not None
        await ledger.commit_success(lease, actual_tokens=25, latency_ms=420.0)
        key = ("gemini", lease.account.quota_group, "models/gemini-2.5-flash")
        assert key not in ledger._ttft_ewma_ms
        assert ledger._nonstream_latency_ewma_ms[key] == 420.0
    finally:
        ledger.close()
