"""Integration tests for dynamic gateway API token management, persistence, expiry, revocation, and font routes."""

from __future__ import annotations

import ast
from dataclasses import replace
import json
from pathlib import Path
import time
import tomllib
from typing import Any

import httpx
import pytest
import typer
from typer.testing import CliRunner

import minusgateway.cli as cli_mod
from minusgateway.app import create_app
from minusgateway.config import load_config
from minusgateway.models import GatewayConfig
from minusgateway.security import ClientKeyStore, ClientPrincipal

_FORBIDDEN_TOKEN_FIELDS = frozenset(
    {
        "secret",
        "token",
        "plaintext",
        "token_hash",
        "hash",
        "salt",
        "digest",
        "pepper",
        "_auth_record",
    }
)


def _build_tokens_config(tmp_path: Path, sqlite_name: str = "tokens.db") -> GatewayConfig:
    db_path = (tmp_path / sqlite_name).resolve()
    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n".join(
            [
                'GATEWAY_API_KEY="mgw-admin-bootstrap-key,mgw-static-infer-key"',
                'GATEWAY_ADMIN_KEYS="mgw-admin-bootstrap-key"',
                f'GATEWAY_SQLITE_PATH="{db_path.as_posix()}"',
                'LANGFUSE_ENABLED="false"',
                'GEMINI_API_URL="https://gemini.mock/v1beta/openai/"',
                'GEMINI_API_KEYS="AIzaTokensMock00001"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    cfg = load_config(config_path="gateway.yaml", env_path=env_file, process_env={})
    return replace(cfg, admin_keys={"mgw-admin-bootstrap-key"})


def _mock_gateway_handler(request: httpx.Request) -> httpx.Response:
    if request.method == "GET" and str(request.url).endswith("/models"):
        return httpx.Response(
            200,
            json={
                "object": "list",
                "data": [{"id": "models/gemini-2.5-flash", "object": "model", "owned_by": "google"}],
            },
        )
    if request.method == "POST" and str(request.url).endswith("/chat/completions"):
        body = json.loads(request.content.decode("utf-8"))
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-tok-test",
                "object": "chat.completion",
                "model": body["model"],
                "choices": [
                    {"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}
                ],
                "usage": {"prompt_tokens": 4, "completion_tokens": 2, "total_tokens": 6},
            },
        )
    return httpx.Response(404)


def _extract_token_id(payload: dict[str, Any]) -> str:
    raw_id = payload.get("token_id") or payload.get("id")
    assert isinstance(raw_id, str) and raw_id.strip()
    return raw_id


def test_tokens_api_files_follow_repo_hygiene() -> None:
    for path in (Path("minusgateway/app.py"), Path(__file__)):
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                for child in ast.walk(node):
                    assert not isinstance(child, (ast.Import, ast.ImportFrom)), (
                        f"Inline import found inside {node.name} in {path}"
                    )
        assert "\u2014" not in source
        assert "\u2013" not in source
        debug_tag = "[" + "DEBUG]"
        assert debug_tag not in source
        assert not any(ord(ch) > 0x1F300 for ch in source)


async def test_short_inference_token_permissions_and_inference_access(tmp_path: Path) -> None:
    cfg = _build_tokens_config(tmp_path)
    app = create_app(config=cfg, transport=httpx.MockTransport(_mock_gateway_handler))
    admin_headers = {"Authorization": "Bearer mgw-admin-bootstrap-key"}

    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://gateway.local",
        ) as client:
            static_infer_resp = await client.get(
                "/v1/tokens",
                headers={"Authorization": "Bearer mgw-static-infer-key"},
            )
            assert static_infer_resp.status_code == 403
            assert static_infer_resp.json()["error"]["code"] == "admin_required"

            create_resp = await client.post(
                "/v1/tokens",
                headers=admin_headers,
                json={"name": "ci-short-infer", "lifetime": "short", "role": "inference"},
            )
            assert create_resp.status_code == 201
            created = create_resp.json()
            assert "_auth_record" not in created
            assert created["warning"] == "Copy this token now; it will not be shown again."
            assert created["role"] == "inference"
            assert created["name"] == "ci-short-infer"
            short_token = created["token"]
            assert isinstance(short_token, str) and short_token.startswith("mgw_short_")
            token_id = _extract_token_id(created)

            infer_headers = {"Authorization": f"Bearer {short_token}"}
            models_resp = await client.get("/v1/models", headers=infer_headers)
            assert models_resp.status_code == 200
            assert models_resp.json()["object"] == "list"

            chat_resp = await client.post(
                "/v1/chat/completions",
                headers=infer_headers,
                json={
                    "model": "models/gemini-2.5-flash",
                    "messages": [{"role": "user", "content": "ping"}],
                },
            )
            assert chat_resp.status_code == 200
            assert chat_resp.json()["choices"][0]["message"]["content"] == "ok"

            tokens_after_use = await client.get("/v1/tokens", headers=admin_headers)
            assert tokens_after_use.status_code == 200
            matched_rows = [
                row for row in tokens_after_use.json()["data"] if _extract_token_id(row) == token_id
            ]
            assert len(matched_rows) == 1
            assert isinstance(matched_rows[0].get("last_used_at"), (int, float))
            assert matched_rows[0]["last_used_at"] >= matched_rows[0]["created_at"]

            for method, url, body in (
                ("GET", "/v1/quotas", None),
                ("GET", "/v1/tokens", None),
                ("POST", "/v1/tokens", {"name": "escalate", "role": "admin"}),
                ("DELETE", f"/v1/tokens/{token_id}", None),
            ):
                forbidden_resp = await client.request(method, url, headers=infer_headers, json=body)
                assert forbidden_resp.status_code == 403
                assert forbidden_resp.json()["error"]["code"] == "admin_required"


async def test_long_never_expiring_admin_token_persists_across_restart_and_never_leaks_secret(
    tmp_path: Path,
) -> None:
    cfg_first = _build_tokens_config(tmp_path, sqlite_name="persist.db")
    admin_headers = {"Authorization": "Bearer mgw-admin-bootstrap-key"}

    app_first = create_app(config=cfg_first, transport=httpx.MockTransport(_mock_gateway_handler))
    async with app_first.router.lifespan_context(app_first):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_first),
            base_url="http://gateway.local",
        ) as client:
            create_resp = await client.post(
                "/v1/tokens",
                headers=admin_headers,
                json={"name": "ops-long-admin", "lifetime": "long", "role": "admin"},
            )
            assert create_resp.status_code == 201
            created = create_resp.json()
            assert "_auth_record" not in created
            assert created["warning"] == "Copy this token now; it will not be shown again."
            assert created["role"] == "admin"
            assert created.get("expires_at") is None
            long_token = created["token"]
            assert isinstance(long_token, str) and long_token.startswith("mgw_live_")
            token_id = _extract_token_id(created)

            list_resp = await client.get("/v1/tokens", headers=admin_headers)
            assert list_resp.status_code == 200
            list_payload = list_resp.json()
            assert list_payload["object"] == "list"
            assert long_token not in list_resp.text
            raw_suffix = long_token.split("_")[-1]
            if len(raw_suffix) >= 8:
                assert raw_suffix not in list_resp.text

            matching = [
                item for item in list_payload["data"] if _extract_token_id(item) == token_id
            ]
            assert len(matching) == 1
            entry = matching[0]
            assert entry["name"] == "ops-long-admin"
            assert entry["role"] == "admin"
            assert entry.get("expires_at") is None
            assert not (_FORBIDDEN_TOKEN_FIELDS & set(entry.keys()))

    cfg_restarted = _build_tokens_config(tmp_path, sqlite_name="persist.db")
    app_restarted = create_app(config=cfg_restarted, transport=httpx.MockTransport(_mock_gateway_handler))
    async with app_restarted.router.lifespan_context(app_restarted):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_restarted),
            base_url="http://gateway.local",
        ) as client:
            restarted_headers = {"Authorization": f"Bearer {long_token}"}
            quotas_resp = await client.get("/v1/quotas", headers=restarted_headers)
            assert quotas_resp.status_code == 200
            tokens_resp = await client.get("/v1/tokens", headers=restarted_headers)
            assert tokens_resp.status_code == 200
            assert any(_extract_token_id(item) == token_id for item in tokens_resp.json()["data"])


async def test_short_token_expiry_returns_401(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = _build_tokens_config(tmp_path, sqlite_name="expiry.db")
    app = create_app(config=cfg, transport=httpx.MockTransport(_mock_gateway_handler))
    admin_headers = {"Authorization": "Bearer mgw-admin-bootstrap-key"}

    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://gateway.local",
        ) as client:
            create_resp = await client.post(
                "/v1/tokens",
                headers=admin_headers,
                json={"name": "short-60s", "lifetime": "short", "role": "inference", "ttl_seconds": 60},
            )
            assert create_resp.status_code == 201
            short_token = create_resp.json()["token"]
            tok_headers = {"Authorization": f"Bearer {short_token}"}

            ok_resp = await client.get("/v1/models", headers=tok_headers)
            assert ok_resp.status_code == 200

            real_time = time.time
            monkeypatch.setattr(time, "time", lambda: real_time() + 120.0)

            expired_resp = await client.get("/v1/models", headers=tok_headers)
            assert expired_resp.status_code == 401
            assert expired_resp.json()["error"]["code"] == "invalid_api_key"


async def test_instant_revocation_and_unknown_token_404(tmp_path: Path) -> None:
    cfg = _build_tokens_config(tmp_path, sqlite_name="revoke.db")
    app = create_app(config=cfg, transport=httpx.MockTransport(_mock_gateway_handler))
    admin_headers = {"Authorization": "Bearer mgw-admin-bootstrap-key"}

    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://gateway.local",
        ) as client:
            create_resp = await client.post(
                "/v1/tokens",
                headers=admin_headers,
                json={"name": "revocable-key", "lifetime": "long", "role": "inference"},
            )
            assert create_resp.status_code == 201
            created = create_resp.json()
            token_id = _extract_token_id(created)
            tok_headers = {"Authorization": f"Bearer {created['token']}"}

            assert (await client.get("/v1/models", headers=tok_headers)).status_code == 200

            revoke_resp = await client.delete(f"/v1/tokens/{token_id}", headers=admin_headers)
            assert revoke_resp.status_code == 200
            revoked_body = revoke_resp.json()
            assert revoked_body["revoked"] is True
            assert revoked_body["token_id"] == token_id
            assert revoked_body["revoked_at"] is not None
            assert isinstance(revoked_body["token"], dict)

            after_revoke = await client.get("/v1/models", headers=tok_headers)
            assert after_revoke.status_code == 401
            assert after_revoke.json()["error"]["code"] == "invalid_api_key"

            unknown_resp = await client.delete("/v1/tokens/tok_does_not_exist", headers=admin_headers)
            assert unknown_resp.status_code == 404
            assert unknown_resp.json()["error"]["code"] == "token_not_found"

            blank_resp = await client.delete("/v1/tokens/%20%20", headers=admin_headers)
            assert blank_resp.status_code == 422
            assert blank_resp.json()["error"]["code"] == "validation_error"


async def test_token_creation_validation_errors(tmp_path: Path) -> None:
    cfg = _build_tokens_config(tmp_path, sqlite_name="validation.db")
    app = create_app(config=cfg, transport=httpx.MockTransport(_mock_gateway_handler))
    admin_headers = {"Authorization": "Bearer mgw-admin-bootstrap-key"}

    invalid_payloads: list[dict[str, Any]] = [
        {"name": "short-null-ttl", "lifetime": "short", "ttl_seconds": None},
        {"name": "short-over-7d", "lifetime": "short", "ttl_seconds": 7 * 86400 + 1},
        {"name": "short-bool-ttl", "lifetime": "short", "ttl_seconds": True},
        {"name": "short-zero-ttl", "lifetime": "short", "ttl_seconds": 0},
        {"name": "short-neg-ttl", "lifetime": "short", "ttl_seconds": -60},
        {"name": "bad-lifetime", "lifetime": "forever"},
        {"name": "bad-role", "role": "superadmin"},
        {"name": ""},
        {"name": "   "},
        {},
    ]

    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://gateway.local",
        ) as client:
            for payload in invalid_payloads:
                resp = await client.post("/v1/tokens", headers=admin_headers, json=payload)
                assert resp.status_code == 422, f"Expected 422 for {payload}, got {resp.status_code}"
                assert resp.json()["error"]["code"] == "validation_error"


async def test_self_hosted_font_routes_csp_and_traversal_protection(tmp_path: Path) -> None:
    cfg = _build_tokens_config(tmp_path, sqlite_name="fonts.db")
    app = create_app(config=cfg, transport=httpx.MockTransport(_mock_gateway_handler))

    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://gateway.local",
        ) as client:
            index_resp = await client.get("/")
            assert index_resp.status_code == 200
            csp = index_resp.headers["content-security-policy"]
            assert "fonts.googleapis.com" not in csp
            assert "fonts.gstatic.com" not in csp
            assert "style-src 'self'" in csp
            assert "font-src 'self'" in csp

            for font_name in (
                "inter-latin.woff2",
                "inter-latin-ext.woff2",
                "sono-latin.woff2",
                "sono-latin-ext.woff2",
            ):
                font_resp = await client.get(f"/ui/fonts/{font_name}")
                assert font_resp.status_code == 200
                assert font_resp.headers["content-type"] == "font/woff2"
                assert font_resp.headers["x-content-type-options"] == "nosniff"
                assert font_resp.headers["x-frame-options"] == "DENY"
                assert len(font_resp.content) > 1000

            for bad_path in (
                "/ui/fonts/../../pyproject.toml",
                "/ui/fonts/..%2F..%2Fpyproject.toml",
                "/ui/fonts/missing.woff2",
            ):
                bad_resp = await client.get(bad_path)
                assert bad_resp.status_code == 404


async def test_scoped_token_acls_rpm_rpd_and_token_budget_enforcement(tmp_path: Path) -> None:
    cfg = _build_tokens_config(tmp_path, sqlite_name="scoped.db")
    cfg = replace(
        cfg,
        accounts=[
            *cfg.accounts,
            cfg.accounts[0].__class__(
                id="nvidia-0",
                provider="nvidia",
                base_url="https://nim.mock/v1",
                api_key="nvapi-scoped-0",
                quota_group="nvidia-proj-0",
                priority=1,
                source_var="NVIDIA_API_KEY",
            ),
        ],
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and request.url.path.endswith("/models"):
            if "nim.mock" in str(request.url):
                return httpx.Response(
                    200,
                    json={"object": "list", "data": [{"id": "meta/llama-3.3-70b-instruct", "owned_by": "nvidia"}]},
                )
            return httpx.Response(
                200,
                json={
                    "object": "list",
                    "data": [
                        {"id": "models/gemini-2.5-flash", "owned_by": "google"},
                        {"id": "models/gemini-3.5-flash-lite", "owned_by": "google"},
                    ],
                },
            )
        body = json.loads(request.content.decode("utf-8"))
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-scoped",
                "object": "chat.completion",
                "model": body["model"],
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "scoped ok"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 15, "total_tokens": 25},
            },
        )

    app = create_app(config=cfg, transport=httpx.MockTransport(handler))
    admin_headers = {"Authorization": "Bearer mgw-admin-bootstrap-key"}

    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://gateway.local",
        ) as client:
            scoped_res = await client.post(
                "/v1/tokens",
                headers=admin_headers,
                json={
                    "name": "gemini-flash-only-rpm2",
                    "role": "inference",
                    "lifetime": "short",
                    "ttl_seconds": 600,
                    "allowed_providers": ["gemini"],
                    "allowed_models": ["models/gemini-2.5-flash"],
                    "rpm_limit": 2,
                    "rpd_limit": 5,
                    "max_tokens_budget": 30,
                },
            )
            assert scoped_res.status_code == 201
            scoped_tok = scoped_res.json()["token"]
            scoped_headers = {"Authorization": f"Bearer {scoped_tok}"}

            # Catalog filtering strictly matches allowed models & providers
            models_list = await client.get("/v1/models", headers=scoped_headers)
            assert models_list.status_code == 200
            assert [m["id"] for m in models_list.json()["data"]] == ["models/gemini-2.5-flash"]

            # Disallowed provider or model returns 403 cleanly
            blocked_prov = await client.post(
                "/v1/chat/completions",
                headers=scoped_headers,
                json={"model": "meta/llama-3.3-70b-instruct", "messages": [{"role": "user", "content": "hi"}]},
            )
            assert blocked_prov.status_code == 403
            assert blocked_prov.json()["error"]["code"] == "provider_not_allowed"

            blocked_model = await client.post(
                "/v1/chat/completions",
                headers=scoped_headers,
                json={"model": "models/gemini-3.5-flash-lite", "messages": [{"role": "user", "content": "hi"}]},
            )
            assert blocked_model.status_code == 403
            assert blocked_model.json()["error"]["code"] == "model_not_allowed"

            # Request 1 uses 25/30 budget tokens (succeeds), Request 2 uses 25 more -> next blocked by budget!
            ok1 = await client.post(
                "/v1/chat/completions",
                headers=scoped_headers,
                json={"model": "gemini-2.5-flash", "messages": [{"role": "user", "content": "hi"}]},
            )
            assert ok1.status_code == 200
            ok2 = await client.post(
                "/v1/chat/completions",
                headers=scoped_headers,
                json={"model": "models/gemini-2.5-flash", "messages": [{"role": "user", "content": "hi2"}]},
            )
            assert ok2.status_code == 200

            budget_blocked = await client.post(
                "/v1/chat/completions",
                headers=scoped_headers,
                json={"model": "models/gemini-2.5-flash", "messages": [{"role": "user", "content": "hi3"}]},
            )
            assert budget_blocked.status_code == 429
            assert budget_blocked.json()["error"]["code"] == "token_budget_exceeded"

            # Separate RPM=1 token triggers token_rpm_exceeded with Retry-After header
            rpm_tok_res = await client.post(
                "/v1/tokens",
                headers=admin_headers,
                json={"name": "rpm1", "role": "inference", "lifetime": "short", "ttl_seconds": 300, "rpm_limit": 1},
            )
            assert rpm_tok_res.status_code == 201
            rpm_headers = {"Authorization": f"Bearer {rpm_tok_res.json()['token']}"}
            assert (
                await client.post(
                    "/v1/chat/completions",
                    headers=rpm_headers,
                    json={"model": "models/gemini-2.5-flash", "messages": [{"role": "user", "content": "1"}]},
                )
            ).status_code == 200
            rpm_denied = await client.post(
                "/v1/chat/completions",
                headers=rpm_headers,
                json={"model": "models/gemini-2.5-flash", "messages": [{"role": "user", "content": "2"}]},
            )
            assert rpm_denied.status_code == 429
            assert rpm_denied.json()["error"]["code"] == "token_rpm_exceeded"
            assert int(rpm_denied.headers.get("retry-after", "0")) >= 1


def test_client_principal_defaults_fail_closed_and_keystore_loopback_fallback() -> None:
    default_principal = ClientPrincipal(key_id="tok_default")
    assert default_principal.role == "inference"

    non_loopback_store = ClientKeyStore(
        client_keys=["mgw-static-key"],
        admin_keys=(),
        allow_loopback_admin_fallback=False,
    )
    non_loopback_principal = non_loopback_store.verify("mgw-static-key")
    assert non_loopback_principal is not None
    assert non_loopback_principal.role == "inference"

    loopback_store = ClientKeyStore(
        client_keys=["mgw-static-key"],
        admin_keys=(),
        allow_loopback_admin_fallback=True,
    )
    loopback_principal = loopback_store.verify("mgw-static-key")
    assert loopback_principal is not None
    assert loopback_principal.role == "admin"

    explicit_admin_store = ClientKeyStore(
        client_keys=["mgw-infer-key", "mgw-admin-key"],
        admin_keys=["mgw-admin-key"],
        allow_loopback_admin_fallback=False,
    )
    infer_p = explicit_admin_store.verify("mgw-infer-key")
    admin_p = explicit_admin_store.verify("mgw-admin-key")
    assert infer_p is not None and infer_p.role == "inference"
    assert admin_p is not None and admin_p.role == "admin"

    empty_admin_entry_store = ClientKeyStore(
        client_keys=["mgw-static-key"],
        admin_keys=[""],
        allow_loopback_admin_fallback=False,
    )
    empty_admin_p = empty_admin_entry_store.verify("mgw-static-key")
    assert empty_admin_p is not None and empty_admin_p.role == "inference"


def test_cli_refuses_remote_env_key_forwarding_without_explicit_api_key(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for var_name in ("GATEWAY_API_KEY", "GATEWAY_API_KEYS", "GATEWAY_ADMIN_KEY", "GATEWAY_ADMIN_KEYS"):
        monkeypatch.delenv(var_name, raising=False)
    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n".join(
            [
                'GATEWAY_API_KEY="mgw-local-client-secret"',
                'GATEWAY_ADMIN_KEY="mgw-local-admin-secret"',
                f'GATEWAY_SQLITE_PATH="{(tmp_path / "cli_remote.db").as_posix()}"',
                'LANGFUSE_ENABLED="false"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    cfg = load_config(config_path="gateway.yaml", env_path=env_file, process_env={})

    assert cli_mod._resolve_tui_api_key(cfg, None, base_url="http://127.0.0.1:8000") == "mgw-local-admin-secret"
    assert cli_mod._resolve_tui_api_key(cfg, None, base_url="http://localhost:8000") == "mgw-local-admin-secret"
    assert cli_mod._resolve_tui_api_key(cfg, None, base_url="http://[::1]:8000") == "mgw-local-admin-secret"
    assert (
        cli_mod._resolve_tui_api_key(
            cfg,
            "mgw-explicit-remote",
            base_url="https://remote.example:8000",
        )
        == "mgw-explicit-remote"
    )
    for bad_url in (
        "https://remote.example:8000",
        "http://10.0.0.5:8000",
        "http://127.0.0.1.evil.com:8000",
    ):
        with pytest.raises(typer.BadParameter):
            cli_mod._resolve_tui_api_key(cfg, None, base_url=bad_url)

    recorded_calls: list[dict[str, Any]] = []

    async def fake_tokens_http_request(
        *,
        method: str,
        base_url: str,
        path: str,
        api_key: str | None,
        allowed_cidrs: tuple[str, ...],
        json_body: dict[str, Any] | None = None,
    ) -> tuple[int, Any]:
        recorded_calls.append({"method": method, "base_url": base_url, "path": path, "api_key": api_key})
        return 200, {"object": "list", "data": []}

    monkeypatch.setattr(cli_mod, "_tokens_http_request", fake_tokens_http_request)
    cli_runner = CliRunner()

    for args in (
        ["tokens", "list", "--url", "https://remote.example:8000", "--config-path", "gateway.yaml", "--env-path", str(env_file)],
        ["tokens", "create", "--name", "test-tok", "--url", "https://remote.example:8000", "--config-path", "gateway.yaml", "--env-path", str(env_file)],
        ["tokens", "revoke", "tok_abc123", "--url", "https://remote.example:8000", "--config-path", "gateway.yaml", "--env-path", str(env_file)],
        ["tui", "--plain", "--url", "https://remote.example:8000", "--config-path", "gateway.yaml", "--env-path", str(env_file)],
    ):
        res = cli_runner.invoke(cli_mod.app, args)
        assert res.exit_code != 0
        assert "mgw-local-admin-secret" not in res.output
        assert "mgw-local-client-secret" not in res.output

    assert recorded_calls == []

    explicit_res = cli_runner.invoke(
        cli_mod.app,
        [
            "tokens",
            "list",
            "--url",
            "https://remote.example:8000",
            "--api-key",
            "mgw-explicit-remote",
            "--json",
            "--config-path",
            "gateway.yaml",
            "--env-path",
            str(env_file),
        ],
    )
    assert explicit_res.exit_code == 0, explicit_res.output
    assert recorded_calls[-1]["api_key"] == "mgw-explicit-remote"

    loopback_res = cli_runner.invoke(
        cli_mod.app,
        [
            "tokens",
            "list",
            "--url",
            "http://127.0.0.1:8000",
            "--json",
            "--config-path",
            "gateway.yaml",
            "--env-path",
            str(env_file),
        ],
    )
    assert loopback_res.exit_code == 0, loopback_res.output
    assert recorded_calls[-1]["api_key"] == "mgw-local-admin-secret"


def test_packaging_license_and_starlette_cve_floor() -> None:
    license_text = Path("LICENSE").read_text(encoding="utf-8")
    assert "Apache License" in license_text
    assert "Version 2.0, January 2004" in license_text
    assert "\u2014" not in license_text
    assert "\u2013" not in license_text

    pyproject = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["license"] == "Apache-2.0"
    assert "starlette>=1.0.1" in pyproject["project"]["dependencies"]
