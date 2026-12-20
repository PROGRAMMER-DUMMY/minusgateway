"""End-to-end tests for opt-in semantic cache wiring, MCP OAuth 2.1 RS, and Postgres RLS grants."""

from __future__ import annotations

import base64
import json
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient

from minusgateway.app import create_app
from minusgateway.mcp_proxy import McpServerSpec
from minusgateway.models import (
    AccountSlot,
    GatewayConfig,
    LangfuseSettings,
    ModelQuotaSpec,
    ServerSettings,
)
from minusgateway.state_backend import POSTGRES_SCHEMA_DDL
from minusgateway.tenant_rbac import JwksKeyCache


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _make_eddsa_key_and_jwks(kid: str = "mcp-k1") -> tuple[Ed25519PrivateKey, dict[str, Any]]:
    priv = Ed25519PrivateKey.generate()
    pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    jwks = {
        "keys": [
            {
                "kty": "OKP",
                "crv": "Ed25519",
                "kid": kid,
                "alg": "EdDSA",
                "use": "sig",
                "x": _b64url(pub_raw),
            }
        ]
    }
    return priv, jwks


def _sign_at_jwt(
    priv: Ed25519PrivateKey,
    *,
    kid: str = "mcp-k1",
    issuer: str = "https://auth.example.com",
    audience: str = "https://gw.example.com",
    org_id: str = "11111111-1111-1111-1111-111111111111",
    scope: str = "mcp:invoke",
    sub: str = "svc-agent",
    ttl_seconds: int = 120,
) -> str:
    now = int(time.time())
    header = {"alg": "EdDSA", "typ": "at+jwt", "kid": kid}
    payload = {
        "iss": issuer,
        "aud": audience,
        "sub": sub,
        "client_id": "agent-client",
        "iat": now,
        "exp": now + ttl_seconds,
        "jti": f"jti-{now}-{scope}",
        "org_id": org_id,
        "scope": scope,
    }
    signing_input = (
        f"{_b64url(json.dumps(header, separators=(',', ':')).encode('utf-8'))}."
        f"{_b64url(json.dumps(payload, separators=(',', ':')).encode('utf-8'))}"
    )
    sig = priv.sign(signing_input.encode("ascii"))
    return f"{signing_input}.{_b64url(sig)}"


def _base_cfg(tmp_path: Path, **server_overrides: Any) -> GatewayConfig:
    server_kwargs: dict[str, Any] = {
        "sqlite_path": str(tmp_path / "gw.db"),
        "max_failover_attempts": 1,
    }
    server_kwargs.update(server_overrides)
    return GatewayConfig(
        server=ServerSettings(**server_kwargs),
        client_keys={"client-key-sem"},
        admin_keys={"admin-key-sem"},
        accounts=[
            AccountSlot(
                id="acc-1",
                provider="nvidia",
                base_url="https://nvidia.mock/v1",
                api_key="nvapi-sem-test-0001",
                quota_group="nvidia-g1",
            )
        ],
        provider_defaults={"nvidia": ModelQuotaSpec(rpm=100, tpm=100000, rpd=1000)},
        model_limits={},
        langfuse=LangfuseSettings(),
    )


def test_semantic_cache_hit_isolation_zdr_and_fail_open(tmp_path: Path) -> None:
    upstream_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal upstream_calls
        if request.url.path == "/v1/models":
            return httpx.Response(200, json={"data": [{"id": "nvidia/test-model"}]})
        upstream_calls += 1
        return httpx.Response(
            200,
            json={
                "id": f"chat-{upstream_calls}",
                "object": "chat.completion",
                "created": 1700000000,
                "model": "nvidia/test-model",
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": f"reply-{upstream_calls}"},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
            },
        )

    async def embedder(text: str) -> Sequence[float] | None:
        if "explode" in text:
            raise RuntimeError("embedder unavailable")
        if "refund" in text or "reimburse" in text:
            return [0.99, 0.14] if "refund" in text else [0.98, 0.19]
        return [0.0, 1.0]

    cfg = _base_cfg(
        tmp_path,
        semantic_cache_enabled=True,
        semantic_cache_similarity_threshold=0.92,
        semantic_cache_min_query_chars=5,
    )
    app = create_app(
        config=cfg,
        transport=httpx.MockTransport(handler),
        semantic_embedder=embedder,
    )
    with TestClient(app) as client:
        h = {"Authorization": "Bearer client-key-sem"}
        caps = client.get("/v1/enterprise/capabilities", headers=h)
        assert caps.status_code == 200
        assert caps.json()["semantic_cache_enabled"] is True

        # First call misses and populates semantic cache.
        r1 = client.post(
            "/v1/chat/completions",
            headers={**h, "X-MinusGateway-ACL-Scope": "role:reader"},
            json={
                "model": "nvidia/test-model",
                "temperature": 0,
                "messages": [{"role": "user", "content": "how do I request a refund?"}],
            },
        )
        assert r1.status_code == 200
        assert upstream_calls == 1

        # Paraphrase with matching ACL scope gets SEMANTIC-HIT without hitting upstream.
        r2 = client.post(
            "/v1/chat/completions",
            headers={**h, "X-MinusGateway-ACL-Scope": "role:reader"},
            json={
                "model": "nvidia/test-model",
                "temperature": 0,
                "messages": [{"role": "user", "content": "how do I reimburse an order?"}],
            },
        )
        assert r2.status_code == 200
        assert r2.headers["x-gateway-cache"] == "SEMANTIC-HIT"
        assert r2.headers["x-gateway-billing-source"] == "gateway_semantic_cache"
        assert r2.json()["choices"][0]["message"]["content"] == "reply-1"
        assert upstream_calls == 1

        # Different ACL scope must NOT hit the cached entry.
        r3 = client.post(
            "/v1/chat/completions",
            headers={**h, "X-MinusGateway-ACL-Scope": "role:admin"},
            json={
                "model": "nvidia/test-model",
                "temperature": 0,
                "messages": [{"role": "user", "content": "how do I reimburse an order?"}],
            },
        )
        assert r3.status_code == 200
        assert upstream_calls == 2

        # Different system prompt must NOT hit.
        r4 = client.post(
            "/v1/chat/completions",
            headers={**h, "X-MinusGateway-ACL-Scope": "role:reader"},
            json={
                "model": "nvidia/test-model",
                "temperature": 0,
                "messages": [
                    {"role": "system", "content": "answer in french"},
                    {"role": "user", "content": "how do I reimburse an order?"},
                ],
            },
        )
        assert r4.status_code == 200
        assert upstream_calls == 3

        # Embedder exception degrades cleanly to upstream call.
        r5 = client.post(
            "/v1/chat/completions",
            headers=h,
            json={
                "model": "nvidia/test-model",
                "temperature": 0,
                "messages": [{"role": "user", "content": "please explode embedder"}],
            },
        )
        assert r5.status_code == 200
        assert upstream_calls == 4


def test_mcp_oauth_21_rs_rfc9728_and_anti_passthrough(tmp_path: Path) -> None:
    priv, jwks = _make_eddsa_key_and_jwks()
    jwks_cache = JwksKeyCache(initial_jwks=jwks)
    seen_upstream_auth: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/models":
            return httpx.Response(200, json={"data": [{"id": "nvidia/test-model"}]})
        if request.url.host == "mcp.example.test":
            seen_upstream_auth.append(request.headers.get("authorization", ""))
            body = json.loads(request.content.decode("utf-8"))
            if body.get("method") == "tools/list":
                return httpx.Response(
                    200,
                    json={
                        "jsonrpc": "2.0",
                        "id": body.get("id", 1),
                        "result": {
                            "tools": [
                                {"name": "ping", "description": "Ping tool", "inputSchema": {"type": "object"}}
                            ]
                        },
                    },
                )
            return httpx.Response(
                200,
                json={"jsonrpc": "2.0", "id": body.get("id", 1), "result": {"ok": True}},
            )
        return httpx.Response(404)

    cfg = _base_cfg(
        tmp_path,
        mcp_oauth_enabled=True,
        mcp_oauth_resource="https://gw.example.com",
        mcp_oauth_authorization_servers=("https://auth.example.com",),
        mcp_oauth_issuer="https://auth.example.com",
        mcp_oauth_audience="https://gw.example.com",
    )
    cfg.mcp_servers = {
        "tools": McpServerSpec(
            slug="tools",
            url="https://mcp.example.test/rpc",
            allowed_tools=("ping",),
        )
    }
    app = create_app(
        config=cfg,
        transport=httpx.MockTransport(handler),
        mcp_oauth_jwks_cache=jwks_cache,
    )
    with TestClient(app) as client:
        caps = client.get("/v1/enterprise/capabilities", headers={"Authorization": "Bearer client-key-sem"})
        assert caps.status_code == 200
        assert caps.json()["mcp_oauth_enabled"] is True

        # RFC 9728 root and per-server metadata endpoints.
        root_meta = client.get("/.well-known/oauth-protected-resource")
        assert root_meta.status_code == 200
        assert root_meta.json() == {
            "resource": "https://gw.example.com",
            "authorization_servers": ["https://auth.example.com"],
            "scopes_supported": ["mcp:invoke", "mcp:tools:list"],
            "bearer_methods_supported": ["header"],
        }
        srv_meta = client.get("/.well-known/oauth-protected-resource/v1/mcp/tools")
        assert srv_meta.status_code == 200
        assert srv_meta.json()["resource"] == "https://gw.example.com/v1/mcp/tools"

        # Missing Bearer returns 401 with RFC 9728 WWW-Authenticate header.
        r_unauth = client.post("/v1/mcp/tools", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert r_unauth.status_code == 401
        assert "resource_metadata=" in r_unauth.headers["www-authenticate"]

        # Wrong audience fails closed with 401.
        bad_aud = _sign_at_jwt(priv, audience="https://other.example.com", scope="mcp:invoke")
        r_aud = client.post(
            "/v1/mcp/tools",
            headers={"Authorization": f"Bearer {bad_aud}"},
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        )
        assert r_aud.status_code == 401

        # Token with mcp:tools:list can list tools but cannot invoke tools/call.
        list_tok = _sign_at_jwt(priv, scope="mcp:tools:list")
        r_list = client.post(
            "/v1/mcp/tools",
            headers={"Authorization": f"Bearer {list_tok}"},
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        )
        assert r_list.status_code == 200
        assert seen_upstream_auth[-1] == ""

        r_forbid = client.post(
            "/v1/mcp/tools",
            headers={"Authorization": f"Bearer {list_tok}"},
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "ping", "arguments": {}}},
        )
        assert r_forbid.status_code == 403
        assert 'error="insufficient_scope"' in r_forbid.headers["www-authenticate"]

        # Full mcp:invoke token succeeds without forwarding caller token upstream.
        invoke_tok = _sign_at_jwt(priv, scope="mcp:invoke")
        r_ok = client.post(
            "/v1/mcp/tools",
            headers={"Authorization": f"Bearer {invoke_tok}"},
            json={"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "ping", "arguments": {}}},
        )
        assert r_ok.status_code == 200
        assert seen_upstream_auth[-1] == ""


def test_postgres_ddl_includes_mgw_app_grants_and_org_rls() -> None:
    assert "ALTER TABLE organizations FORCE ROW LEVEL SECURITY;" in POSTGRES_SCHEMA_DDL
    assert "GRANT USAGE ON SCHEMA public TO mgw_app;" in POSTGRES_SCHEMA_DDL
    assert "GRANT SELECT ON organizations TO mgw_app;" in POSTGRES_SCHEMA_DDL
    assert "GRANT USAGE, SELECT ON SEQUENCE admin_audit_log_id_seq TO mgw_app;" in POSTGRES_SCHEMA_DDL
    assert "billing_events," in POSTGRES_SCHEMA_DDL
