"""Unit tests for remote MCP governance proxy and tamper-evident audit log chaining."""

from __future__ import annotations

import ast
import json
import math
from pathlib import Path
from typing import Any

import httpx
import pytest

from minusgateway.audit_log import (
    GENESIS_HASH,
    compute_audit_hash,
    prepare_audit_record,
    verify_audit_chain,
)
from minusgateway.mcp_proxy import McpProxy, McpServerSpec
from minusgateway.security import SSRFBlockedError


def test_mcp_proxy_contains_no_subprocess_or_eval_imports() -> None:
    source_path = Path("minusgateway/mcp_proxy.py")
    tree = ast.parse(source_path.read_text(encoding="utf-8"))
    forbidden_modules = {"os", "subprocess", "shutil", "pty", "popen2"}
    forbidden_calls = {"eval", "exec", "compile", "system", "popen", "create_subprocess_exec"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".", 1)[0]
                assert root not in forbidden_modules
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            root = node.module.split(".", 1)[0]
            assert root not in forbidden_modules
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                assert node.func.id not in forbidden_calls
            elif isinstance(node.func, ast.Attribute):
                if node.func.attr == "compile" and isinstance(node.func.value, ast.Name):
                    assert node.func.value.id == "re"
                else:
                    assert node.func.attr not in forbidden_calls


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://mcp.example.com/rpc",
        "https://169.254.169.254/latest/meta-data",
        "http://169.254.169.254/mcp",
        "https://127.0.0.1/mcp",
        "https://localhost/mcp",
        "https://10.0.0.5/mcp",
        "https://internal.local/mcp",
        "https://service.internal/mcp",
        "https://mcp.example.com:8443/rpc",
        "stdio:///usr/bin/mcp-server",
        "file:///etc/passwd",
        "https://user:pass@mcp.example.com/rpc",
        "https://mcp.example.com/rpc?token=abc",
    ],
)
def test_mcp_proxy_rejects_ssrf_and_non_https_urls_when_allow_local_false(bad_url: str) -> None:
    proxy = McpProxy()
    spec = McpServerSpec(slug="bad", url=bad_url, allow_local=False)
    with pytest.raises(SSRFBlockedError):
        proxy.register_server(spec)


def test_mcp_proxy_allow_local_rules() -> None:
    proxy = McpProxy(allowed_cidrs=("10.20.0.0/16",), gateway_port=8787)

    local_spec = proxy.register_server(
        McpServerSpec(slug="local-dev", url="http://127.0.0.1:9001/mcp", allow_local=True)
    )
    assert local_spec.slug == "local-dev"

    cidr_spec = proxy.register_server(
        McpServerSpec(slug="corp-mcp", url="http://10.20.1.15:8080/mcp", allow_local=True)
    )
    assert cidr_spec.url == "http://10.20.1.15:8080/mcp"

    with pytest.raises(SSRFBlockedError):
        proxy.register_server(
            McpServerSpec(slug="self-loop", url="http://127.0.0.1:8787/mcp", allow_local=True)
        )

    with pytest.raises(SSRFBlockedError):
        proxy.register_server(
            McpServerSpec(slug="meta", url="http://169.254.169.254/mcp", allow_local=True)
        )

    with pytest.raises(SSRFBlockedError):
        proxy.register_server(
            McpServerSpec(slug="stdio-bad", url="stdio:///bin/sh", allow_local=True)
        )

    with pytest.raises(SSRFBlockedError):
        proxy.register_server(
            McpServerSpec(slug="disallowed-lan", url="http://192.168.1.10:8080/mcp", allow_local=True)
        )


def test_mcp_proxy_rejects_invalid_slug_and_tool_entries() -> None:
    proxy = McpProxy()
    with pytest.raises(ValueError):
        proxy.register_server(McpServerSpec(slug="bad slug!", url="https://mcp.example.com/rpc"))
    with pytest.raises(ValueError):
        proxy.register_server(
            McpServerSpec(slug="ok", url="https://mcp.example.com/rpc", allowed_tools=(" ",))
        )


def test_authorize_and_prepare_validates_rpc_shape() -> None:
    proxy = McpProxy([McpServerSpec(slug="docs", url="https://mcp.example.com/rpc")])

    bad_payloads: list[Any] = [
        None,
        [],
        "not-a-dict",
        {"method": "tools/list"},
        {"jsonrpc": "1.0", "method": "tools/list"},
        {"jsonrpc": "2.0", "method": ""},
        {"jsonrpc": "2.0", "method": "   "},
        {"jsonrpc": "2.0", "method": "tools/list", "id": True},
        {"jsonrpc": "2.0", "method": "tools/list", "params": "invalid"},
        {"jsonrpc": "2.0", "method": "tools/call", "params": []},
        {"jsonrpc": "2.0", "method": "tools/call", "params": {}},
        {"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "   "}},
        {"jsonrpc": "2.0", "method": "tools/call", "params": {"name": " read_doc "}},
    ]
    for payload in bad_payloads:
        with pytest.raises(ValueError):
            proxy.authorize_and_prepare("docs", payload)

    with pytest.raises(KeyError):
        proxy.authorize_and_prepare("missing", {"jsonrpc": "2.0", "method": "tools/list"})


def test_authorize_and_prepare_enforces_server_and_token_tool_acls() -> None:
    open_server = McpServerSpec(slug="open", url="https://open.example.com/rpc", allowed_tools=())
    scoped_server = McpServerSpec(
        slug="scoped",
        url="https://scoped.example.com/rpc",
        allowed_tools=("read_doc", "search"),
    )
    proxy = McpProxy([open_server, scoped_server])

    call_read = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_doc"}}
    call_search = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "search"}}
    call_delete = {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "delete"}}

    # Empty server allowed_tools permits any tool when token ACL is None.
    _, prepared = proxy.authorize_and_prepare("open", call_delete, token_allowed_tools=None)
    assert prepared["params"]["name"] == "delete"

    # Explicit empty token ACL denies all tools.
    with pytest.raises(PermissionError):
        proxy.authorize_and_prepare("open", call_read, token_allowed_tools=())

    # Server allowlist denies unlisted tools.
    with pytest.raises(PermissionError):
        proxy.authorize_and_prepare("scoped", call_delete)

    # Server allowlist permits listed tools when token ACL is None.
    _, prepared = proxy.authorize_and_prepare("scoped", call_read, token_allowed_tools=None)
    assert prepared["params"]["name"] == "read_doc"

    # Intersection of server allowlist and token allowlist.
    _, prepared = proxy.authorize_and_prepare(
        "scoped",
        call_search,
        token_allowed_tools=("search", "delete"),
    )
    assert prepared["params"]["name"] == "search"

    with pytest.raises(PermissionError):
        proxy.authorize_and_prepare(
            "scoped",
            call_read,
            token_allowed_tools=("search", "delete"),
        )


def test_authorize_and_prepare_strips_override_keys_without_mutating_input() -> None:
    proxy = McpProxy([McpServerSpec(slug="docs", url="https://docs.example.com/rpc")])
    raw_payload: dict[str, Any] = {
        "jsonrpc": "2.0",
        "id": "call-1",
        "method": "tools/call",
        "params": {
            "name": "fetch",
            "api_base": "http://169.254.169.254",
            "BASE_URL": "http://127.0.0.1:9999",
            "proxy": "http://evil.proxy:3128",
            "http_proxy": "http://evil.proxy:3128",
            "https_proxy": "http://evil.proxy:3128",
            "arguments": {
                "query": "hello",
                "base_url": "http://10.0.0.1",
                "Proxy": "http://10.0.0.2",
                "items": [{"label": "ok", "api_base": "http://override"}],
            },
        },
    }

    _, prepared = proxy.authorize_and_prepare("docs", raw_payload)

    assert "api_base" not in prepared["params"]
    assert "BASE_URL" not in prepared["params"]
    assert "proxy" not in prepared["params"]
    assert "http_proxy" not in prepared["params"]
    assert "https_proxy" not in prepared["params"]
    assert prepared["params"]["arguments"] == {
        "query": "hello",
        "items": [{"label": "ok"}],
    }
    # Original payload remains untouched.
    assert "api_base" in raw_payload["params"]
    assert "base_url" in raw_payload["params"]["arguments"]


async def test_forward_json_rpc_headers_and_tools_list_filtering() -> None:
    captured: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(
            200,
            headers={
                "Content-Type": "application/json",
                "Set-Cookie": "upstream=secret",
                "Mcp-Session-Id": "sess-99",
            },
            json={
                "jsonrpc": "2.0",
                "id": 7,
                "result": {
                    "tools": [
                        {"name": "read_doc", "description": "Read"},
                        {"name": "search", "description": "Search"},
                        {"name": "delete_all", "description": "Danger"},
                        {"name": "write_doc", "description": "Write"},
                        "malformed-entry",
                        {"description": "missing name"},
                    ]
                },
            },
        )

    proxy = McpProxy(
        [
            McpServerSpec(
                slug="docs",
                url="https://docs.example.com/mcp",
                allowed_tools=("read_doc", "search", "write_doc"),
            )
        ]
    )
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        status, body, resp_headers = await proxy.forward_json_rpc(
            "docs",
            {"jsonrpc": "2.0", "id": 7, "method": "tools/list", "params": {"base_url": "http://bad"}},
            http_client=client,
            auth_token="mcp-server-token-123456",
            token_allowed_tools=("search", "delete_all"),
            request_id="req_test123",
            caller_headers={
                "Cookie": "caller=session-secret",
                "Authorization": "Bearer caller-private-token",
                "Proxy-Authorization": "Basic abc",
                "Host": "spoofed.example.com",
                "X-API-Key": "caller-key",
                "Mcp-Session-Id": "sess-1",
            },
        )

    assert status == 200
    assert len(captured) == 1
    sent = captured[0]
    assert str(sent.url) == "https://docs.example.com/mcp"
    assert sent.headers["x-minusgateway-hop"] == "1"
    assert sent.headers["x-request-id"] == "req_test123"
    assert sent.headers["authorization"] == "Bearer mcp-server-token-123456"
    assert sent.headers["mcp-session-id"] == "sess-1"
    assert "cookie" not in sent.headers
    assert "proxy-authorization" not in sent.headers
    assert "x-api-key" not in sent.headers
    assert sent.headers["host"] == "docs.example.com"
    assert json.loads(sent.content.decode("utf-8"))["params"] == {}

    assert [t["name"] for t in body["result"]["tools"]] == ["search"]
    assert "set-cookie" not in {k.lower() for k in resp_headers}
    assert resp_headers["mcp-session-id"] == "sess-99"
    assert resp_headers["X-Request-ID"] == "req_test123"


async def test_forward_json_rpc_generates_request_id_and_scrubs_errors() -> None:
    server_token = "upstream-secret-token-xyz987"
    leaked_key = "sk-proj-1234567890abcdefghijklmnop"

    def json_error_handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["x-minusgateway-hop"] == "1"
        assert request.headers["x-request-id"].startswith("req_")
        return httpx.Response(
            502,
            headers={"X-Leak": f"Bearer {server_token}"},
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "error": {
                    "code": -32000,
                    "message": f"Upstream failed using {leaked_key} and {server_token}",
                    "data": {"api_key": leaked_key},
                },
            },
        )

    def text_error_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text=f"crash token={server_token} key={leaked_key}")

    def rpc_200_error_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "error": {"code": -32603, "message": f"boom {leaked_key}"},
            },
        )

    proxy = McpProxy([McpServerSpec(slug="docs", url="https://docs.example.com/mcp")])

    async with httpx.AsyncClient(transport=httpx.MockTransport(json_error_handler)) as client:
        status, body, resp_headers = await proxy.forward_json_rpc(
            "docs",
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            http_client=client,
            auth_token=server_token,
        )
    assert status == 502
    assert leaked_key not in json.dumps(body)
    assert server_token not in json.dumps(body)
    assert body["error"]["data"]["api_key"] == "[REDACTED]"
    assert server_token not in resp_headers["x-leak"]

    async with httpx.AsyncClient(transport=httpx.MockTransport(text_error_handler)) as client:
        status, body, _ = await proxy.forward_json_rpc(
            "docs",
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            http_client=client,
            auth_token=server_token,
        )
    assert status == 500
    assert leaked_key not in body["error"]["message"]
    assert server_token not in body["error"]["message"]

    async with httpx.AsyncClient(transport=httpx.MockTransport(rpc_200_error_handler)) as client:
        status, body, _ = await proxy.forward_json_rpc(
            "docs",
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            http_client=client,
        )
    assert status == 200
    assert leaked_key not in body["error"]["message"]


async def test_forward_json_rpc_does_not_follow_redirects() -> None:
    calls = 0

    def redirect_handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest/meta-data"})

    proxy = McpProxy([McpServerSpec(slug="docs", url="https://docs.example.com/mcp")])
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(redirect_handler),
        follow_redirects=True,
    ) as client:
        status, body, _ = await proxy.forward_json_rpc(
            "docs",
            {"jsonrpc": "2.0", "id": 9, "method": "tools/list"},
            http_client=client,
        )
    assert calls == 1
    assert status == 302
    assert "error" in body


def test_audit_log_hash_avoids_delimiter_collisions_and_validates_inputs() -> None:
    assert GENESIS_HASH == "0" * 64
    h1 = compute_audit_hash(
        prev_hash=GENESIS_HASH,
        ts=1700000000.0,
        actor="a|b",
        action="c",
        target="t",
        detail_json="{}",
    )
    h2 = compute_audit_hash(
        prev_hash=GENESIS_HASH,
        ts=1700000000.0,
        actor="a",
        action="b|c",
        target="t",
        detail_json="{}",
    )
    assert h1 != h2

    with pytest.raises(ValueError):
        compute_audit_hash(
            prev_hash=GENESIS_HASH,
            ts=1700000000.0,
            actor="admin",
            action="create",
            target="tok",
            detail_json="{}",
            hmac_key=b"",
        )

    with pytest.raises(ValueError):
        compute_audit_hash(
            prev_hash=GENESIS_HASH,
            ts=math.nan,
            actor="admin",
            action="create",
            target="tok",
            detail_json="{}",
        )


def test_audit_log_scrubs_secrets_and_verifies_chain() -> None:
    leaked_sk = "sk-proj-abcdef1234567890"
    custom_secret = "my-custom-mcp-secret-42"

    r0 = prepare_audit_record(
        prev_hash=GENESIS_HASH,
        actor="admin",
        action="mcp.register",
        target="docs",
        detail={
            "z_note": f"used {leaked_sk} and {custom_secret}",
            "api_key": leaked_sk,
            "a_nested": {"token": "hidden", "ok": True},
        },
        known_secrets=(custom_secret,),
        ts=100.0,
    )
    assert leaked_sk not in r0["detail_json"]
    assert custom_secret not in r0["detail_json"]
    parsed_detail = json.loads(r0["detail_json"])
    assert parsed_detail["api_key"] == "[REDACTED]"
    assert parsed_detail["a_nested"]["token"] == "[REDACTED]"
    assert parsed_detail["a_nested"]["ok"] is True
    assert list(parsed_detail.keys()) == sorted(parsed_detail.keys())

    r1 = prepare_audit_record(
        prev_hash=r0["entry_hash"],
        actor="tok_1234abcd",
        action="mcp.tools_call",
        target="docs:search",
        detail={"status": 200},
        ts=101.0,
    )
    r2 = prepare_audit_record(
        prev_hash=r1["entry_hash"],
        actor="tok_1234abcd",
        action="mcp.tools_list",
        target="docs",
        detail={"count": 1},
        ts=102.0,
    )

    assert verify_audit_chain([]) == (True, None)
    assert verify_audit_chain([r0, r1, r2]) == (True, None)

    # Modified detail in middle entry.
    modified = dict(r1)
    modified["detail_json"] = '{"status":500}'
    assert verify_audit_chain([r0, modified, r2]) == (False, 1)

    # Deleted middle entry.
    assert verify_audit_chain([r0, r2]) == (False, 1)

    # Deleted first entry.
    assert verify_audit_chain([r1, r2]) == (False, 0)

    # Reordered entries.
    assert verify_audit_chain([r0, r2, r1]) == (False, 1)
    assert verify_audit_chain([r1, r0, r2]) == (False, 0)

    # Missing required field.
    incomplete = dict(r2)
    del incomplete["entry_hash"]
    assert verify_audit_chain([r0, r1, incomplete]) == (False, 2)


def test_audit_log_hmac_mode() -> None:
    key_a = b"audit-hmac-key-material-alpha"
    key_b = b"audit-hmac-key-material-beta"

    r0 = prepare_audit_record(
        prev_hash=GENESIS_HASH,
        actor="admin",
        action="token.create",
        target="tok_1",
        detail={"role": "inference"},
        hmac_key=key_a,
        ts=200.0,
    )
    r1 = prepare_audit_record(
        prev_hash=r0["entry_hash"],
        actor="admin",
        action="token.revoke",
        target="tok_1",
        detail={"reason": "rotation"},
        hmac_key=key_a,
        ts=201.0,
    )

    assert verify_audit_chain([r0, r1], hmac_key=key_a) == (True, None)
    assert verify_audit_chain([r0, r1], hmac_key=key_b) == (False, 0)
    assert verify_audit_chain([r0, r1], hmac_key=None) == (False, 0)

    plain_r0 = prepare_audit_record(
        prev_hash=GENESIS_HASH,
        actor="admin",
        action="token.create",
        target="tok_1",
        detail={"role": "inference"},
        hmac_key=None,
        ts=200.0,
    )
    assert plain_r0["entry_hash"] != r0["entry_hash"]
