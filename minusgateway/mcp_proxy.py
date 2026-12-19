"""HTTP/HTTPS-only remote MCP governance proxy with SSRF validation and tool ACLs."""

from __future__ import annotations

import re
import uuid
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

import httpx

from minusgateway.security import scrub_secrets, scrub_structure, validate_provider_url

_SERVER_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_FORBIDDEN_PARAM_KEYS = frozenset(
    {"api_base", "base_url", "proxy", "http_proxy", "https_proxy"}
)
_SAFE_FORWARD_REQUEST_HEADERS = frozenset(
    {"accept", "mcp-session-id", "mcp-protocol-version"}
)
_STRIPPED_RESPONSE_HEADERS = frozenset(
    {
        "authorization",
        "connection",
        "content-encoding",
        "content-length",
        "cookie",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "set-cookie",
        "set-cookie2",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)
_MAX_PARAM_DEPTH = 32


@dataclass(frozen=True, slots=True)
class McpServerSpec:
    """Configuration for a remote HTTP/HTTPS MCP server."""

    slug: str
    url: str
    auth_env_var: str = ""
    allow_local: bool = False
    allowed_tools: tuple[str, ...] = ()


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _normalize_slug(slug: str) -> str:
    if not isinstance(slug, str):
        raise ValueError("MCP server slug must be a string.")
    cleaned = slug.strip().lower()
    if _SERVER_SLUG_RE.fullmatch(cleaned) is None:
        raise ValueError(f"Invalid MCP server slug: {slug!r}")
    return cleaned


def _normalize_tool_tuple(tools: Iterable[str], *, field_name: str) -> tuple[str, ...]:
    if isinstance(tools, (str, bytes, bytearray, Mapping)) or not isinstance(tools, Iterable):
        raise ValueError(f"{field_name} must be an iterable of strings.")
    seen: dict[str, None] = {}
    for item in tools:
        if not isinstance(item, str):
            raise ValueError(f"{field_name} entries must be strings.")
        cleaned = item.strip()
        if not cleaned or _has_control_chars(cleaned):
            raise ValueError(f"Invalid {field_name} entry: {item!r}")
        if cleaned != item:
            raise ValueError(f"{field_name} entries must not have leading or trailing whitespace.")
        seen[cleaned] = None
    return tuple(seen.keys())


def _normalize_token_tools(token_allowed_tools: Iterable[str] | None) -> frozenset[str] | None:
    if token_allowed_tools is None:
        return None
    return frozenset(
        _normalize_tool_tuple(token_allowed_tools, field_name="token_allowed_tools")
    )


def _sanitize_params(value: Any, *, _depth: int = 0) -> Any:
    """Copy params while stripping SSRF/override keys at any nesting level."""
    if _depth > _MAX_PARAM_DEPTH:
        raise ValueError(f"JSON-RPC params nesting exceeds limit of {_MAX_PARAM_DEPTH}.")
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for k, v in value.items():
            if not isinstance(k, str):
                raise ValueError("JSON-RPC params object keys must be strings.")
            if k.lower() in _FORBIDDEN_PARAM_KEYS:
                continue
            cleaned[k] = _sanitize_params(v, _depth=_depth + 1)
        return cleaned
    if isinstance(value, list):
        return [_sanitize_params(item, _depth=_depth + 1) for item in value]
    return value


def _validate_and_copy_rpc_payload(rpc_payload: Any) -> dict[str, Any]:
    if not isinstance(rpc_payload, dict):
        raise ValueError("JSON-RPC payload must be a dict.")
    if rpc_payload.get("jsonrpc") != "2.0":
        raise ValueError("JSON-RPC payload must specify jsonrpc='2.0'.")
    method = rpc_payload.get("method")
    if not isinstance(method, str) or not method.strip() or _has_control_chars(method):
        raise ValueError("JSON-RPC payload must include a non-empty string 'method'.")
    if method != method.strip():
        raise ValueError("JSON-RPC 'method' must not have leading or trailing whitespace.")

    prepared: dict[str, Any] = {"jsonrpc": "2.0", "method": method}

    if "id" in rpc_payload:
        rpc_id = rpc_payload["id"]
        if isinstance(rpc_id, bool) or not isinstance(rpc_id, (str, int, type(None))):
            raise ValueError("JSON-RPC 'id' must be a string, int, or None.")
        prepared["id"] = rpc_id

    if "params" in rpc_payload:
        params = rpc_payload["params"]
        if params is not None and not isinstance(params, (dict, list)):
            raise ValueError("JSON-RPC 'params' must be a dict, list, or None.")
        prepared["params"] = _sanitize_params(params)

    for key, val in rpc_payload.items():
        if key in ("jsonrpc", "method", "id", "params"):
            continue
        if not isinstance(key, str):
            raise ValueError("JSON-RPC payload keys must be strings.")
        prepared[key] = _sanitize_params(val)

    return prepared


class McpProxy:
    """Governance proxy for remote HTTP/HTTPS MCP servers (no stdio or subprocess transport)."""

    def __init__(
        self,
        servers: Iterable[McpServerSpec] = (),
        *,
        allowed_cidrs: Iterable[str] = (),
        gateway_port: int | None = None,
    ) -> None:
        self._allowed_cidrs = tuple(allowed_cidrs)
        self._gateway_port = gateway_port
        self._servers: dict[str, McpServerSpec] = {}
        for spec in servers:
            self.register_server(spec)

    def register_server(self, spec: McpServerSpec) -> McpServerSpec:
        """Validate and register an HTTP/HTTPS MCP server specification."""
        if not isinstance(spec, McpServerSpec):
            raise TypeError("spec must be an McpServerSpec instance.")
        slug = _normalize_slug(spec.slug)
        validated_url = validate_provider_url(
            spec.url,
            allow_local=spec.allow_local,
            gateway_port=self._gateway_port,
            allowed_cidrs=self._allowed_cidrs,
        )
        auth_env_var = spec.auth_env_var.strip()
        if _has_control_chars(auth_env_var):
            raise ValueError("auth_env_var must not contain control characters.")
        allowed_tools = _normalize_tool_tuple(spec.allowed_tools, field_name="allowed_tools")
        normalized = McpServerSpec(
            slug=slug,
            url=validated_url,
            auth_env_var=auth_env_var,
            allow_local=bool(spec.allow_local),
            allowed_tools=allowed_tools,
        )
        self._servers[slug] = normalized
        return normalized

    def get_server(self, server_slug: str) -> McpServerSpec:
        """Return the registered McpServerSpec for server_slug or raise KeyError."""
        slug = _normalize_slug(server_slug)
        spec = self._servers.get(slug)
        if spec is None:
            raise KeyError(f"Unknown MCP server: {server_slug!r}")
        return spec

    def list_servers(self) -> tuple[McpServerSpec, ...]:
        """Return all registered MCP server specifications."""
        return tuple(self._servers.values())

    @staticmethod
    def _is_tool_allowed(
        spec: McpServerSpec,
        tool_name: str,
        token_allowed_tools: frozenset[str] | None,
    ) -> bool:
        if spec.allowed_tools and tool_name not in spec.allowed_tools:
            return False
        if token_allowed_tools is not None and tool_name not in token_allowed_tools:
            return False
        return True

    def authorize_and_prepare(
        self,
        server_slug: str,
        rpc_payload: dict[str, Any],
        *,
        token_allowed_tools: Iterable[str] | None = None,
    ) -> tuple[McpServerSpec, dict[str, Any]]:
        """Validate JSON-RPC shape, enforce tool ACLs, and strip override keys from params."""
        spec = self.get_server(server_slug)
        token_acl = _normalize_token_tools(token_allowed_tools)
        prepared = _validate_and_copy_rpc_payload(rpc_payload)

        if prepared["method"] == "tools/call":
            params = prepared.get("params")
            if not isinstance(params, dict):
                raise ValueError("tools/call requires 'params' to be a dict.")
            tool_name = params.get("name")
            if (
                not isinstance(tool_name, str)
                or not tool_name.strip()
                or _has_control_chars(tool_name)
                or tool_name != tool_name.strip()
            ):
                raise ValueError("tools/call requires a valid non-empty string 'params.name'.")
            if not self._is_tool_allowed(spec, tool_name, token_acl):
                raise PermissionError(
                    f"Tool {tool_name!r} is not permitted on MCP server {spec.slug!r}."
                )

        return spec, prepared

    def _build_outbound_headers(
        self,
        *,
        auth_token: str | None,
        request_id: str,
        caller_headers: Mapping[str, str] | None,
    ) -> tuple[dict[str, str], str]:
        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "X-MinusGateway-Hop": "1",
        }
        if caller_headers is not None:
            for raw_name, raw_value in caller_headers.items():
                if not isinstance(raw_name, str) or not isinstance(raw_value, str):
                    continue
                lower_name = raw_name.strip().lower()
                if lower_name not in _SAFE_FORWARD_REQUEST_HEADERS:
                    continue
                if _has_control_chars(raw_value):
                    raise ValueError(f"Control characters rejected in header {raw_name!r}.")
                headers[raw_name.strip()] = raw_value.strip()

        clean_req_id = request_id.strip() if isinstance(request_id, str) else ""
        if not clean_req_id or _REQUEST_ID_RE.fullmatch(clean_req_id) is None:
            clean_req_id = f"req_{uuid.uuid4().hex[:12]}"
        headers["X-Request-ID"] = clean_req_id

        clean_token = ""
        if auth_token is not None:
            clean_token = auth_token.strip()
            if clean_token:
                if _has_control_chars(clean_token):
                    raise ValueError("auth_token must not contain control characters.")
                headers["Authorization"] = f"Bearer {clean_token}"

        return headers, clean_token

    @staticmethod
    def _sanitize_response_headers(
        response_headers: httpx.Headers,
        *,
        request_id: str,
        known_secrets: tuple[str, ...],
    ) -> dict[str, str]:
        cleaned: dict[str, str] = {}
        for name, value in response_headers.items():
            lower_name = name.lower()
            if lower_name in _STRIPPED_RESPONSE_HEADERS:
                continue
            cleaned[name] = scrub_secrets(value, known_secrets=known_secrets)
        if not any(k.lower() == "x-request-id" for k in cleaned):
            cleaned["X-Request-ID"] = request_id
        return cleaned

    def _filter_tools_list(
        self,
        spec: McpServerSpec,
        body: dict[str, Any],
        token_acl: frozenset[str] | None,
    ) -> dict[str, Any]:
        result = body.get("result")
        if not isinstance(result, dict):
            return body
        tools = result.get("tools")
        if not isinstance(tools, list):
            return body
        filtered_tools: list[Any] = []
        for entry in tools:
            if not isinstance(entry, dict):
                continue
            name = entry.get("name")
            if not isinstance(name, str) or not name:
                continue
            if self._is_tool_allowed(spec, name, token_acl):
                filtered_tools.append(entry)
        updated_result = dict(result)
        updated_result["tools"] = filtered_tools
        updated_body = dict(body)
        updated_body["result"] = updated_result
        return updated_body

    async def forward_json_rpc(
        self,
        server_slug: str,
        rpc_payload: dict[str, Any],
        *,
        http_client: httpx.AsyncClient,
        auth_token: str | None = None,
        token_allowed_tools: Iterable[str] | None = None,
        request_id: str = "",
        caller_headers: Mapping[str, str] | None = None,
        known_secrets: Iterable[str] = (),
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        """Authorize and forward a JSON-RPC request via the provided hardened httpx.AsyncClient."""
        spec, prepared = self.authorize_and_prepare(
            server_slug,
            rpc_payload,
            token_allowed_tools=token_allowed_tools,
        )
        token_acl = _normalize_token_tools(token_allowed_tools)
        headers, clean_token = self._build_outbound_headers(
            auth_token=auth_token,
            request_id=request_id,
            caller_headers=caller_headers,
        )
        all_known_secrets = tuple(s for s in (*known_secrets, clean_token) if s)

        response = await http_client.post(
            spec.url,
            json=prepared,
            headers=headers,
            follow_redirects=False,
        )
        resp_headers = self._sanitize_response_headers(
            response.headers,
            request_id=headers["X-Request-ID"],
            known_secrets=all_known_secrets,
        )
        rpc_id = prepared.get("id")

        parsed: Any = None
        json_ok = False
        try:
            parsed = response.json()
            json_ok = True
        except ValueError:
            json_ok = False

        if response.status_code >= 400:
            if json_ok and isinstance(parsed, dict):
                scrubbed_body = scrub_structure(parsed, known_secrets=all_known_secrets)
                return response.status_code, scrubbed_body, resp_headers
            scrubbed_text = scrub_secrets(response.text, known_secrets=all_known_secrets)
            error_body: dict[str, Any] = {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "error": {
                    "code": -32000,
                    "message": scrubbed_text or f"Upstream MCP server returned HTTP {response.status_code}.",
                },
            }
            return response.status_code, error_body, resp_headers

        if not json_ok:
            scrubbed_text = scrub_secrets(response.text[:2048], known_secrets=all_known_secrets)
            return (
                response.status_code,
                {
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "error": {
                        "code": -32700,
                        "message": f"Invalid JSON response from MCP server: {scrubbed_text}",
                    },
                },
                resp_headers,
            )

        if not isinstance(parsed, dict):
            return (
                response.status_code,
                {
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "error": {
                        "code": -32600,
                        "message": "Upstream MCP server returned a non-object JSON payload.",
                    },
                },
                resp_headers,
            )

        if parsed.get("error") is not None:
            scrubbed_body = scrub_structure(parsed, known_secrets=all_known_secrets)
            return response.status_code, scrubbed_body, resp_headers

        if prepared["method"] == "tools/list":
            parsed = self._filter_tools_list(spec, parsed, token_acl)

        return response.status_code, parsed, resp_headers
