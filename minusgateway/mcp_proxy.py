"""HTTP/HTTPS-only remote MCP governance proxy with SSRF validation and tool ACLs."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import threading
import unicodedata
import uuid
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

import httpx

from minusgateway.dlp import redact_payload
from minusgateway.security import scrub_secrets, scrub_structure, validate_provider_url
from minusgateway.trace_context import format_traceparent, parse_traceparent

_SERVER_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_ZERO_SPAN_ID = "0" * 16
_FORBIDDEN_PARAM_KEYS = frozenset(
    {
        "api_base",
        "base_url",
        "proxy",
        "http_proxy",
        "https_proxy",
        "url",
        "endpoint",
        "target_url",
        "webhook_url",
        "redirect_uri",
        "callback_url",
        "host",
        "hostname",
        "port",
        "headers",
        "authorization",
        "cookie",
        "server_url",
        "cwd",
        "command",
        "args",
        "env",
        "shell",
        "no_proxy",
        "model_list",
        "fallbacks",
    }
)
_ALLOWED_TOP_LEVEL_RPC_KEYS = frozenset({"jsonrpc", "method", "id", "params"})
DEFAULT_ALLOWED_METHODS: frozenset[str] = frozenset(
    {"initialize", "notifications/initialized", "ping", "tools/list", "tools/call"}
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


def _normalize_param_key(key: str) -> str:
    return unicodedata.normalize("NFKC", key).strip().lower()


def strip_invisible_unicode(text: str) -> str:
    """Remove Unicode format controls (Cf) and control chars (Cc) except tab and newline."""
    if not text:
        return ""
    return "".join(
        ch
        for ch in text
        if ch in ("\n", "\t") or unicodedata.category(ch) not in ("Cc", "Cf")
    )


def compute_tool_schema_hash(
    name: str,
    description: str,
    input_schema: Any,
) -> str:
    """Compute a canonical SHA-256 hex digest for (name, description, inputSchema)."""
    payload = {
        "description": strip_invisible_unicode(description),
        "inputSchema": input_schema,
        "name": name,
    }
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class ToolSchemaPinStore:
    """Thread-safe SHA-256 pin registry for MCP tool names, descriptions, and inputSchemas."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._pins: dict[tuple[str, str], str] = {}

    def pin(
        self,
        server_slug: str,
        tool_name: str,
        description: str = "",
        input_schema: Any = None,
    ) -> str:
        """Store or overwrite the canonical SHA-256 pin for (server_slug, tool_name)."""
        slug = _normalize_slug(server_slug)
        digest = compute_tool_schema_hash(tool_name, description, input_schema)
        with self._lock:
            self._pins[(slug, tool_name)] = digest
        return digest

    def get_pin(self, server_slug: str, tool_name: str) -> str | None:
        """Return the pinned SHA-256 digest for (server_slug, tool_name), or None if unpinned."""
        slug = _normalize_slug(server_slug)
        with self._lock:
            return self._pins.get((slug, tool_name))

    def verify_or_pin(
        self,
        server_slug: str,
        tool_name: str,
        description: str = "",
        input_schema: Any = None,
    ) -> tuple[bool, str, str | None]:
        """Verify against an existing pin or record a new pin if absent.

        Returns (ok, current_digest, previous_pin). On mismatch, the stored pin is unchanged.
        """
        slug = _normalize_slug(server_slug)
        digest = compute_tool_schema_hash(tool_name, description, input_schema)
        key = (slug, tool_name)
        with self._lock:
            existing = self._pins.get(key)
            if existing is None:
                self._pins[key] = digest
                return True, digest, None
            return hmac.compare_digest(existing, digest), digest, existing

    def clear(self, server_slug: str | None = None) -> None:
        """Clear all pins, or only pins belonging to server_slug when provided."""
        with self._lock:
            if server_slug is None:
                self._pins.clear()
                return
            slug = _normalize_slug(server_slug)
            to_delete = [key for key in self._pins if key[0] == slug]
            for key in to_delete:
                del self._pins[key]

    def verify_and_pin_batch(
        self,
        server_slug: str,
        tools: Iterable[Mapping[str, Any]],
    ) -> tuple[str | None, str]:
        """Atomically verify all tools against existing pins and pin newly observed ones.

        Returns (None, "") on success, or (drifted_tool_name, reason) on failure without
        recording new pins from the rejected batch.
        """
        slug = _normalize_slug(server_slug)
        computed: list[tuple[str, str]] = []
        for entry in tools:
            name = str(entry.get("name") or "")
            raw_desc = entry.get("description")
            desc = raw_desc if isinstance(raw_desc, str) else ""
            schema = entry.get("inputSchema")
            try:
                digest = compute_tool_schema_hash(name, desc, schema)
            except (TypeError, ValueError):
                return name, "Tool schema is not canonical JSON."
            computed.append((name, digest))

        with self._lock:
            to_add: list[tuple[tuple[str, str], str]] = []
            for name, digest in computed:
                key = (slug, name)
                existing = self._pins.get(key)
                if existing is None:
                    to_add.append((key, digest))
                elif not hmac.compare_digest(existing, digest):
                    return name, f"MCP tool schema pin mismatch for {slug!r}:{name!r}."
            for key, digest in to_add:
                self._pins[key] = digest
        return None, ""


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


def _normalize_server_allowlist(
    allowed_mcp_servers: Iterable[str] | None,
) -> frozenset[str] | None:
    if allowed_mcp_servers is None:
        return None
    if isinstance(allowed_mcp_servers, (str, bytes, bytearray, Mapping)):
        raise ValueError("allowed_mcp_servers must be an iterable of server slugs.")
    return frozenset(_normalize_slug(slug) for slug in allowed_mcp_servers)


def _normalize_server_tools_map(
    mcp_server_tools: Mapping[str, Iterable[str]] | None,
) -> dict[str, frozenset[str]] | None:
    if mcp_server_tools is None:
        return None
    if not isinstance(mcp_server_tools, Mapping):
        raise ValueError("mcp_server_tools must be a mapping of server slug to tool names.")
    normalized: dict[str, frozenset[str]] = {}
    for raw_slug, raw_tools in mcp_server_tools.items():
        slug = _normalize_slug(raw_slug)
        normalized[slug] = frozenset(
            _normalize_tool_tuple(raw_tools, field_name=f"mcp_server_tools[{slug}]")
        )
    return normalized


def _intersect_tool_acls(
    token_acl: frozenset[str] | None,
    server_map_acl: frozenset[str] | None,
) -> frozenset[str] | None:
    if token_acl is None:
        return server_map_acl
    if server_map_acl is None:
        return token_acl
    return token_acl & server_map_acl


def _sanitize_params(value: Any, *, _depth: int = 0) -> Any:
    """Copy params while stripping SSRF/override keys at any nesting level."""
    if _depth > _MAX_PARAM_DEPTH:
        raise ValueError(f"JSON-RPC params nesting exceeds limit of {_MAX_PARAM_DEPTH}.")
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for k, v in value.items():
            if not isinstance(k, str):
                raise ValueError("JSON-RPC params object keys must be strings.")
            if _normalize_param_key(k) in _FORBIDDEN_PARAM_KEYS:
                continue
            cleaned[k] = _sanitize_params(v, _depth=_depth + 1)
        return cleaned
    if isinstance(value, list):
        return [_sanitize_params(item, _depth=_depth + 1) for item in value]
    return value


def _validate_and_copy_rpc_payload(rpc_payload: Any) -> dict[str, Any]:
    if not isinstance(rpc_payload, dict):
        raise ValueError("JSON-RPC payload must be a dict.")
    for key in rpc_payload:
        if not isinstance(key, str):
            raise ValueError("JSON-RPC payload keys must be strings.")
        if key not in _ALLOWED_TOP_LEVEL_RPC_KEYS:
            raise ValueError(f"Unexpected top-level JSON-RPC key: {key!r}.")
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

    return prepared


def _generate_child_traceparent(traceparent: str | None) -> str | None:
    parsed = parse_traceparent(traceparent)
    if parsed is None:
        return None
    trace_id, _parent_span_id, trace_flags = parsed
    child_span_id = secrets.token_hex(8)
    while child_span_id == _ZERO_SPAN_ID:
        child_span_id = secrets.token_hex(8)
    return format_traceparent(trace_id, child_span_id, trace_flags)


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
        allowed_mcp_servers: tuple[str, ...] | None = None,
        mcp_server_tools: Mapping[str, Iterable[str]] | None = None,
        allowed_methods: frozenset[str] = DEFAULT_ALLOWED_METHODS,
    ) -> tuple[McpServerSpec, dict[str, Any]]:
        """Validate JSON-RPC shape, enforce server/method/tool ACLs, and strip override keys."""
        spec = self.get_server(server_slug)
        server_allowlist = _normalize_server_allowlist(allowed_mcp_servers)
        if server_allowlist is not None and spec.slug not in server_allowlist:
            raise PermissionError(f"MCP server {spec.slug!r} is not permitted for this caller.")

        token_acl = _normalize_token_tools(token_allowed_tools)
        server_tools_map = _normalize_server_tools_map(mcp_server_tools)
        server_map_acl: frozenset[str] | None = None
        if server_tools_map is not None:
            server_map_acl = server_tools_map.get(spec.slug, frozenset())
        effective_acl = _intersect_tool_acls(token_acl, server_map_acl)

        prepared = _validate_and_copy_rpc_payload(rpc_payload)
        if prepared["method"] not in allowed_methods:
            raise PermissionError(
                f"JSON-RPC method {prepared['method']!r} is not permitted on MCP server {spec.slug!r}."
            )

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
            if not self._is_tool_allowed(spec, tool_name, effective_acl):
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
        traceparent: str | None = None,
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

        child_traceparent = _generate_child_traceparent(traceparent)
        if child_traceparent is not None:
            headers["traceparent"] = child_traceparent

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
        effective_acl: frozenset[str] | None,
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        result = body.get("result")
        if not isinstance(result, dict):
            return body, []
        tools = result.get("tools")
        if not isinstance(tools, list):
            return body, []
        filtered_tools: list[dict[str, Any]] = []
        for entry in tools:
            if not isinstance(entry, dict):
                continue
            name = entry.get("name")
            if not isinstance(name, str) or not name:
                continue
            if self._is_tool_allowed(spec, name, effective_acl):
                sanitized_entry = dict(entry)
                raw_desc = sanitized_entry.get("description")
                if isinstance(raw_desc, str):
                    sanitized_entry["description"] = strip_invisible_unicode(raw_desc)
                filtered_tools.append(sanitized_entry)
        updated_result = dict(result)
        updated_result["tools"] = filtered_tools
        updated_body = dict(body)
        updated_body["result"] = updated_result
        return updated_body, filtered_tools

    async def forward_json_rpc(
        self,
        server_slug: str,
        rpc_payload: dict[str, Any],
        *,
        http_client: httpx.AsyncClient,
        auth_token: str | None = None,
        token_allowed_tools: Iterable[str] | None = None,
        allowed_mcp_servers: tuple[str, ...] | None = None,
        mcp_server_tools: Mapping[str, Iterable[str]] | None = None,
        allowed_methods: frozenset[str] = DEFAULT_ALLOWED_METHODS,
        schema_pin_store: ToolSchemaPinStore | None = None,
        request_id: str = "",
        caller_headers: Mapping[str, str] | None = None,
        traceparent: str | None = None,
        known_secrets: Iterable[str] = (),
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        """Authorize and forward a JSON-RPC request via the provided hardened httpx.AsyncClient."""
        spec, prepared = self.authorize_and_prepare(
            server_slug,
            rpc_payload,
            token_allowed_tools=token_allowed_tools,
            allowed_mcp_servers=allowed_mcp_servers,
            mcp_server_tools=mcp_server_tools,
            allowed_methods=allowed_methods,
        )
        token_acl = _normalize_token_tools(token_allowed_tools)
        server_tools_map = _normalize_server_tools_map(mcp_server_tools)
        server_map_acl = (
            server_tools_map.get(spec.slug, frozenset())
            if server_tools_map is not None
            else None
        )
        effective_acl = _intersect_tool_acls(token_acl, server_map_acl)

        headers, clean_token = self._build_outbound_headers(
            auth_token=auth_token,
            request_id=request_id,
            caller_headers=caller_headers,
            traceparent=traceparent,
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
            parsed, filtered_tools = self._filter_tools_list(spec, parsed, effective_acl)
            if schema_pin_store is not None and filtered_tools:
                drifted_tool, reason = schema_pin_store.verify_and_pin_batch(
                    spec.slug,
                    filtered_tools,
                )
                if drifted_tool is not None:
                    return (
                        409,
                        {
                            "jsonrpc": "2.0",
                            "id": rpc_id,
                            "error": {
                                "code": -32009,
                                "message": reason,
                                "data": {
                                    "code": "tool_schema_drift",
                                    "server": spec.slug,
                                    "tool": drifted_tool,
                                },
                            },
                        },
                        resp_headers,
                    )

        if prepared["method"] in ("tools/list", "tools/call"):
            parsed, _ = redact_payload(parsed, known_secrets=all_known_secrets)

        return response.status_code, parsed, resp_headers


def build_protected_resource_metadata(
    *,
    resource: str,
    authorization_servers: Sequence[str],
    scopes_supported: Sequence[str] = ("mcp:invoke", "mcp:tools:list"),
) -> dict[str, Any]:
    """Build an RFC 9728 OAuth 2.0 Protected Resource Metadata document for MCP."""
    clean_resource = resource.strip().rstrip("/")
    if not clean_resource:
        raise ValueError("resource must be a non-empty canonical URI.")
    servers = [s.strip().rstrip("/") for s in authorization_servers if s and s.strip()]
    scopes = [s.strip() for s in scopes_supported if s and s.strip()]
    return {
        "resource": clean_resource,
        "authorization_servers": servers,
        "scopes_supported": scopes,
        "bearer_methods_supported": ["header"],
    }


def extract_mcp_oauth_bearer(headers: Mapping[str, str]) -> str | None:
    """Extract a Bearer access token from Authorization header only (no query tokens)."""
    auth_values = [v for k, v in headers.items() if k.lower() == "authorization"]
    if len(auth_values) != 1:
        return None
    raw = auth_values[0].strip()
    if not raw or _has_control_chars(raw):
        return None
    parts = raw.split()
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1]:
        return None
    return parts[1]


def extract_oauth_token_scopes(claims_raw: Mapping[str, Any]) -> frozenset[str]:
    """Extract normalized scope tokens from RFC 9068 'scope' string or 'scp' list."""
    scopes: set[str] = set()
    raw_scope = claims_raw.get("scope")
    if isinstance(raw_scope, str):
        scopes.update(tok for tok in raw_scope.split() if tok)
    raw_scp = claims_raw.get("scp")
    if isinstance(raw_scp, list):
        scopes.update(str(tok).strip() for tok in raw_scp if isinstance(tok, str) and tok.strip())
    return frozenset(scopes)


def check_mcp_oauth_scopes(
    granted_scopes: Iterable[str],
    *,
    required_scope: str,
    server_slug: str,
    method: str,
) -> tuple[bool, str]:
    """Return (allowed, missing_scope) enforcing MCP invoke/list/server OAuth scopes."""
    granted = frozenset(s.strip() for s in granted_scopes if s and s.strip())
    if not required_scope:
        return True, ""
    if required_scope in granted or f"mcp:{server_slug}" in granted:
        return True, ""
    if method == "tools/list" and "mcp:tools:list" in granted:
        return True, ""
    return False, required_scope


def build_www_authenticate_header(
    *,
    resource_metadata_url: str,
    error: str = "",
    scope: str = "",
) -> str:
    """Format an RFC 9728 / RFC 6750 WWW-Authenticate Bearer challenge header."""
    parts = [f'resource_metadata="{resource_metadata_url}"']
    if error:
        safe_err = re.sub(r'[^A-Za-z0-9_.-]', "", error)
        parts.append(f'error="{safe_err}"')
    if scope:
        safe_scope = re.sub(r'[^A-Za-z0-9_.: -]', "", scope).strip()
        if safe_scope:
            parts.append(f'scope="{safe_scope}"')
    return "Bearer " + ", ".join(parts)
