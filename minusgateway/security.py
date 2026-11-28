"""Security primitives: secret scrubbing, SSRF IP-pinning transport, body limit ASGI middleware, and key hashing."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import socket
import ssl
from collections.abc import AsyncIterator, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import httpcore
import httpx
from starlette.types import ASGIApp, Message, Receive, Scope, Send

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
CGNAT_NETWORK = ipaddress.IPv4Network("100.64.0.0/10")
BENCHMARK_NETWORK = ipaddress.IPv4Network("198.18.0.0/15")
NAT64_WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")
NAT64_LOCAL = ipaddress.IPv6Network("64:ff9b:1::/48")

_SENSITIVE_DICT_KEYS = frozenset(
    {"authorization", "api_key", "apikey", "secret", "password", "token", "cookie", "x-api-key"}
)

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bAIza[0-9A-Za-z_-]{8,64}\b"), "[REDACTED:GOOGLE_KEY]"),
    (re.compile(r"\bnvapi-[0-9A-Za-z_-]{8,128}\b"), "[REDACTED:NVIDIA_KEY]"),
    (re.compile(r"\bcfut_[0-9A-Za-z_-]{8,128}\b"), "[REDACTED:CLOUDFLARE_KEY]"),
    (re.compile(r"\boc_sk_[0-9A-Za-z_-]{8,128}\b"), "[REDACTED:OPENCODE_KEY]"),
    (
        re.compile(r"\bsk-(?:proj-|svcacct-|or-v1-|or-|ant-api\d+-|ant-|lf-)?[0-9A-Za-z_-]{8,256}\b"),
        "[REDACTED:SK_KEY]",
    ),
    (re.compile(r"\bpk-lf-[0-9A-Za-z_-]{8,128}\b"), "[REDACTED:LANGFUSE_PK]"),
    (re.compile(r"\bgsk_[0-9A-Za-z_-]{8,128}\b"), "[REDACTED:GROQ_KEY]"),
    (re.compile(r"\bcsk[-_][0-9A-Za-z_-]{8,128}\b"), "[REDACTED:CEREBRAS_KEY]"),
    (re.compile(r"\bmgw[-_][0-9A-Za-z_-]{4,128}\b"), "[REDACTED:GATEWAY_KEY]"),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED:AWS_KEY]"),
    (re.compile(r"\bgh[pousr]_[0-9A-Za-z_]{16,255}\b"), "[REDACTED:GITHUB_TOKEN]"),
    (
        re.compile(
            r"(?i)(\b(?:authorization|x-api-key|api-key)\s*[:=]\s*(?:bearer\s+|basic\s+)?|\b(?:bearer|basic)\s+)[A-Za-z0-9._~+/=-]{6,512}"
        ),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"\beyJ[0-9A-Za-z_-]{8,512}\.[0-9A-Za-z_-]{8,512}\.[0-9A-Za-z_-]{8,512}\b"),
        "[REDACTED:JWT]",
    ),
    (
        re.compile(r"(?i)(https?://)[^/\s:@]{1,128}:[^/\s@]{1,128}@"),
        r"\1[REDACTED]@",
    ),
    (
        re.compile(r"(?i)([?&](?:key|api_key|apikey|token|access_token|secret)=)[^&\s\"']{4,256}"),
        r"\1[REDACTED]",
    ),
)

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,128}\.[A-Za-z]{2,24}\b")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_PHONE_RE = re.compile(
    r"(?<!\d)(?:\+\d{1,3}[-.\s])?(?:\(\d{3}\)[-.\s]|\d{3}[-.\s])\d{3}[-.\s]\d{4}(?!\d)"
)
_OBFUSCATED_IP_TOKEN_RE = re.compile(r"^(?:0x[0-9a-f]+|0[0-7]+|\d+)$", re.IGNORECASE)


class SSRFBlockedError(ValueError):
    """Raised when an upstream URL or resolved IP violates SSRF safety policy."""


def is_loopback_bind_host(host: str) -> bool:
    """Return True only when the server binds strictly to loopback."""
    normalized = host.strip().lower().rstrip(".")
    return normalized in LOOPBACK_HOSTS


def scrub_secrets(
    text: str,
    *,
    known_secrets: Iterable[str] = (),
    include_pii: bool = False,
) -> str:
    """Redact API keys, auth headers, JWTs, URL credentials, and optional PII in linear time."""
    if not text:
        return ""
    out = text[:65536]
    ordered = sorted({s for s in known_secrets if s and len(s) >= 8}, key=len, reverse=True)
    for secret in ordered:
        if secret in out:
            out = out.replace(secret, "[REDACTED:CONFIG_KEY]")
    for pattern, replacement in _SECRET_PATTERNS:
        out = pattern.sub(replacement, out)
    if include_pii:
        out = _EMAIL_RE.sub("[REDACTED_EMAIL]", out)
        out = _SSN_RE.sub("[REDACTED_SSN]", out)
        out = _PHONE_RE.sub("[REDACTED_PHONE]", out)
    return out


def scrub_structure(
    data: Any,
    *,
    known_secrets: Iterable[str] = (),
    include_pii: bool = False,
    _depth: int = 0,
) -> Any:
    """Recursively redact secrets inside JSON-like structures up to depth 32."""
    if _depth > 32:
        return "[TRUNCATED]"
    if isinstance(data, str):
        return scrub_secrets(data, known_secrets=known_secrets, include_pii=include_pii)
    if isinstance(data, dict):
        cleaned: dict[Any, Any] = {}
        for k, v in data.items():
            if isinstance(k, str) and k.lower() in _SENSITIVE_DICT_KEYS:
                cleaned[k] = "[REDACTED]"
            else:
                cleaned[k] = scrub_structure(
                    v,
                    known_secrets=known_secrets,
                    include_pii=include_pii,
                    _depth=_depth + 1,
                )
        return cleaned
    if isinstance(data, list):
        return [
            scrub_structure(item, known_secrets=known_secrets, include_pii=include_pii, _depth=_depth + 1)
            for item in data
        ]
    if isinstance(data, tuple):
        return tuple(
            scrub_structure(item, known_secrets=known_secrets, include_pii=include_pii, _depth=_depth + 1)
            for item in data
        )
    return data


def unwrap_ip_addresses(ip_str: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Unwrap IPv4-mapped, IPv4-compatible (::/96), NAT64, 6to4, and Teredo IPv6 addresses."""
    clean = ip_str.split("%", 1)[0].strip()
    addr = ipaddress.ip_address(clean)
    results: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [addr]
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            results.append(addr.ipv4_mapped)
        if addr.sixtofour is not None:
            results.append(addr.sixtofour)
        if addr.teredo is not None:
            results.extend(addr.teredo)
        raw_int = int(addr)
        if (raw_int >> 32) == 0 and addr not in (
            ipaddress.IPv6Address("::"),
            ipaddress.IPv6Address("::1"),
        ):
            results.append(ipaddress.IPv4Address(raw_int & 0xFFFFFFFF))
        if addr in NAT64_WELL_KNOWN or addr in NAT64_LOCAL:
            results.append(ipaddress.IPv4Address(raw_int & 0xFFFFFFFF))
    return results


def assert_ip_allowed(
    ip_str: str,
    *,
    allow_local: bool = False,
    allowed_cidrs: tuple[str, ...] = (),
) -> None:
    """Validate that a resolved IP address obeys cloud vs opt-in local SSRF rules."""
    if "%" in ip_str and not allow_local:
        raise SSRFBlockedError(f"Scoped IPv6 zone ID rejected: {ip_str}")

    unwrapped = unwrap_ip_addresses(ip_str)
    parsed_cidrs = tuple(ipaddress.ip_network(c, strict=False) for c in allowed_cidrs)

    for addr in unwrapped:
        if addr.is_link_local or addr.is_unspecified or addr.is_multicast:
            raise SSRFBlockedError(f"Disallowed link-local/unspecified/multicast IP: {addr}")
        if isinstance(addr, ipaddress.IPv4Address) and (addr in CGNAT_NETWORK or addr in BENCHMARK_NETWORK):
            if not (allow_local and any(addr in net for net in parsed_cidrs)):
                raise SSRFBlockedError(f"Disallowed CGNAT/benchmark IP: {addr}")

        if allow_local:
            if addr.is_loopback:
                continue
            if any(addr in net for net in parsed_cidrs):
                continue
            if addr.is_global and not addr.is_private and not addr.is_reserved:
                continue
            raise SSRFBlockedError(f"Non-loopback private IP rejected without allowed_cidrs: {addr}")

        if not addr.is_global or addr.is_private or addr.is_loopback or addr.is_reserved:
            raise SSRFBlockedError(f"Non-public upstream IP rejected: {addr}")


def validate_provider_url(
    url: str,
    *,
    allow_local: bool = False,
    gateway_port: int | None = None,
    allowed_cidrs: tuple[str, ...] = (),
) -> str:
    """Validate scheme, host, port, and static IP safety of a provider or telemetry URL."""
    raw = (url or "").strip()
    if not raw or any(ch.isspace() or ord(ch) < 32 for ch in raw) or "\\" in raw:
        raise SSRFBlockedError("Invalid whitespace or control character in URL")

    split = urlsplit(raw)
    try:
        hx = httpx.URL(raw)
    except Exception as exc:
        raise SSRFBlockedError(f"Malformed URL: {exc}") from exc

    scheme = split.scheme.lower()
    if split.username is not None or split.password is not None or "@" in split.netloc:
        raise SSRFBlockedError("URL userinfo is prohibited")
    if split.query or split.fragment:
        raise SSRFBlockedError("URL query and fragment are prohibited in provider base URLs")
    if ".." in split.path.split("/") or "%2e" in split.path.lower():
        raise SSRFBlockedError("Path traversal segments prohibited in URL")

    host = (split.hostname or "").rstrip(".").lower()
    hx_host = (hx.host or "").rstrip(".").lower()
    if not host or host != hx_host:
        raise SSRFBlockedError("Mismatched or missing URL host")

    port = split.port
    if gateway_port is not None and host in LOOPBACK_HOSTS and port == gateway_port:
        raise SSRFBlockedError(f"Provider URL cannot target gateway self-port {gateway_port}")

    if not allow_local:
        if scheme != "https":
            raise SSRFBlockedError(f"Non-HTTPS provider URL rejected: {scheme}")
        if port not in (None, 443):
            raise SSRFBlockedError(f"Non-standard HTTPS port rejected: {port}")
        if host in LOOPBACK_HOSTS or host.endswith(".localhost") or host.endswith(".local") or host.endswith(".internal"):
            raise SSRFBlockedError(f"Local/internal hostname rejected: {host}")
    else:
        if scheme not in ("http", "https"):
            raise SSRFBlockedError(f"Unsupported URL scheme: {scheme}")
        if host in ("0.0.0.0", "::"):
            raise SSRFBlockedError(f"Wildcard host rejected: {host}")

    parsed_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        parsed_ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        if _OBFUSCATED_IP_TOKEN_RE.match(host):
            raise SSRFBlockedError(f"Obfuscated numeric IP host rejected: {host}")

    if parsed_ip is not None:
        assert_ip_allowed(str(parsed_ip), allow_local=allow_local, allowed_cidrs=allowed_cidrs)

    return raw


class PinnedSSRFNetworkBackend(httpcore.AsyncNetworkBackend):
    """Async httpcore network backend that pins DNS resolution and blocks private/metadata IPs."""

    def __init__(
        self,
        *,
        allow_local: bool = False,
        allowed_cidrs: tuple[str, ...] = (),
        gateway_port: int | None = None,
        inner: httpcore.AsyncNetworkBackend | None = None,
    ) -> None:
        self._allow_local = allow_local
        self._allowed_cidrs = allowed_cidrs
        self._gateway_port = gateway_port
        self._inner = inner or httpcore.AnyIOBackend()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        clean_host = host.strip("[]").rstrip(".").lower()
        if self._gateway_port is not None and port == self._gateway_port and clean_host in LOOPBACK_HOSTS:
            raise SSRFBlockedError(f"Blocked connection targeting gateway self-port {port}")

        loop = asyncio.get_running_loop()
        infos = await loop.getaddrinfo(
            clean_host,
            port,
            family=socket.AF_UNSPEC,
            type=socket.SOCK_STREAM,
        )
        if not infos:
            raise SSRFBlockedError(f"DNS returned no addresses for {clean_host}")

        validated_ips: list[str] = []
        seen_ips: set[str] = set()
        for _, _, _, _, sockaddr in infos:
            ip_str = str(sockaddr[0])
            assert_ip_allowed(
                ip_str,
                allow_local=self._allow_local,
                allowed_cidrs=self._allowed_cidrs,
            )
            if self._gateway_port is not None and port == self._gateway_port:
                try:
                    if ipaddress.ip_address(ip_str.split("%", 1)[0]).is_loopback:
                        raise SSRFBlockedError(f"Blocked loopback connection on gateway self-port {port}")
                except ValueError:
                    pass
            if ip_str not in seen_ips:
                seen_ips.add(ip_str)
                validated_ips.append(ip_str)

        last_exc: Exception | None = None
        for pinned_ip in validated_ips:
            try:
                return await self._inner.connect_tcp(
                    host=pinned_ip,
                    port=port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except (httpcore.ConnectError, httpcore.ConnectTimeout, OSError) as exc:
                last_exc = exc

        if last_exc is not None:
            raise last_exc
        raise httpcore.ConnectError(f"Failed to connect to resolved addresses for {clean_host}")

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        raise SSRFBlockedError("Unix domain sockets are disabled")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


@contextmanager
def _map_httpcore_errors() -> Iterator[None]:
    """Translate httpcore transport errors into httpx exception types."""
    try:
        yield
    except httpcore.ConnectTimeout as exc:
        raise httpx.ConnectTimeout(str(exc)) from exc
    except httpcore.ReadTimeout as exc:
        raise httpx.ReadTimeout(str(exc)) from exc
    except httpcore.WriteTimeout as exc:
        raise httpx.WriteTimeout(str(exc)) from exc
    except httpcore.PoolTimeout as exc:
        raise httpx.PoolTimeout(str(exc)) from exc
    except httpcore.TimeoutException as exc:
        raise httpx.TimeoutException(str(exc)) from exc
    except httpcore.ConnectError as exc:
        raise httpx.ConnectError(str(exc)) from exc
    except httpcore.ReadError as exc:
        raise httpx.ReadError(str(exc)) from exc
    except httpcore.WriteError as exc:
        raise httpx.WriteError(str(exc)) from exc
    except httpcore.UnsupportedProtocol as exc:
        raise httpx.UnsupportedProtocol(str(exc)) from exc
    except httpcore.ProtocolError as exc:
        raise httpx.ProtocolError(str(exc)) from exc
    except httpcore.NetworkError as exc:
        raise httpx.NetworkError(str(exc)) from exc


class _PinnedAsyncByteStream(httpx.AsyncByteStream):
    """Wrap an httpcore stream in an httpx.AsyncByteStream with error mapping."""

    def __init__(self, httpcore_stream: Any) -> None:
        self._stream = httpcore_stream

    async def __aiter__(self) -> AsyncIterator[bytes]:
        with _map_httpcore_errors():
            async for chunk in self._stream:
                yield chunk

    async def aclose(self) -> None:
        if hasattr(self._stream, "aclose"):
            await self._stream.aclose()


class SSRFPinnedTransport(httpx.AsyncBaseTransport):
    """HTTPX async transport backed by httpcore AsyncConnectionPool with IP pinning."""

    def __init__(
        self,
        *,
        allow_local: bool = False,
        allowed_cidrs: tuple[str, ...] = (),
        gateway_port: int | None = None,
        max_connections: int = 200,
        max_keepalive_connections: int = 100,
        keepalive_expiry: float = 30.0,
    ) -> None:
        backend = PinnedSSRFNetworkBackend(
            allow_local=allow_local,
            allowed_cidrs=allowed_cidrs,
            gateway_port=gateway_port,
        )
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=ssl.create_default_context(),
            max_connections=max_connections,
            max_keepalive_connections=max_keepalive_connections,
            keepalive_expiry=keepalive_expiry,
            network_backend=backend,
        )

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        req = httpcore.Request(
            method=request.method,
            url=httpcore.URL(
                scheme=request.url.raw_scheme,
                host=request.url.raw_host,
                port=request.url.port,
                target=request.url.raw_path,
            ),
            headers=request.headers.raw,
            content=request.stream,
            extensions=request.extensions,
        )
        with _map_httpcore_errors():
            resp = await self._pool.handle_async_request(req)
        return httpx.Response(
            status_code=resp.status,
            headers=resp.headers,
            stream=_PinnedAsyncByteStream(resp.stream),
            extensions=resp.extensions,
        )

    async def aclose(self) -> None:
        await self._pool.aclose()


def build_hardened_async_client(
    *,
    timeout: httpx.Timeout,
    allow_local: bool = False,
    allowed_cidrs: tuple[str, ...] = (),
    gateway_port: int | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> httpx.AsyncClient:
    """Create an httpx.AsyncClient with trust_env=False, follow_redirects=False, and SSRF pinning."""
    chosen_transport = transport or SSRFPinnedTransport(
        allow_local=allow_local,
        allowed_cidrs=allowed_cidrs,
        gateway_port=gateway_port,
    )
    return httpx.AsyncClient(
        timeout=timeout,
        trust_env=False,
        follow_redirects=False,
        transport=chosen_transport,
    )


def build_hardened_sync_client(
    *,
    timeout: httpx.Timeout,
    transport: httpx.BaseTransport | None = None,
) -> httpx.Client:
    """Create a sync httpx.Client with trust_env=False and follow_redirects=False."""
    kwargs: dict[str, Any] = {
        "timeout": timeout,
        "trust_env": False,
        "follow_redirects": False,
    }
    if transport is not None:
        kwargs["transport"] = transport
    return httpx.Client(**kwargs)


class _BodyTooLargeError(Exception):
    """Internal signal raised when streamed ASGI request body exceeds configured limit."""


class MaxBodySizeMiddleware:
    """Pure-ASGI request body size guard returning HTTP 413 without buffering responses."""

    def __init__(self, app: ASGIApp, max_body_bytes: int = 10 * 1024 * 1024) -> None:
        self.app = app
        self.max_body_bytes = max_body_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = {k.lower(): v for k, v in scope.get("headers", [])}
        raw_cl = headers.get(b"content-length")
        if raw_cl is not None:
            try:
                content_length = int(raw_cl.decode("ascii"))
            except (UnicodeDecodeError, ValueError):
                await self._send_json_error(
                    send,
                    scope=scope,
                    status=400,
                    code="invalid_content_length",
                    message="Malformed Content-Length header.",
                )
                return
            if content_length < 0:
                await self._send_json_error(
                    send,
                    scope=scope,
                    status=400,
                    code="invalid_content_length",
                    message="Negative Content-Length header.",
                )
                return
            if content_length > self.max_body_bytes:
                await self._send_json_error(
                    send,
                    scope=scope,
                    status=413,
                    code="payload_too_large",
                    message=f"Request body exceeds max limit of {self.max_body_bytes} bytes.",
                )
                return

        received_bytes = 0
        response_started = False

        async def guarded_receive() -> Message:
            nonlocal received_bytes
            message = await receive()
            if message["type"] == "http.request":
                received_bytes += len(message.get("body", b""))
                if received_bytes > self.max_body_bytes:
                    raise _BodyTooLargeError()
            return message

        async def tracking_send(message: Message) -> None:
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, guarded_receive, tracking_send)
        except _BodyTooLargeError:
            if not response_started:
                await self._send_json_error(
                    send,
                    scope=scope,
                    status=413,
                    code="payload_too_large",
                    message=f"Request body exceeds max limit of {self.max_body_bytes} bytes.",
                )

    @staticmethod
    async def _send_json_error(
        send: Send,
        *,
        scope: Scope,
        status: int,
        code: str,
        message: str,
    ) -> None:
        body = json.dumps(
            {"error": {"message": message, "type": "invalid_request_error", "code": code}}
        ).encode("utf-8")
        headers = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode("ascii")),
        ]
        http_version = str(scope.get("http_version", "1.1"))
        if not http_version.startswith("2"):
            headers.append((b"connection", b"close"))
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": body, "more_body": False})


@dataclass(slots=True)
class ClientPrincipal:
    """Authenticated gateway caller principal derived from hashed token store."""

    key_id: str
    role: str = "admin"


class ClientKeyStore:
    """Stores client bearer keys solely as HMAC-SHA256 digests keyed by an ephemeral or env pepper."""

    def __init__(
        self,
        *,
        client_keys: Iterable[str],
        admin_keys: Iterable[str] = (),
        pepper: bytes | None = None,
    ) -> None:
        self._pepper = pepper or secrets.token_bytes(32)
        self._digests: list[tuple[bytes, ClientPrincipal]] = []

        admin_set = set(admin_keys)
        all_keys = list(dict.fromkeys([*client_keys, *admin_set]))
        for idx, raw in enumerate(all_keys):
            if not raw:
                continue
            digest = self._hash(raw)
            role = "admin" if (not admin_set or raw in admin_set) else "inference"
            self._digests.append((digest, ClientPrincipal(key_id=f"client-{idx}", role=role)))

    def _hash(self, token: str) -> bytes:
        return hmac.new(self._pepper, token.encode("utf-8"), hashlib.sha256).digest()

    def verify(self, token: str | None) -> ClientPrincipal | None:
        """Verify token in constant time without storing raw client secrets."""
        if not token or not self._digests:
            return None
        candidate = self._hash(token)
        matched: ClientPrincipal | None = None
        for digest, principal in self._digests:
            if hmac.compare_digest(candidate, digest):
                matched = principal
        return matched
