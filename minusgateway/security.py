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
import threading
import time
from collections.abc import AsyncIterator, Callable, Iterable, Iterator, Mapping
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
_DOCKER_INTERNAL_HOSTS = frozenset({"host.docker.internal", "gateway.docker.internal"})
_SCRUB_WINDOW_LIMIT = 65536
_SCRUB_OVERLAP = 2048
_SCRUB_TRUNCATION_MARKER = "[TRUNCATED:64K]"
_AUTH_PREFIX_TAIL_RE = re.compile(
    r"(?i)(?:\b(?:authorization|x-api-key|api-key)\s*[:=]\s*(?:bearer|basic)?|\b(?:bearer|basic))\s+$"
)
_MARKER_PREFIX = "[REDACTED"


class SSRFBlockedError(ValueError):
    """Raised when an upstream URL or resolved IP violates SSRF safety policy."""


def is_loopback_bind_host(host: str) -> bool:
    """Return True only when the server binds strictly to loopback."""
    normalized = host.strip().lower().rstrip(".")
    return normalized in LOOPBACK_HOSTS


def _apply_known_secrets_inplace(text: str, ordered_secrets: list[str]) -> str:
    out = text
    for secret in ordered_secrets:
        if secret in out:
            out = out.replace(secret, "[REDACTED:CONFIG_KEY]")
    return out


def _apply_secret_patterns(text: str, *, include_pii: bool) -> str:
    out = text
    for pattern, replacement in _SECRET_PATTERNS:
        out = pattern.sub(replacement, out)
    if include_pii:
        out = _EMAIL_RE.sub("[REDACTED_EMAIL]", out)
        out = _SSN_RE.sub("[REDACTED_SSN]", out)
        out = _PHONE_RE.sub("[REDACTED_PHONE]", out)
    return out


def _active_scrub_patterns(*, include_pii: bool) -> tuple[re.Pattern[str], ...]:
    base = tuple(pattern for pattern, _ in _SECRET_PATTERNS)
    if include_pii:
        return (*base, _EMAIL_RE, _SSN_RE, _PHONE_RE)
    return base


def _find_safe_scrub_cut(
    text: str,
    pos: int,
    win_end: int,
    *,
    overlap: int,
    patterns: tuple[re.Pattern[str], ...],
) -> int:
    safe_end = max(pos + 1, win_end - overlap)
    cut = -1

    nl_idx = text.rfind("\n", safe_end, win_end)
    if nl_idx >= safe_end:
        cut = nl_idx + 1
    else:
        idx = win_end - 1
        while idx >= safe_end:
            ch = text[idx]
            if ch in (" ", "\t"):
                prefix = text[max(pos, idx - 32) : idx + 1]
                if not _AUTH_PREFIX_TAIL_RE.search(prefix):
                    cut = idx + 1
                    break
            idx -= 1

    if cut < 0:
        cut = safe_end

    # Rationale: Ensure no secret/PII match straddles the chosen cut point by
    # scanning only the bounded overlap band around cut.
    for _ in range(8):
        band_start = max(pos, cut - overlap)
        band_end = min(len(text), cut + overlap)
        band = text[band_start:band_end]
        rel_cut = cut - band_start
        next_rel = rel_cut
        for pattern in patterns:
            for match in pattern.finditer(band):
                if match.start() < next_rel < match.end():
                    next_rel = match.end()
        candidate_cut = band_start + next_rel
        if candidate_cut <= cut:
            break
        if candidate_cut >= win_end:
            return win_end
        cut = candidate_cut
    return cut


def _truncate_marker_safe(scrubbed: str, limit: int) -> str:
    if len(scrubbed) <= limit:
        return scrubbed
    cut = limit
    search_start = max(0, cut - 64)
    marker_start = scrubbed.rfind(_MARKER_PREFIX, search_start, cut)
    if marker_start >= 0 and "]" not in scrubbed[marker_start:cut]:
        close_idx = scrubbed.find("]", cut, min(len(scrubbed), cut + 64))
        if close_idx >= 0:
            cut = close_idx + 1
        else:
            cut = marker_start
    return scrubbed[:cut] + _SCRUB_TRUNCATION_MARKER


def scrub_secrets(
    text: str,
    *,
    known_secrets: Iterable[str] = (),
    include_pii: bool = False,
) -> str:
    """Redact API keys, auth headers, JWTs, URL credentials, and optional PII in linear time.

    Inputs longer than 65,536 characters are redacted across a bounded overlap
    beyond the cut before appending [TRUNCATED:64K] so secrets straddling the
    64K boundary cannot leak a partial prefix.
    """
    if not text:
        return ""
    ordered = sorted({s for s in known_secrets if s and len(s) >= 8}, key=len, reverse=True)
    if len(text) <= _SCRUB_WINDOW_LIMIT:
        out = _apply_known_secrets_inplace(text, ordered)
        return _apply_secret_patterns(out, include_pii=include_pii)

    max_secret_len = len(ordered[0]) if ordered else 0
    scan_end = min(len(text), _SCRUB_WINDOW_LIMIT + max(_SCRUB_OVERLAP, max_secret_len))
    head = _apply_known_secrets_inplace(text[:scan_end], ordered)
    scrubbed_head = _apply_secret_patterns(head, include_pii=include_pii)
    if len(scrubbed_head) <= _SCRUB_WINDOW_LIMIT:
        return scrubbed_head + _SCRUB_TRUNCATION_MARKER
    return _truncate_marker_safe(scrubbed_head, _SCRUB_WINDOW_LIMIT)


def scrub_secrets_full(
    text: str,
    *,
    known_secrets: Iterable[str] = (),
    include_pii: bool = False,
) -> str:
    """Redact secrets across arbitrarily large text using 2,048-char overlapping windows."""
    if not text:
        return ""
    ordered = sorted({s for s in known_secrets if s and len(s) >= 8}, key=len, reverse=True)
    out = _apply_known_secrets_inplace(text, ordered)
    if len(out) <= _SCRUB_WINDOW_LIMIT:
        return _apply_secret_patterns(out, include_pii=include_pii)

    patterns = _active_scrub_patterns(include_pii=include_pii)
    parts: list[str] = []
    pos = 0
    total_len = len(out)
    while pos < total_len:
        win_end = min(pos + _SCRUB_WINDOW_LIMIT, total_len)
        if win_end >= total_len:
            parts.append(_apply_secret_patterns(out[pos:win_end], include_pii=include_pii))
            break
        cut = _find_safe_scrub_cut(
            out,
            pos,
            win_end,
            overlap=_SCRUB_OVERLAP,
            patterns=patterns,
        )
        parts.append(_apply_secret_patterns(out[pos:cut], include_pii=include_pii))
        pos = cut
    return "".join(parts)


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


def _is_obfuscated_ipv4(host: str) -> bool:
    """Detect non-canonical IPv4 literals (shorthand, octal, hex) without DNS resolution."""
    if _OBFUSCATED_IP_TOKEN_RE.match(host):
        return True
    labels = host.split(".")
    if 1 <= len(labels) <= 4 and all(label and _OBFUSCATED_IP_TOKEN_RE.match(label) for label in labels):
        return True
    try:
        socket.inet_aton(host)
    except OSError:
        return False
    return True


def _is_loopback_target(
    host: str,
    parsed_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None,
) -> bool:
    if host in LOOPBACK_HOSTS or host.endswith(".localhost"):
        return True
    if parsed_ip is not None:
        return any(addr.is_loopback for addr in unwrap_ip_addresses(str(parsed_ip)))
    return False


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

    clean_host = host.strip("[]")
    parsed_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        parsed_ip = ipaddress.ip_address(clean_host)
    except ValueError:
        if _is_obfuscated_ipv4(clean_host):
            raise SSRFBlockedError(f"Obfuscated numeric IP host rejected: {host}")

    port = split.port
    if gateway_port is not None and port == gateway_port and _is_loopback_target(clean_host, parsed_ip):
        raise SSRFBlockedError(f"Provider URL cannot target gateway self-port {gateway_port}")

    if not allow_local:
        if scheme != "https":
            raise SSRFBlockedError(f"Non-HTTPS provider URL rejected: {scheme}")
        if port not in (None, 443):
            raise SSRFBlockedError(f"Non-standard HTTPS port rejected: {port}")
        if (
            _is_loopback_target(clean_host, parsed_ip)
            or host in _DOCKER_INTERNAL_HOSTS
            or host.endswith(".local")
            or host.endswith(".internal")
        ):
            raise SSRFBlockedError(f"Local/internal hostname rejected: {host}")
    else:
        if scheme not in ("http", "https"):
            raise SSRFBlockedError(f"Unsupported URL scheme: {scheme}")
        if host in ("0.0.0.0", "::"):
            raise SSRFBlockedError(f"Wildcard host rejected: {host}")

    if parsed_ip is not None:
        assert_ip_allowed(str(parsed_ip), allow_local=allow_local, allowed_cidrs=allowed_cidrs)

    return raw


def _check_gateway_self_host(host: str, port: int, gateway_port: int | None) -> str:
    """Normalize target host and block direct loopback connections targeting the gateway port."""
    clean_host = host.strip("[]").rstrip(".").lower()
    if gateway_port is not None and port == gateway_port:
        try:
            parsed_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = ipaddress.ip_address(
                clean_host.split("%", 1)[0]
            )
        except ValueError:
            parsed_ip = None
        if _is_loopback_target(clean_host, parsed_ip):
            raise SSRFBlockedError(f"Blocked connection targeting gateway self-port {port}")
    return clean_host


def _validate_resolved_addresses(
    clean_host: str,
    port: int,
    infos: list[Any],
    *,
    allow_local: bool,
    allowed_cidrs: tuple[str, ...],
    gateway_port: int | None,
) -> list[str]:
    """Validate every resolved sockaddr against SSRF policy and return deduplicated IPs."""
    if not infos:
        raise SSRFBlockedError(f"DNS returned no addresses for {clean_host}")

    validated_ips: list[str] = []
    seen_ips: set[str] = set()
    for _, _, _, _, sockaddr in infos:
        ip_str = str(sockaddr[0])
        assert_ip_allowed(
            ip_str,
            allow_local=allow_local,
            allowed_cidrs=allowed_cidrs,
        )
        if gateway_port is not None and port == gateway_port:
            try:
                unwrapped_addrs = unwrap_ip_addresses(ip_str)
            except ValueError:
                unwrapped_addrs = []
            if any(addr.is_loopback for addr in unwrapped_addrs):
                raise SSRFBlockedError(f"Blocked loopback connection on gateway self-port {port}")
        if ip_str not in seen_ips:
            seen_ips.add(ip_str)
            validated_ips.append(ip_str)
    return validated_ips


_DNS_MAX_ATTEMPTS = 3
_DNS_RETRY_BASE_BACKOFFS: tuple[float, ...] = (0.5, 1.5)
_DNS_JITTER_MAX_RATIO = 0.2
_TRANSIENT_DNS_ERRNOS = frozenset(
    errno_val
    for name in (
        "EAI_AGAIN",
        "EAI_FAIL",
        "EAI_NONAME",
        "EAI_NODATA",
        "EAI_SYSTEM",
        "WSATRY_AGAIN",
        "WSAHOST_NOT_FOUND",
        "WSANO_DATA",
        "WSANO_RECOVERY",
    )
    if (errno_val := getattr(socket, name, None)) is not None
)


def _is_transient_dns_error(exc: BaseException) -> bool:
    """Return True for socket.gaierror and transient OS DNS resolution failures."""
    if isinstance(exc, (socket.gaierror, TimeoutError)):
        return True
    if isinstance(exc, OSError):
        return exc.errno in _TRANSIENT_DNS_ERRNOS
    return False


def _dns_backoff_seconds(attempt_index: int) -> float:
    """Compute bounded jittered backoff delay (0.5s, 1.5s plus 0-20% jitter)."""
    idx = min(max(0, attempt_index), len(_DNS_RETRY_BASE_BACKOFFS) - 1)
    base = _DNS_RETRY_BASE_BACKOFFS[idx]
    jitter = (secrets.randbelow(int(_DNS_JITTER_MAX_RATIO * 1000) + 1) / 1000.0) * base
    return base + jitter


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
        clean_host = _check_gateway_self_host(host, port, self._gateway_port)
        loop = asyncio.get_running_loop()
        infos: list[Any] | None = None
        last_dns_exc: OSError | None = None
        for attempt in range(_DNS_MAX_ATTEMPTS):
            try:
                infos = await loop.getaddrinfo(
                    clean_host,
                    port,
                    family=socket.AF_UNSPEC,
                    type=socket.SOCK_STREAM,
                )
                break
            except OSError as exc:
                if not _is_transient_dns_error(exc):
                    raise
                last_dns_exc = exc
                if attempt + 1 < _DNS_MAX_ATTEMPTS:
                    await self.sleep(_dns_backoff_seconds(attempt))
        if infos is None:
            # Rationale: Raise httpcore.ConnectError so httpx maps exhausted DNS
            # resolution to httpx.ConnectError (caught by router as retryable 503)
            # instead of leaking an unhandled socket.gaierror as ASGI HTTP 500.
            raise httpcore.ConnectError(
                f"DNS resolution failed for {clean_host}: {last_dns_exc}"
            ) from last_dns_exc
        validated_ips = _validate_resolved_addresses(
            clean_host,
            port,
            infos,
            allow_local=self._allow_local,
            allowed_cidrs=self._allowed_cidrs,
            gateway_port=self._gateway_port,
        )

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


class PinnedSyncSSRFNetworkBackend(httpcore.NetworkBackend):
    """Sync httpcore network backend that pins DNS resolution and blocks private/metadata IPs."""

    def __init__(
        self,
        *,
        allow_local: bool = False,
        allowed_cidrs: tuple[str, ...] = (),
        gateway_port: int | None = None,
        inner: httpcore.NetworkBackend | None = None,
    ) -> None:
        self._allow_local = allow_local
        self._allowed_cidrs = allowed_cidrs
        self._gateway_port = gateway_port
        self._inner = inner or httpcore.SyncBackend()

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.NetworkStream:
        clean_host = _check_gateway_self_host(host, port, self._gateway_port)
        infos: list[Any] | None = None
        last_dns_exc: OSError | None = None
        for attempt in range(_DNS_MAX_ATTEMPTS):
            try:
                infos = socket.getaddrinfo(
                    clean_host,
                    port,
                    family=socket.AF_UNSPEC,
                    type=socket.SOCK_STREAM,
                )
                break
            except OSError as exc:
                if not _is_transient_dns_error(exc):
                    raise
                last_dns_exc = exc
                if attempt + 1 < _DNS_MAX_ATTEMPTS:
                    time.sleep(_dns_backoff_seconds(attempt))
        if infos is None:
            raise httpcore.ConnectError(
                f"DNS resolution failed for {clean_host}: {last_dns_exc}"
            ) from last_dns_exc
        validated_ips = _validate_resolved_addresses(
            clean_host,
            port,
            infos,
            allow_local=self._allow_local,
            allowed_cidrs=self._allowed_cidrs,
            gateway_port=self._gateway_port,
        )

        last_exc: Exception | None = None
        for pinned_ip in validated_ips:
            try:
                return self._inner.connect_tcp(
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

    def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.NetworkStream:
        raise SSRFBlockedError("Unix domain sockets are disabled")

    def sleep(self, seconds: float) -> None:
        self._inner.sleep(seconds)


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
    except httpcore.ProxyError as exc:
        raise httpx.ProxyError(str(exc)) from exc
    except httpcore.ConnectError as exc:
        raise httpx.ConnectError(str(exc)) from exc
    except httpcore.ReadError as exc:
        raise httpx.ReadError(str(exc)) from exc
    except httpcore.WriteError as exc:
        raise httpx.WriteError(str(exc)) from exc
    except httpcore.UnsupportedProtocol as exc:
        raise httpx.UnsupportedProtocol(str(exc)) from exc
    except httpcore.LocalProtocolError as exc:
        raise httpx.LocalProtocolError(str(exc)) from exc
    except httpcore.RemoteProtocolError as exc:
        raise httpx.RemoteProtocolError(str(exc)) from exc
    except httpcore.ProtocolError as exc:
        raise httpx.ProtocolError(str(exc)) from exc
    except httpcore.NetworkError as exc:
        raise httpx.NetworkError(str(exc)) from exc


def _build_httpcore_request(request: httpx.Request) -> httpcore.Request:
    # Rationale: Strip untrusted sni_hostname extension overrides so TLS SNI
    # always binds to the validated origin host in request.url.
    extensions = dict(request.extensions) if request.extensions else {}
    extensions.pop("sni_hostname", None)
    return httpcore.Request(
        method=request.method,
        url=httpcore.URL(
            scheme=request.url.raw_scheme,
            host=request.url.raw_host,
            port=request.url.port,
            target=request.url.raw_path,
        ),
        headers=request.headers.raw,
        content=request.stream,
        extensions=extensions,
    )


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


class _PinnedSyncByteStream(httpx.SyncByteStream):
    """Wrap an httpcore stream in an httpx.SyncByteStream with error mapping."""

    def __init__(self, httpcore_stream: Any) -> None:
        self._stream = httpcore_stream

    def __iter__(self) -> Iterator[bytes]:
        with _map_httpcore_errors():
            for chunk in self._stream:
                yield chunk

    def close(self) -> None:
        if hasattr(self._stream, "close"):
            self._stream.close()


class SSRFPinnedTransport(httpx.AsyncBaseTransport):
    """HTTPX async transport backed by httpcore AsyncConnectionPool with IP pinning."""

    def __init__(
        self,
        *,
        allow_local: bool = False,
        allowed_cidrs: Iterable[str] = (),
        gateway_port: int | None = None,
        max_connections: int = 512,
        max_keepalive_connections: int = 256,
        keepalive_expiry: float = 30.0,
    ) -> None:
        effective_max_conns = max(1, int(max_connections))
        effective_keepalive = min(effective_max_conns, max(0, int(max_keepalive_connections)))
        backend = PinnedSSRFNetworkBackend(
            allow_local=allow_local,
            allowed_cidrs=tuple(allowed_cidrs),
            gateway_port=gateway_port,
        )
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=ssl.create_default_context(),
            max_connections=effective_max_conns,
            max_keepalive_connections=effective_keepalive,
            keepalive_expiry=keepalive_expiry,
            network_backend=backend,
        )

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        req = _build_httpcore_request(request)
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


class SyncSSRFPinnedTransport(httpx.HTTPTransport):
    """HTTPX sync transport backed by httpcore ConnectionPool with IP pinning."""

    def __init__(
        self,
        *,
        allow_local: bool = False,
        allowed_cidrs: Iterable[str] = (),
        gateway_port: int | None = None,
        max_connections: int = 64,
        max_keepalive_connections: int = 32,
        keepalive_expiry: float = 30.0,
    ) -> None:
        effective_max_conns = max(1, int(max_connections))
        effective_keepalive = min(effective_max_conns, max(0, int(max_keepalive_connections)))
        backend = PinnedSyncSSRFNetworkBackend(
            allow_local=allow_local,
            allowed_cidrs=tuple(allowed_cidrs),
            gateway_port=gateway_port,
        )
        self._pool = httpcore.ConnectionPool(
            ssl_context=ssl.create_default_context(),
            max_connections=effective_max_conns,
            max_keepalive_connections=effective_keepalive,
            keepalive_expiry=keepalive_expiry,
            network_backend=backend,
        )

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        req = _build_httpcore_request(request)
        with _map_httpcore_errors():
            resp = self._pool.handle_request(req)
        return httpx.Response(
            status_code=resp.status,
            headers=resp.headers,
            stream=_PinnedSyncByteStream(resp.stream),
            extensions=resp.extensions,
        )

    def close(self) -> None:
        self._pool.close()


def build_hardened_async_client(
    *,
    timeout: httpx.Timeout,
    allow_local: bool = False,
    allowed_cidrs: Iterable[str] = (),
    gateway_port: int | None = None,
    max_connections: int = 512,
    max_keepalive_connections: int = 256,
    transport: httpx.AsyncBaseTransport | None = None,
) -> httpx.AsyncClient:
    """Create an httpx.AsyncClient with trust_env=False, follow_redirects=False, and SSRF pinning."""
    chosen_transport = transport or SSRFPinnedTransport(
        allow_local=allow_local,
        allowed_cidrs=allowed_cidrs,
        gateway_port=gateway_port,
        max_connections=max_connections,
        max_keepalive_connections=max_keepalive_connections,
    )
    return httpx.AsyncClient(
        timeout=timeout,
        trust_env=False,
        follow_redirects=False,
        transport=chosen_transport,
    )


def build_hardened_sync_client(
    timeout: httpx.Timeout,
    *,
    allow_local: bool = False,
    gateway_port: int | None = None,
    allowed_cidrs: Iterable[str] = (),
    max_connections: int = 64,
    max_keepalive_connections: int = 32,
    transport: httpx.BaseTransport | None = None,
) -> httpx.Client:
    """Create a sync httpx.Client with trust_env=False, follow_redirects=False, and SSRF pinning."""
    chosen_transport = transport or SyncSSRFPinnedTransport(
        allow_local=allow_local,
        allowed_cidrs=allowed_cidrs,
        gateway_port=gateway_port,
        max_connections=max_connections,
        max_keepalive_connections=max_keepalive_connections,
    )
    return httpx.Client(
        timeout=timeout,
        trust_env=False,
        follow_redirects=False,
        transport=chosen_transport,
    )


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


SHORT_TOKEN_MIN_TTL_SECONDS = 60
SHORT_TOKEN_MAX_TTL_SECONDS = 7 * 86400
LONG_TOKEN_MAX_TTL_SECONDS = 10 * 365 * 86400
TOKEN_ALLOWED_MODEL_MAX_LEN = 128
TOKEN_RPM_LIMIT_MAX = 1_000_000
TOKEN_RPD_LIMIT_MAX = 10_000_000
TOKEN_BUDGET_LIMIT_MAX = 10_000_000_000

_DYNAMIC_TOKEN_RE = re.compile(r"^mgw_(?:short|live)_([0-9a-f]{8,16})_[A-Za-z0-9_-]{16,128}$")
_PROVIDER_SLUG_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")


def _normalize_constraint_strings(
    raw: Any,
    *,
    field_name: str,
    lowercase: bool = False,
    max_len: int = TOKEN_ALLOWED_MODEL_MAX_LEN,
    pattern: re.Pattern[str] | None = None,
) -> tuple[str, ...] | None:
    if raw is None:
        return None
    if isinstance(raw, (str, bytes, bytearray, Mapping)) or not isinstance(raw, Iterable):
        raise ValueError(f"{field_name} must be an iterable of strings or None.")

    seen: dict[str, None] = {}
    for item in raw:
        if not isinstance(item, str):
            raise ValueError(f"{field_name} entries must be strings.")
        cleaned = item.strip()
        if lowercase:
            cleaned = cleaned.lower()
        if not cleaned:
            raise ValueError(f"{field_name} entries must not be blank.")
        if len(cleaned) > max_len:
            raise ValueError(f"{field_name} entries must be at most {max_len} characters.")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
            raise ValueError(f"{field_name} entries must not contain control characters.")
        if pattern is not None and pattern.fullmatch(cleaned) is None:
            raise ValueError(f"Invalid {field_name} entry: {item!r}")
        seen[cleaned] = None

    if not seen:
        return None
    return tuple(seen.keys())


def _validate_optional_int_limit(
    value: Any,
    *,
    field_name: str,
    max_value: int,
) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or not (1 <= value <= max_value):
        raise ValueError(f"{field_name} must be an integer between 1 and {max_value}, or None.")
    return value


def normalize_token_constraints(
    allowed_models: Iterable[str] | None = None,
    allowed_providers: Iterable[str] | None = None,
    rpm_limit: int | None = None,
    rpd_limit: int | None = None,
    max_tokens_budget: int | None = None,
) -> dict[str, Any]:
    """Validate and normalize per-token model, provider, rate-limit, and budget constraints."""
    return {
        "allowed_models": _normalize_constraint_strings(
            allowed_models,
            field_name="allowed_models",
            lowercase=False,
            max_len=TOKEN_ALLOWED_MODEL_MAX_LEN,
        ),
        "allowed_providers": _normalize_constraint_strings(
            allowed_providers,
            field_name="allowed_providers",
            lowercase=True,
            max_len=64,
            pattern=_PROVIDER_SLUG_RE,
        ),
        "rpm_limit": _validate_optional_int_limit(
            rpm_limit,
            field_name="rpm_limit",
            max_value=TOKEN_RPM_LIMIT_MAX,
        ),
        "rpd_limit": _validate_optional_int_limit(
            rpd_limit,
            field_name="rpd_limit",
            max_value=TOKEN_RPD_LIMIT_MAX,
        ),
        "max_tokens_budget": _validate_optional_int_limit(
            max_tokens_budget,
            field_name="max_tokens_budget",
            max_value=TOKEN_BUDGET_LIMIT_MAX,
        ),
    }


def generate_gateway_token_secret(lifetime_kind: str, token_id: str) -> tuple[str, str, str]:
    """Generate a prefixed gateway bearer token, masked preview, and random hex salt."""
    if lifetime_kind not in ("short", "long"):
        raise ValueError(f"Invalid lifetime_kind: {lifetime_kind!r}")
    short_id = token_id.removeprefix("tok_")
    if not short_id:
        raise ValueError("token_id must not be empty")
    prefix_tag = "short" if lifetime_kind == "short" else "live"
    plaintext = f"mgw_{prefix_tag}_{short_id}_{secrets.token_urlsafe(32)}"
    preview = f"{plaintext[:16]}...{plaintext[-4:]}"
    salt_hex = secrets.token_hex(16)
    return plaintext, preview, salt_hex


def hash_dynamic_token(token: str, salt_hex: str) -> str:
    """Hash a dynamic gateway token with its per-token hex salt using SHA-256."""
    return hashlib.sha256(f"{salt_hex}:{token}".encode("utf-8")).hexdigest()


def extract_dynamic_token_id(token: str) -> str | None:
    """Extract the canonical tok_<hex> identifier from a dynamic gateway token string."""
    if not token:
        return None
    match = _DYNAMIC_TOKEN_RE.fullmatch(token)
    if match is None:
        return None
    return f"tok_{match.group(1)}"


@dataclass(slots=True)
class ClientPrincipal:
    """Authenticated gateway caller principal derived from hashed token store."""

    key_id: str
    role: str = "inference"
    expires_at: float | None = None
    allowed_models: tuple[str, ...] | None = None
    allowed_providers: tuple[str, ...] | None = None
    rpm_limit: int | None = None
    rpd_limit: int | None = None
    max_tokens_budget: int | None = None
    max_usd_budget: float | None = None
    allowed_mcp_tools: tuple[str, ...] | None = None
    dlp_enabled: bool = False
    org_id: str = "00000000-0000-0000-0000-000000000000"
    team_id: str | None = None
    project_id: str | None = None
    scope_role: str = "member"
    scopes: tuple[str, ...] = ()
    jti: str | None = None
    policy_version: int = 0
    allowed_mcp_servers: tuple[str, ...] | None = None
    mcp_server_tools: dict[str, tuple[str, ...]] | None = None


class ClientKeyStore:
    """Stores client bearer keys as HMAC-SHA256 digests plus dynamic salted SHA-256 token records."""

    def __init__(
        self,
        *,
        client_keys: Iterable[str],
        admin_keys: Iterable[str] = (),
        allow_loopback_admin_fallback: bool = True,
        pepper: bytes | None = None,
        dynamic_lookup: Callable[[str], ClientPrincipal | None] | None = None,
        dynamic_touch: Callable[[str], None] | None = None,
        dynamic_status_check: Callable[[str], tuple[float | None, float | None] | None] | None = None,
    ) -> None:
        self._pepper = pepper or secrets.token_bytes(32)
        self._digests: list[tuple[bytes, ClientPrincipal]] = []
        self._lock = threading.RLock()
        self._dynamic_tokens: dict[str, dict[str, Any]] = {}
        self._dynamic_lookup = dynamic_lookup
        self._dynamic_touch = dynamic_touch
        self._dynamic_status_check = dynamic_status_check

        admin_set = {k for k in admin_keys if k}
        all_keys = list(dict.fromkeys([*client_keys, *admin_set]))
        for idx, raw in enumerate(all_keys):
            if not raw:
                continue
            digest = self._hash(raw)
            if admin_set:
                role = "admin" if raw in admin_set else "inference"
            else:
                role = "admin" if allow_loopback_admin_fallback else "inference"
            self._digests.append((digest, ClientPrincipal(key_id=f"client-{idx}", role=role)))

    def _hash(self, token: str) -> bytes:
        return hmac.new(self._pepper, token.encode("utf-8"), hashlib.sha256).digest()

    def set_dynamic_lookup(self, lookup: Callable[[str], ClientPrincipal | None] | None) -> None:
        """Configure fallback lookup callback invoked when a token misses the in-memory dynamic cache."""
        with self._lock:
            self._dynamic_lookup = lookup

    def set_dynamic_touch(self, touch: Callable[[str], None] | None) -> None:
        """Configure best-effort callback invoked when a cached dynamic token is verified."""
        with self._lock:
            self._dynamic_touch = touch

    def set_dynamic_status_check(
        self,
        status_check: Callable[[str], tuple[float | None, float | None] | None] | None,
    ) -> None:
        """Configure read-only SQLite callback checking live revocation/expiry for cached tokens."""
        with self._lock:
            self._dynamic_status_check = status_check

    @staticmethod
    def _normalize_dynamic_record(
        *,
        token_id: str,
        role: str,
        salt: str,
        token_hash: str,
        expires_at: Any,
        revoked_at: Any = None,
        allowed_models: Iterable[str] | None = None,
        allowed_providers: Iterable[str] | None = None,
        rpm_limit: int | None = None,
        rpd_limit: int | None = None,
        max_tokens_budget: int | None = None,
        max_usd_budget: float | None = None,
        allowed_mcp_tools: Iterable[str] | None = None,
        dlp_enabled: bool = False,
    ) -> dict[str, Any]:
        constraints = normalize_token_constraints(
            allowed_models=allowed_models,
            allowed_providers=allowed_providers,
            rpm_limit=rpm_limit,
            rpd_limit=rpd_limit,
            max_tokens_budget=max_tokens_budget,
        )
        normalized_tools = _normalize_constraint_strings(
            allowed_mcp_tools,
            field_name="allowed_mcp_tools",
            lowercase=False,
            max_len=128,
        )
        usd_val: float | None = None
        if max_usd_budget is not None:
            if isinstance(max_usd_budget, bool) or not isinstance(max_usd_budget, (int, float)) or float(max_usd_budget) <= 0:
                raise ValueError("max_usd_budget must be a positive number or None.")
            usd_val = float(max_usd_budget)
        return {
            "token_id": str(token_id),
            "role": str(role),
            "salt": str(salt),
            "token_hash": str(token_hash),
            "expires_at": float(expires_at) if expires_at is not None else None,
            "revoked_at": float(revoked_at) if revoked_at is not None else None,
            **constraints,
            "max_usd_budget": usd_val,
            "allowed_mcp_tools": normalized_tools,
            "dlp_enabled": bool(dlp_enabled),
        }

    def register_dynamic_token(
        self,
        *,
        token_id: str,
        role: str,
        salt: str,
        token_hash: str,
        expires_at: float | None,
        revoked_at: float | None = None,
        allowed_models: Iterable[str] | None = None,
        allowed_providers: Iterable[str] | None = None,
        rpm_limit: int | None = None,
        rpd_limit: int | None = None,
        max_tokens_budget: int | None = None,
        max_usd_budget: float | None = None,
        allowed_mcp_tools: Iterable[str] | None = None,
        dlp_enabled: bool = False,
    ) -> None:
        """Register or update a dynamic API token verification record in memory."""
        record = self._normalize_dynamic_record(
            token_id=token_id,
            role=role,
            salt=salt,
            token_hash=token_hash,
            expires_at=expires_at,
            revoked_at=revoked_at,
            allowed_models=allowed_models,
            allowed_providers=allowed_providers,
            rpm_limit=rpm_limit,
            rpd_limit=rpd_limit,
            max_tokens_budget=max_tokens_budget,
            max_usd_budget=max_usd_budget,
            allowed_mcp_tools=allowed_mcp_tools,
            dlp_enabled=dlp_enabled,
        )
        with self._lock:
            self._dynamic_tokens[record["token_id"]] = record

    def revoke_dynamic_token(self, token_id: str, revoked_at: float | None = None) -> None:
        """Mark a cached dynamic API token as revoked in memory."""
        effective_revoked_at = time.time() if revoked_at is None else float(revoked_at)
        with self._lock:
            rec = self._dynamic_tokens.get(token_id)
            if rec is not None:
                rec["revoked_at"] = effective_revoked_at

    def load_dynamic_tokens(self, records: Iterable[dict[str, Any]]) -> None:
        """Load dynamic token verification records into the in-memory cache."""
        loaded: dict[str, dict[str, Any]] = {}
        for rec in records:
            record = self._normalize_dynamic_record(
                token_id=rec["token_id"],
                role=rec["role"],
                salt=rec["salt"],
                token_hash=rec["token_hash"],
                expires_at=rec.get("expires_at"),
                revoked_at=rec.get("revoked_at"),
                allowed_models=rec.get("allowed_models"),
                allowed_providers=rec.get("allowed_providers"),
                rpm_limit=rec.get("rpm_limit"),
                rpd_limit=rec.get("rpd_limit"),
                max_tokens_budget=rec.get("max_tokens_budget"),
                max_usd_budget=rec.get("max_usd_budget"),
                allowed_mcp_tools=rec.get("allowed_mcp_tools"),
                dlp_enabled=bool(rec.get("dlp_enabled", False)),
            )
            loaded[record["token_id"]] = record
        with self._lock:
            self._dynamic_tokens = loaded

    def verify(self, token: str | None) -> ClientPrincipal | None:
        """Verify static or dynamic bearer token in constant time without storing raw secrets."""
        if not token:
            return None

        if self._digests:
            candidate = self._hash(token)
            matched: ClientPrincipal | None = None
            for digest, principal in self._digests:
                if hmac.compare_digest(candidate, digest):
                    matched = principal
            if matched is not None:
                return matched

        token_id = extract_dynamic_token_id(token)
        rec: dict[str, Any] | None = None
        with self._lock:
            if token_id is not None:
                existing = self._dynamic_tokens.get(token_id)
                if existing is not None:
                    rec = dict(existing)
            lookup = self._dynamic_lookup
            touch = self._dynamic_touch
            status_check = self._dynamic_status_check

        if rec is not None and token_id is not None:
            candidate_hash = hash_dynamic_token(token, rec["salt"])
            digest_matches = hmac.compare_digest(candidate_hash, rec["token_hash"])
            if not digest_matches:
                return None
            if rec["revoked_at"] is not None:
                return None
            expires_at = rec["expires_at"]
            now_ts = time.time()
            if expires_at is not None and expires_at <= now_ts:
                return None
            if status_check is not None:
                live_status = status_check(token_id)
                if live_status is None:
                    with self._lock:
                        self._dynamic_tokens.pop(token_id, None)
                    return None
                live_revoked_at, live_expires_at = live_status
                if live_revoked_at is not None:
                    with self._lock:
                        cached = self._dynamic_tokens.get(token_id)
                        if cached is not None:
                            cached["revoked_at"] = float(live_revoked_at)
                    return None
                expires_at = float(live_expires_at) if live_expires_at is not None else None
                if expires_at is not None and expires_at <= time.time():
                    with self._lock:
                        cached = self._dynamic_tokens.get(token_id)
                        if cached is not None:
                            cached["expires_at"] = expires_at
                    return None
            if touch is not None:
                touch(token_id)
            return ClientPrincipal(
                key_id=token_id,
                role=rec["role"],
                expires_at=expires_at,
                allowed_models=rec.get("allowed_models"),
                allowed_providers=rec.get("allowed_providers"),
                rpm_limit=rec.get("rpm_limit"),
                rpd_limit=rec.get("rpd_limit"),
                max_tokens_budget=rec.get("max_tokens_budget"),
                max_usd_budget=rec.get("max_usd_budget"),
                allowed_mcp_tools=rec.get("allowed_mcp_tools"),
                dlp_enabled=bool(rec.get("dlp_enabled", False)),
            )

        if lookup is not None:
            return lookup(token)
        return None
