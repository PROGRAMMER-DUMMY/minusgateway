"""Pure-Python W3C Trace Context parser, validator, formatter, and OTel bridge."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

try:
    from opentelemetry.context import Context as OTelContext
    from opentelemetry.trace import (
        NonRecordingSpan,
        SpanContext,
        TraceFlags,
        set_span_in_context,
    )
except ImportError:  # pragma: no cover
    OTelContext = None  # type: ignore[assignment,misc]
    NonRecordingSpan = None  # type: ignore[assignment,misc]
    SpanContext = None  # type: ignore[assignment,misc]
    TraceFlags = None  # type: ignore[assignment,misc]
    set_span_in_context = None  # type: ignore[assignment]

_TRACEPARENT_MAX_RAW_LEN = 128
_BAGGAGE_MAX_RAW_LEN = 16384
_BAGGAGE_MAX_KEY_LEN = 64
_TRACESTATE_MAX_RAW_SCAN_MIN = 8192
_CORRELATION_ID_MAX_RAW_LEN = 4096

_ZERO_TRACE_ID = "0" * 32
_ZERO_SPAN_ID = "0" * 16

_TRACE_ID_RE = re.compile(r"^[0-9a-f]{32}$")
_SPAN_ID_RE = re.compile(r"^[0-9a-f]{16}$")
_TRACEPARENT_RE = re.compile(r"^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$")
_NON_PRINTABLE_ASCII_RE = re.compile(r"[^\x20-\x7e]+")
_BAGGAGE_KEY_RE = re.compile(r"^[A-Za-z0-9_.:/-]+$")
_SAFE_CORRELATION_ID_RE = re.compile(r"^[A-Za-z0-9_.:/-]+$")
SPOOFABLE_BAGGAGE_KEYS = frozenset(
    {
        "tenant_id",
        "org_id",
        "team_id",
        "project_id",
        "authorization",
        "cookie",
        "role",
        "scope",
        "key_id",
        "user_id",
        "x-api-key",
    }
)

HEADER_TRACEPARENT = "traceparent"
HEADER_TRACESTATE = "tracestate"
HEADER_BAGGAGE = "baggage"
HEADER_SESSION_ID = "x-minusgateway-session-id"
HEADER_RUN_ID = "x-minusgateway-run-id"


@dataclass(frozen=True)
class TraceContext:
    """Validated incoming W3C Trace Context and gateway correlation identifiers."""

    trace_id: str = ""
    parent_span_id: str = ""
    trace_flags: int = 0
    traceparent: str = ""
    tracestate: str = ""
    baggage: dict[str, str] = field(default_factory=dict)
    session_id: str = ""
    run_id: str = ""

    @property
    def has_parent(self) -> bool:
        """Return True when both trace_id and parent_span_id are valid non-zero lowercase hex."""
        return (
            bool(_TRACE_ID_RE.fullmatch(self.trace_id))
            and self.trace_id != _ZERO_TRACE_ID
            and bool(_SPAN_ID_RE.fullmatch(self.parent_span_id))
            and self.parent_span_id != _ZERO_SPAN_ID
        )


def _has_non_printable_ascii(value: str) -> bool:
    return _NON_PRINTABLE_ASCII_RE.search(value) is not None


def parse_traceparent(header: str | None) -> tuple[str, str, int] | None:
    """Parse and strictly validate a W3C traceparent v00 header.

    Returns (trace_id, span_id, trace_flags) or None when missing or invalid.
    """
    if not isinstance(header, str) or not header:
        return None
    if len(header) > _TRACEPARENT_MAX_RAW_LEN:
        return None
    if _has_non_printable_ascii(header):
        return None

    candidate = header.strip(" ")
    match = _TRACEPARENT_RE.fullmatch(candidate)
    if match is None:
        return None

    trace_id, span_id, flags_hex = match.groups()
    if trace_id == _ZERO_TRACE_ID or span_id == _ZERO_SPAN_ID:
        return None
    return (trace_id, span_id, int(flags_hex, 16))


def parse_tracestate(header: str | None, max_len: int = 512) -> str:
    """Strip non-printable/control characters and bound a W3C tracestate header."""
    if not isinstance(header, str) or not header or max_len <= 0:
        return ""
    scan_limit = max(max_len * 8, _TRACESTATE_MAX_RAW_SCAN_MIN)
    cleaned = _NON_PRINTABLE_ASCII_RE.sub("", header[:scan_limit]).strip(" ")
    return cleaned[:max_len]


def strip_sensitive_baggage(
    baggage: Mapping[str, str] | None,
    *,
    allowlist: frozenset[str] | set[str] | None = None,
) -> dict[str, str]:
    """Remove spoofable identity/auth keys and optionally enforce an explicit key allowlist."""
    if not baggage:
        return {}
    lower_allow = {k.lower() for k in allowlist} if allowlist is not None else None
    cleaned: dict[str, str] = {}
    for key, val in baggage.items():
        if not isinstance(key, str) or not isinstance(val, str):
            continue
        norm = key.strip().lower()
        if norm in SPOOFABLE_BAGGAGE_KEYS:
            continue
        if lower_allow is not None and norm not in lower_allow:
            continue
        cleaned[key] = val
    return cleaned


def parse_baggage(
    header: str | None,
    max_entries: int = 16,
    max_value_len: int = 128,
) -> dict[str, str]:
    """Parse a W3C baggage header while rejecting control chars, spoofable keys, and bounding size."""
    if not isinstance(header, str) or not header or max_entries <= 0 or max_value_len <= 0:
        return {}

    result: dict[str, str] = {}
    for member in header[:_BAGGAGE_MAX_RAW_LEN].split(","):
        if len(result) >= max_entries:
            break
        if _has_non_printable_ascii(member):
            continue
        kv_part = member.split(";", 1)[0].strip(" ")
        if "=" not in kv_part:
            continue
        raw_key, raw_val = kv_part.split("=", 1)
        key = raw_key.strip(" ")
        val = raw_val.strip(" ")
        if not key or len(key) > _BAGGAGE_MAX_KEY_LEN or _BAGGAGE_KEY_RE.fullmatch(key) is None:
            continue
        if key.lower() in SPOOFABLE_BAGGAGE_KEYS:
            continue
        if not val:
            continue
        result[key] = val[:max_value_len]
    return result


def format_baggage(
    baggage: Mapping[str, str] | None,
    *,
    allowlist: frozenset[str] | set[str] | None = None,
    max_entries: int = 16,
    max_value_len: int = 128,
    max_bytes: int = 8192,
) -> str:
    """Serialize sanitized W3C baggage obeying key allowlist, spoofable stripping, and byte caps."""
    if not baggage or max_entries <= 0 or max_value_len <= 0 or max_bytes <= 0:
        return ""
    filtered = strip_sensitive_baggage(baggage, allowlist=allowlist)
    parts: list[str] = []
    total_bytes = 0
    for key, val in filtered.items():
        if len(parts) >= max_entries:
            break
        clean_key = key.strip(" ")
        clean_val = val.strip(" ")[:max_value_len]
        if (
            not clean_key
            or not clean_val
            or len(clean_key) > _BAGGAGE_MAX_KEY_LEN
            or _BAGGAGE_KEY_RE.fullmatch(clean_key) is None
            or _has_non_printable_ascii(clean_key)
            or _has_non_printable_ascii(clean_val)
            or "," in clean_val
            or ";" in clean_val
        ):
            continue
        entry = f"{clean_key}={clean_val}"
        entry_bytes = len(entry.encode("utf-8")) + (1 if parts else 0)
        if total_bytes + entry_bytes > max_bytes:
            break
        parts.append(entry)
        total_bytes += entry_bytes
    return ",".join(parts)


def sanitize_correlation_id(raw: str | None, max_len: int = 128) -> str:
    """Accept only printable safe ASCII chars [A-Za-z0-9_.:/-] bounded to max_len, else empty."""
    if not isinstance(raw, str) or not raw or max_len <= 0:
        return ""
    if len(raw) > max(max_len * 8, _CORRELATION_ID_MAX_RAW_LEN):
        return ""
    candidate = raw.strip(" ")
    if not candidate or _SAFE_CORRELATION_ID_RE.fullmatch(candidate) is None:
        return ""
    return candidate[:max_len]


def format_traceparent(trace_id: str, span_id: str, trace_flags: int = 1) -> str:
    """Format a validated W3C traceparent v00 header string."""
    if not isinstance(trace_id, str) or _TRACE_ID_RE.fullmatch(trace_id) is None or trace_id == _ZERO_TRACE_ID:
        raise ValueError("trace_id must be 32 lowercase non-zero hex characters")
    if not isinstance(span_id, str) or _SPAN_ID_RE.fullmatch(span_id) is None or span_id == _ZERO_SPAN_ID:
        raise ValueError("span_id must be 16 lowercase non-zero hex characters")
    if isinstance(trace_flags, bool) or not isinstance(trace_flags, int) or not (0 <= trace_flags <= 255):
        raise ValueError("trace_flags must be an int between 0 and 255")
    return f"00-{trace_id}-{span_id}-{trace_flags:02x}"


def extract_trace_context(headers: Mapping[str, str] | None) -> TraceContext:
    """Extract and validate W3C Trace Context and gateway correlation headers case-insensitively."""
    if not headers:
        return TraceContext()

    lowered: dict[str, str] = {}
    for key, value in headers.items():
        if not isinstance(key, str) or not isinstance(value, str):
            continue
        norm_key = key.lower()
        if norm_key not in lowered:
            lowered[norm_key] = value

    parsed_tp = parse_traceparent(lowered.get(HEADER_TRACEPARENT))
    if parsed_tp is not None:
        trace_id, parent_span_id, trace_flags = parsed_tp
        traceparent = format_traceparent(trace_id, parent_span_id, trace_flags)
    else:
        trace_id = ""
        parent_span_id = ""
        trace_flags = 0
        traceparent = ""

    return TraceContext(
        trace_id=trace_id,
        parent_span_id=parent_span_id,
        trace_flags=trace_flags,
        traceparent=traceparent,
        tracestate=parse_tracestate(lowered.get(HEADER_TRACESTATE)),
        baggage=parse_baggage(lowered.get(HEADER_BAGGAGE)),
        session_id=sanitize_correlation_id(lowered.get(HEADER_SESSION_ID)),
        run_id=sanitize_correlation_id(lowered.get(HEADER_RUN_ID)),
    )


def build_otel_parent_context(ctx: TraceContext | None) -> Any | None:
    """Build an isolated OpenTelemetry Context containing ctx as a NonRecordingSpan parent."""
    if (
        ctx is None
        or not ctx.has_parent
        or OTelContext is None
        or NonRecordingSpan is None
        or SpanContext is None
        or TraceFlags is None
        or set_span_in_context is None
    ):
        return None
    if isinstance(ctx.trace_flags, bool) or not isinstance(ctx.trace_flags, int) or not (0 <= ctx.trace_flags <= 255):
        return None

    span_context = SpanContext(
        trace_id=int(ctx.trace_id, 16),
        span_id=int(ctx.parent_span_id, 16),
        is_remote=True,
        trace_flags=TraceFlags(ctx.trace_flags),
    )
    return set_span_in_context(NonRecordingSpan(span_context), context=OTelContext())
