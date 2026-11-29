"""Single-writer SQLite WAL quota ledger with GCRA, 3-state circuit breakers, and modality token estimation."""

from __future__ import annotations

import asyncio
import base64
import binascii
import datetime
import email.utils
import hmac
import json
import math
import os
import random
import re
import secrets
import socket
import sqlite3
import struct
import threading
import time
import uuid
from collections import defaultdict
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TypeVar
from urllib.parse import quote
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from minusgateway.events import GatewayEventBus
from minusgateway.models import AccountSlot, GatewayConfig, ModelQuotaSpec
from minusgateway.providers.registry import BUILTIN_PROVIDER_SPECS, resolve_provider_alias
from minusgateway.security import (
    LONG_TOKEN_MAX_TTL_SECONDS,
    SHORT_TOKEN_MAX_TTL_SECONDS,
    SHORT_TOKEN_MIN_TTL_SECONDS,
    ClientPrincipal,
    extract_dynamic_token_id,
    generate_gateway_token_secret,
    hash_dynamic_token,
    normalize_token_constraints,
)

_T = TypeVar("_T")

SCHEMA_VERSION = 4
GCRA_PERIOD_SECONDS = 60.0
GCRA_BURST_TOLERANCE_SECONDS = 60.0
GCRA_EPSILON_SECONDS = 1e-6

DEFAULT_LEASE_TTL_SECONDS = 120.0
TOUCH_DEBOUNCE_SECONDS = 60.0
_SQLITE_IN_BATCH_SIZE = 500
MIN_RETRY_AFTER_SECONDS = 5.0
MAX_NON_GEMINI_RETRY_AFTER_SECONDS = 86400.0
AUTH_COOLDOWN_SECONDS = 3600.0

IMAGE_HEADER_B64_PREFIX_CHARS = 32768
DEFAULT_IMAGE_TOKENS = 1105
MIN_IMAGE_TOKENS = 255
MAX_IMAGE_TOKENS = 2805
PDF_BYTES_PER_CHUNK = 50000
PDF_TOKENS_PER_CHUNK = 560
AUDIO_BYTES_PER_SECOND = 16000
AUDIO_TOKENS_PER_SECOND = 32
MIN_AUDIO_TOKENS = 64

_PROJECT_GROUP_RE = re.compile(r"^([a-z0-9_-]+?)-proj-\d+$", re.IGNORECASE)
_NVIDIA_LEGACY_PREFIXES = (
    "nvidia/",
    "moonshotai/",
    "mistralai/",
    "z-ai/",
    "minimaxai/",
    "stepfun-ai/",
    "poolside/",
    "bigcode/",
    "fastino/",
    "snowflake/",
    "google/gemma-3-",
)
_MODALITY_DICT_KEYS = frozenset(
    {
        "image_url",
        "input_image",
        "image",
        "input_audio",
        "file_data",
        "document",
        "input_file",
        "inlineData",
        "inline_data",
    }
)


def _pacific_tz() -> datetime.tzinfo:
    try:
        return ZoneInfo("America/Los_Angeles")
    except ZoneInfoNotFoundError:
        return datetime.timezone(datetime.timedelta(hours=-8))


def _pacific_date_str(now_ts: float | None = None) -> str:
    """Return current YYYY-MM-DD in America/Los_Angeles (Google AI Studio daily reset)."""
    current = time.time() if now_ts is None else now_ts
    dt = datetime.datetime.fromtimestamp(current, tz=datetime.timezone.utc)
    return dt.astimezone(_pacific_tz()).strftime("%Y-%m-%d")


def _seconds_until_pacific_midnight(now_ts: float | None = None) -> float:
    """Return seconds remaining until next midnight in America/Los_Angeles."""
    current = time.time() if now_ts is None else now_ts
    dt_utc = datetime.datetime.fromtimestamp(current, tz=datetime.timezone.utc)
    dt_pt = dt_utc.astimezone(_pacific_tz())
    next_midnight = (dt_pt + datetime.timedelta(days=1)).replace(
        hour=0, minute=0, second=5, microsecond=0
    )
    return max(60.0, next_midnight.timestamp() - current)


def parse_retry_after(
    raw: str | int | float | None,
    *,
    now_ts: float | None = None,
) -> float | None:
    """Parse numeric or RFC 9110 HTTP-date Retry-After into finite non-negative seconds."""
    if raw is None:
        return None
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        val = float(raw)
        if not math.isfinite(val) or val < 0:
            return None
        return val

    text = str(raw).strip()
    if not text:
        return None
    try:
        val = float(text)
    except ValueError:
        pass
    else:
        if not math.isfinite(val) or val < 0:
            return None
        return val

    try:
        dt = email.utils.parsedate_to_datetime(text)
    except (TypeError, ValueError, IndexError):
        return None
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    current = time.time() if now_ts is None else now_ts
    delta = dt.timestamp() - current
    if not math.isfinite(delta):
        return None
    return max(0.0, delta)


def _decode_b64_prefix(b64_data: str) -> bytes:
    """Decode at most the first 32KB base64 prefix for binary image header inspection."""
    compact = "".join(b64_data[:IMAGE_HEADER_B64_PREFIX_CHARS].split())
    aligned_len = (len(compact) // 4) * 4
    if aligned_len <= 0:
        return b""
    try:
        return base64.b64decode(compact[:aligned_len], validate=False)
    except (binascii.Error, ValueError):
        return b""


def _estimate_b64_decoded_bytes(b64_data: str) -> int:
    """Estimate decoded byte count in O(1) without copying or decoding full payloads."""
    total_len = len(b64_data)
    if total_len <= 0:
        return 0
    pad = 2 if b64_data.endswith("==") else (1 if b64_data.endswith("=") else 0)
    return max(0, (total_len * 3) // 4 - pad)


def _parse_image_dimensions(raw: bytes) -> tuple[int, int] | None:
    """Parse width and height from PNG, GIF, WEBP, BMP, or JPEG headers."""
    if len(raw) >= 24 and raw.startswith(b"\x89PNG\r\n\x1a\n"):
        w, h = struct.unpack(">II", raw[16:24])
        return (w, h) if w > 0 and h > 0 else None

    if len(raw) >= 10 and raw[:6] in (b"GIF87a", b"GIF89a"):
        w, h = struct.unpack("<HH", raw[6:10])
        return (w, h) if w > 0 and h > 0 else None

    if len(raw) >= 30 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        chunk = raw[12:16]
        if chunk == b"VP8 " and len(raw) >= 30:
            w, h = struct.unpack("<HH", raw[26:30])
            w &= 0x3FFF
            h &= 0x3FFF
            return (w, h) if w > 0 and h > 0 else None
        if chunk == b"VP8L" and len(raw) >= 25:
            packed = int.from_bytes(raw[21:25], "little")
            w = (packed & 0x3FFF) + 1
            h = ((packed >> 14) & 0x3FFF) + 1
            return (w, h) if w > 0 and h > 0 else None
        if chunk == b"VP8X" and len(raw) >= 30:
            w = int.from_bytes(raw[24:27], "little") + 1
            h = int.from_bytes(raw[27:30], "little") + 1
            return (w, h) if w > 0 and h > 0 else None

    if len(raw) >= 26 and raw[:2] == b"BM":
        w, h = struct.unpack("<ii", raw[18:26])
        w, h = abs(w), abs(h)
        return (w, h) if w > 0 and h > 0 else None

    if len(raw) >= 4 and raw[:2] == b"\xff\xd8":
        idx = 2
        while idx < len(raw):
            if raw[idx] != 0xFF:
                break
            while idx < len(raw) and raw[idx] == 0xFF:
                idx += 1
            if idx >= len(raw):
                break
            marker = raw[idx]
            idx += 1
            if marker in (0xD8, 0xD9, 0x00) or (0xD0 <= marker <= 0xD7):
                continue
            if idx + 2 > len(raw):
                break
            seg_len = struct.unpack(">H", raw[idx : idx + 2])[0]
            if seg_len < 2:
                break
            if marker in (
                0xC0, 0xC1, 0xC2, 0xC3,
                0xC5, 0xC6, 0xC7,
                0xC9, 0xCA, 0xCB,
                0xCD, 0xCE, 0xCF,
            ):
                if idx + 7 <= len(raw):
                    h, w = struct.unpack(">HH", raw[idx + 3 : idx + 7])
                    return (w, h) if w > 0 and h > 0 else None
                break
            if marker == 0xDA:
                break
            idx += seg_len

    return None


def _tokens_from_image_dimensions(width: int, height: int) -> int:
    max_dim = max(width, height)
    if max_dim > 2048:
        scale = 2048.0 / max_dim
        width = max(1, int(width * scale))
        height = max(1, int(height * scale))
    min_dim = min(width, height)
    if min_dim > 768:
        scale = 768.0 / min_dim
        width = max(1, int(width * scale))
        height = max(1, int(height * scale))
    tiles = max(1, math.ceil(width / 512) * math.ceil(height / 512))
    return max(MIN_IMAGE_TOKENS, min(MAX_IMAGE_TOKENS, 85 + 170 * tiles))


def _estimate_image_tokens_from_b64(b64_data: str) -> int:
    header = _decode_b64_prefix(b64_data)
    dims = _parse_image_dimensions(header)
    if dims is None:
        return DEFAULT_IMAGE_TOKENS
    return _tokens_from_image_dimensions(dims[0], dims[1])


def _estimate_pdf_tokens(decoded_bytes: int) -> int:
    return max(1, decoded_bytes // PDF_BYTES_PER_CHUNK) * PDF_TOKENS_PER_CHUNK


def _estimate_audio_tokens(decoded_bytes: int) -> int:
    return max(MIN_AUDIO_TOKENS, int((decoded_bytes / AUDIO_BYTES_PER_SECOND) * AUDIO_TOKENS_PER_SECOND))


def _parse_data_uri_parts(text: str) -> tuple[str, str, int] | None:
    """Return (mime, b64_prefix, estimated_decoded_bytes) for base64 data URIs without full copy."""
    if not text.startswith("data:") and not text[:32].lstrip().startswith("data:"):
        return None
    stripped_offset = len(text) - len(text.lstrip())
    head = text[stripped_offset : stripped_offset + 160]
    marker_pos = head.lower().find(";base64,")
    if marker_pos < 5:
        return None
    mime = head[5:marker_pos].split(";", 1)[0].strip().lower()
    b64_start = stripped_offset + marker_pos + len(";base64,")
    b64_len = max(0, len(text) - b64_start)
    pad = 2 if text.endswith("==") else (1 if text.endswith("=") else 0)
    decoded_bytes = max(0, (b64_len * 3) // 4 - pad)
    b64_prefix = text[b64_start : b64_start + IMAGE_HEADER_B64_PREFIX_CHARS]
    return mime, b64_prefix, decoded_bytes


def _estimate_data_uri_tokens(text: str) -> int | None:
    parsed = _parse_data_uri_parts(text)
    if parsed is None:
        return None
    mime, b64_prefix, decoded_bytes = parsed
    if mime.startswith("image/"):
        return _estimate_image_tokens_from_b64(b64_prefix)
    if mime == "application/pdf" or "pdf" in mime:
        return _estimate_pdf_tokens(decoded_bytes)
    if mime.startswith("audio/"):
        return _estimate_audio_tokens(decoded_bytes)
    return _estimate_pdf_tokens(decoded_bytes)


def _extract_media_string(obj: Any) -> str | None:
    if isinstance(obj, str):
        return obj
    if isinstance(obj, dict):
        for key in ("url", "data", "file_data", "b64_json"):
            val = obj.get(key)
            if isinstance(val, str) and val:
                return val
        nested_source = obj.get("source")
        if isinstance(nested_source, dict):
            return _extract_media_string(nested_source)
    return None


def _estimate_image_block(block: dict[str, Any]) -> int:
    if block.get("detail") == "low":
        return 85
    for key in ("image_url", "input_image", "image", "source"):
        if key not in block:
            continue
        candidate = block[key]
        if isinstance(candidate, dict) and candidate.get("detail") == "low":
            return 85
        raw = _extract_media_string(candidate)
        if raw:
            uri_tokens = _estimate_data_uri_tokens(raw)
            if uri_tokens is not None:
                return uri_tokens
            if not raw.startswith(("http://", "https://")):
                return _estimate_image_tokens_from_b64(raw)
    if isinstance(block.get("url"), str):
        uri_tokens = _estimate_data_uri_tokens(block["url"])
        if uri_tokens is not None:
            return uri_tokens
    if isinstance(block.get("data"), str):
        uri_tokens = _estimate_data_uri_tokens(block["data"])
        return uri_tokens if uri_tokens is not None else _estimate_image_tokens_from_b64(block["data"])
    return DEFAULT_IMAGE_TOKENS


def _estimate_audio_block(block: dict[str, Any]) -> int:
    candidate = block.get("input_audio") if isinstance(block.get("input_audio"), dict) else block
    raw = _extract_media_string(candidate)
    if not raw:
        return MIN_AUDIO_TOKENS
    parsed = _parse_data_uri_parts(raw)
    if parsed is not None:
        return _estimate_audio_tokens(parsed[2])
    return _estimate_audio_tokens(_estimate_b64_decoded_bytes(raw))


def _estimate_document_block(block: dict[str, Any]) -> tuple[int, int]:
    source = block.get("source")
    if isinstance(source, dict) and source.get("type") == "text" and isinstance(source.get("data"), str):
        return len(source["data"]), 0

    raw: str | None = None
    mime_hint = ""
    for key in ("file_data", "document", "input_file", "file", "source", "data"):
        if key not in block:
            continue
        val = block[key]
        if isinstance(val, dict):
            mime_hint = str(val.get("media_type") or val.get("mime_type") or val.get("filename") or "")
        extracted = _extract_media_string(val)
        if extracted:
            raw = extracted
            break

    if not mime_hint:
        mime_hint = str(block.get("media_type") or block.get("mime_type") or block.get("filename") or "")

    if not raw:
        return 0, PDF_TOKENS_PER_CHUNK

    uri_tokens = _estimate_data_uri_tokens(raw)
    if uri_tokens is not None:
        return 0, uri_tokens

    decoded_bytes = _estimate_b64_decoded_bytes(raw)
    lower_hint = mime_hint.lower()
    if lower_hint.startswith("image/") or lower_hint.endswith((".png", ".jpg", ".jpeg", ".webp", ".gif")):
        return 0, _estimate_image_tokens_from_b64(raw)
    if lower_hint.startswith("audio/") or lower_hint.endswith((".wav", ".mp3", ".ogg", ".flac", ".m4a")):
        return 0, _estimate_audio_tokens(decoded_bytes)
    return 0, _estimate_pdf_tokens(decoded_bytes)


def _estimate_inline_data_block(inline_obj: dict[str, Any]) -> tuple[int, int]:
    """Estimate (text_chars, media_tokens) for Gemini inlineData / inline_data blocks."""
    mime = str(
        inline_obj.get("mimeType")
        or inline_obj.get("mime_type")
        or inline_obj.get("media_type")
        or ""
    ).strip().lower()
    raw_data = inline_obj.get("data")
    if not isinstance(raw_data, str) or not raw_data:
        if mime.startswith("image/"):
            return 0, DEFAULT_IMAGE_TOKENS
        if mime.startswith("audio/"):
            return 0, MIN_AUDIO_TOKENS
        if mime.startswith("text/"):
            return 0, 0
        return 0, PDF_TOKENS_PER_CHUNK

    uri_tokens = _estimate_data_uri_tokens(raw_data)
    if uri_tokens is not None:
        return 0, uri_tokens

    decoded_bytes = _estimate_b64_decoded_bytes(raw_data)
    if mime.startswith("image/"):
        return 0, _estimate_image_tokens_from_b64(raw_data)
    if mime.startswith("audio/"):
        return 0, _estimate_audio_tokens(decoded_bytes)
    if mime.startswith("text/"):
        return decoded_bytes, 0
    return 0, _estimate_pdf_tokens(decoded_bytes)


def _walk_content_counts(obj: Any) -> tuple[int, int]:
    """Return (text_char_count, media_tokens) while skipping raw base64 character counts."""
    if obj is None:
        return 0, 0
    if isinstance(obj, str):
        uri_tokens = _estimate_data_uri_tokens(obj)
        if uri_tokens is not None:
            return 0, uri_tokens
        return len(obj), 0
    if isinstance(obj, (list, tuple)):
        chars = 0
        media = 0
        for item in obj:
            c, m = _walk_content_counts(item)
            chars += c
            media += m
        return chars, media
    if isinstance(obj, dict):
        if "inlineData" in obj or "inline_data" in obj:
            chars = 0
            media = 0
            for key, val in obj.items():
                if key in ("inlineData", "inline_data"):
                    if isinstance(val, dict):
                        c, m = _estimate_inline_data_block(val)
                    elif isinstance(val, str):
                        c, m = _estimate_inline_data_block({"data": val})
                    else:
                        c, m = 0, PDF_TOKENS_PER_CHUNK
                else:
                    c, m = _walk_content_counts(val)
                chars += c
                media += m
            return chars, media

        block_type = str(obj.get("type") or "").lower()
        if block_type in ("image_url", "input_image", "image") or any(
            k in obj for k in ("image_url", "input_image", "image")
        ):
            return 0, _estimate_image_block(obj)
        if block_type == "input_audio" or "input_audio" in obj:
            return 0, _estimate_audio_block(obj)
        if block_type in ("document", "input_file", "file") or any(
            k in obj for k in ("file_data", "document", "input_file")
        ):
            return _estimate_document_block(obj)
        if ("mimeType" in obj or "mime_type" in obj) and isinstance(obj.get("data"), str):
            return _estimate_inline_data_block(obj)
        if block_type in ("text", "input_text") and isinstance(obj.get("text"), str):
            return len(obj["text"]), 0

        chars = 0
        media = 0
        for val in obj.values():
            c, m = _walk_content_counts(val)
            chars += c
            media += m
        return chars, media

    return len(str(obj)), 0


def estimate_request_tokens(payload: dict[str, Any], *, include_output: bool = True) -> int:
    """Estimate modality-aware prompt tokens plus optional output token reservation."""
    char_count = 0
    media_tokens = 0

    for top_key in ("system", "instructions", "systemInstruction"):
        if top_key in payload and payload[top_key] is not None:
            c, m = _walk_content_counts(payload[top_key])
            char_count += c
            media_tokens += m

    messages = payload.get("messages") or []
    for msg in messages:
        if isinstance(msg, dict):
            c, m = _walk_content_counts(msg.get("content"))
            char_count += c
            media_tokens += m
            if msg.get("tool_calls"):
                tc_chars, tc_media = _walk_content_counts(msg["tool_calls"])
                char_count += tc_chars
                media_tokens += tc_media

    if "input" in payload and not messages:
        c, m = _walk_content_counts(payload["input"])
        char_count += c
        media_tokens += m

    if "contents" in payload and not messages and "input" not in payload:
        c, m = _walk_content_counts(payload["contents"])
        char_count += c
        media_tokens += m

    if payload.get("tools"):
        tc_chars, tc_media = _walk_content_counts(payload["tools"])
        char_count += tc_chars
        media_tokens += tc_media

    prompt_est = max(1, (char_count // 4) + 16) + media_tokens
    if not include_output:
        return prompt_est

    requested_out = (
        payload.get("max_completion_tokens")
        or payload.get("max_tokens")
        or payload.get("max_output_tokens")
        or 512
    )
    try:
        per_choice_out = max(0, min(int(requested_out), 8192))
    except (TypeError, ValueError):
        per_choice_out = 512

    try:
        n_choices = max(1, min(int(payload.get("n") or 1), 16))
    except (TypeError, ValueError):
        n_choices = 1

    return prompt_est + (per_choice_out * n_choices)


def _infer_legacy_provider(quota_group: str, model: str) -> str:
    lower_model = model.lower()
    lower_group = quota_group.lower()
    if lower_model.startswith("models/") or lower_model.startswith(("gemini-", "gemma-")):
        return "gemini"
    if lower_model.startswith(_NVIDIA_LEGACY_PREFIXES):
        return "nvidia"
    if lower_model.endswith(":free"):
        return "openrouter"
    match = _PROJECT_GROUP_RE.match(lower_group)
    if match:
        return match.group(1)
    if lower_group.startswith("gemini"):
        return "gemini"
    if lower_group.startswith("nvidia"):
        return "nvidia"
    if lower_group.startswith("opencode"):
        return "opencode"
    if lower_group.startswith("openrouter"):
        return "openrouter"
    return "unknown"


def _parse_legacy_cooldown_status(reason: str) -> int:
    if reason.startswith("auth_"):
        suffix = reason[5:]
        if suffix.isdigit():
            return int(suffix)
    if reason.startswith("upstream_"):
        suffix = reason[9:]
        if suffix.isdigit():
            return int(suffix)
    return 429


def _full_jitter_backoff_seconds(
    *,
    consecutive_failures: int,
    base_seconds: float,
    cap_seconds: float,
    floor_seconds: float,
) -> float:
    exp = min(max(0, consecutive_failures - 1), 6)
    upper = min(cap_seconds, base_seconds * (2**exp))
    upper = max(floor_seconds, upper)
    return round(random.uniform(floor_seconds, upper), 3)


def _infer_provider_from_config(
    model_id: str,
    config: GatewayConfig,
    catalog_providers: dict[str, list[str]],
) -> str | None:
    available = {acc.provider for acc in config.accounts}
    if not available:
        return None

    if model_id in catalog_providers:
        for prov in catalog_providers[model_id]:
            if prov in available:
                return prov

    specs_map = config.providers or BUILTIN_PROVIDER_SPECS
    if ":" in model_id:
        prefix = model_id.split(":", 1)[0].lower()
        if prefix in available:
            return prefix
        if prefix in specs_map:
            return None

    ordered_specs = sorted(
        specs_map.values(),
        key=lambda s: (s.infer_priority, 0 if s.slug in available else 1, s.slug),
    )
    lower_model = model_id.lower()
    for spec in ordered_specs:
        if spec.required_prefix and model_id.startswith(spec.required_prefix):
            return spec.slug if spec.slug in available else None
    for spec in ordered_specs:
        if spec.infer_prefixes and any(lower_model.startswith(p.lower()) for p in spec.infer_prefixes):
            return spec.slug if spec.slug in available else None
    for spec in ordered_specs:
        if spec.infer_suffixes and any(lower_model.endswith(s.lower()) for s in spec.infer_suffixes):
            return spec.slug if spec.slug in available else None

    return None


_API_TOKEN_PUBLIC_COLUMN_NAMES: tuple[str, ...] = (
    "token_id",
    "name",
    "role",
    "lifetime_kind",
    "token_prefix",
    "ttl_seconds",
    "created_at",
    "expires_at",
    "revoked_at",
    "last_used_at",
    "created_by",
    "allowed_models_json",
    "allowed_providers_json",
    "rpm_limit",
    "rpd_limit",
    "max_tokens_budget",
    "tokens_used_total",
    "tokens_reserved_total",
    "requests_used_total",
    "metadata_json",
)
_API_TOKEN_PUBLIC_COLUMNS = ", ".join(_API_TOKEN_PUBLIC_COLUMN_NAMES)


def sqlite_ro_uri(sqlite_path: str) -> str:
    """Build a SQLite URI with mode=ro for read-only connections."""
    if sqlite_path.startswith("file:"):
        if "mode=" in sqlite_path:
            return sqlite_path
        sep = "&" if "?" in sqlite_path else "?"
        return f"{sqlite_path}{sep}mode=ro"
    resolved = Path(sqlite_path).resolve()
    encoded = quote(resolved.as_posix(), safe="/:")
    if not encoded.startswith("/"):
        encoded = f"/{encoded}"
    return f"file:{encoded}?mode=ro"


def _decode_json_str_list(raw: Any) -> list[str] | None:
    if raw is None:
        return None
    if isinstance(raw, (list, tuple)):
        return [str(item) for item in raw]
    if isinstance(raw, str) and raw.strip():
        try:
            loaded = json.loads(raw)
        except json.JSONDecodeError:
            return None
        if isinstance(loaded, list):
            return [str(item) for item in loaded]
    return None


def _decode_json_dict(raw: Any) -> dict[str, Any] | None:
    if raw is None:
        return None
    if isinstance(raw, dict):
        return dict(raw)
    if isinstance(raw, str) and raw.strip():
        try:
            loaded = json.loads(raw)
        except json.JSONDecodeError:
            return None
        if isinstance(loaded, dict):
            return loaded
    return None


def _row_value(row: sqlite3.Row | dict[str, Any], key: str, default: Any = None) -> Any:
    if isinstance(row, dict):
        return row.get(key, default)
    return row[key] if key in row.keys() else default


def serialize_token_row(
    row: sqlite3.Row | dict[str, Any],
    *,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """Serialize an api_tokens row into public metadata without salt or token_hash."""
    current = time.time() if now_ts is None else now_ts
    expires_at = float(row["expires_at"]) if row["expires_at"] is not None else None
    revoked_at = float(row["revoked_at"]) if row["revoked_at"] is not None else None
    last_used_at = float(row["last_used_at"]) if row["last_used_at"] is not None else None
    ttl_seconds = int(row["ttl_seconds"]) if row["ttl_seconds"] is not None else None

    if revoked_at is not None:
        status = "revoked"
        remaining_seconds: int | None = None
    elif expires_at is not None and expires_at <= current:
        status = "expired"
        remaining_seconds = 0
    else:
        status = "active"
        remaining_seconds = max(0, round(expires_at - current)) if expires_at is not None else None

    allowed_models = _decode_json_str_list(_row_value(row, "allowed_models_json"))
    allowed_providers = _decode_json_str_list(_row_value(row, "allowed_providers_json"))
    rpm_raw = _row_value(row, "rpm_limit")
    rpd_raw = _row_value(row, "rpd_limit")
    budget_raw = _row_value(row, "max_tokens_budget")
    tokens_used_raw = _row_value(row, "tokens_used_total", 0)
    tokens_reserved_raw = _row_value(row, "tokens_reserved_total", 0)
    reqs_used_raw = _row_value(row, "requests_used_total", 0)
    metadata = _decode_json_dict(_row_value(row, "metadata_json"))

    return {
        "token_id": str(row["token_id"]),
        "name": str(row["name"]),
        "role": str(row["role"]),
        "lifetime": str(row["lifetime_kind"]),
        "token_prefix": str(row["token_prefix"]),
        "ttl_seconds": ttl_seconds,
        "created_at": float(row["created_at"]),
        "expires_at": expires_at,
        "revoked_at": revoked_at,
        "last_used_at": last_used_at,
        "created_by": str(row["created_by"]),
        "status": status,
        "remaining_seconds": remaining_seconds,
        "allowed_models": allowed_models,
        "allowed_providers": allowed_providers,
        "rpm_limit": int(rpm_raw) if rpm_raw is not None else None,
        "rpd_limit": int(rpd_raw) if rpd_raw is not None else None,
        "max_tokens_budget": int(budget_raw) if budget_raw is not None else None,
        "tokens_used_total": int(tokens_used_raw or 0),
        "tokens_reserved_total": int(tokens_reserved_raw or 0),
        "requests_used_total": int(reqs_used_raw or 0),
        "metadata": metadata,
    }


def _validate_token_request(
    *,
    name: str,
    role: str,
    lifetime_kind: str,
    ttl_seconds: int | None,
) -> tuple[str, str, str, int | None]:
    """Validate and normalize parameters for API token creation."""
    if not isinstance(name, str):
        raise ValueError("Token name must be a string.")
    clean_name = name.strip()
    if not (1 <= len(clean_name) <= 80):
        raise ValueError("Token name must be between 1 and 80 characters.")

    if role not in ("inference", "admin"):
        raise ValueError("Token role must be 'inference' or 'admin'.")

    if lifetime_kind not in ("short", "long"):
        raise ValueError("Token lifetime must be 'short' or 'long'.")

    if lifetime_kind == "short" and ttl_seconds is None:
        raise ValueError(
            f"Short-lived tokens require an integer ttl_seconds between "
            f"{SHORT_TOKEN_MIN_TTL_SECONDS} and {SHORT_TOKEN_MAX_TTL_SECONDS}."
        )

    if ttl_seconds is not None:
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int):
            raise ValueError("Token ttl_seconds must be an integer.")
        max_ttl = SHORT_TOKEN_MAX_TTL_SECONDS if lifetime_kind == "short" else LONG_TOKEN_MAX_TTL_SECONDS
        if not (SHORT_TOKEN_MIN_TTL_SECONDS <= ttl_seconds <= max_ttl):
            raise ValueError(
                f"{lifetime_kind}-lived token ttl_seconds must be between "
                f"{SHORT_TOKEN_MIN_TTL_SECONDS} and {max_ttl}."
            )

    return clean_name, role, lifetime_kind, ttl_seconds


@dataclass(slots=True)
class CandidateLease:
    """Active in-flight reservation for one (account, target_model) pair."""

    account: AccountSlot
    model: str
    spec: ModelQuotaSpec
    estimated_tokens: int
    lease_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    acquired_at: float = field(default_factory=time.time)
    expires_at: float = 0.0
    is_probe: bool = False


class QuotaLedger:
    """Single-writer SQLite WAL ledger with GCRA, lease reaper, and 3-state circuit breakers."""

    def __init__(
        self,
        sqlite_path: str = "data/gateway_quotas.db",
        *,
        event_bus: GatewayEventBus | None = None,
        lease_ttl_seconds: float = DEFAULT_LEASE_TTL_SECONDS,
    ) -> None:
        self._sqlite_path = sqlite_path
        self._event_bus = event_bus
        self._lease_ttl_seconds = max(0.01, float(lease_ttl_seconds))
        self._worker_id = f"{socket.gethostname()}:{os.getpid()}:{uuid.uuid4().hex[:8]}"
        self._pid = os.getpid()
        self._ttft_ewma_ms: dict[tuple[str, str, str], float] = {}
        self._closed = False
        self._touch_lock = threading.Lock()
        self._last_token_touch: dict[str, tuple[float, float]] = {}
        self._pending_token_touches: dict[str, float] = {}
        self._last_touch_future: Future[None] | None = None
        self._next_lease_expiry_ts: float = float("inf")
        self._next_probe_expiry_ts: float = float("inf")
        self._next_res_expiry_ts: float = float("inf")
        self._next_tombstone_gc_ts: float = float("inf")
        self._ro_conn: sqlite3.Connection | None = None

        if sqlite_path != ":memory:" and not sqlite_path.startswith("file:"):
            Path(sqlite_path).parent.mkdir(parents=True, exist_ok=True)

        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="quota-sqlite")
        self._conn: sqlite3.Connection = self._executor.submit(self._init_sync).result()
        self._ro_executor: ThreadPoolExecutor | None = (
            None
            if self._is_memory_db()
            else ThreadPoolExecutor(max_workers=1, thread_name_prefix="quota-sqlite-ro")
        )

    def _is_memory_db(self) -> bool:
        return (
            self._sqlite_path == ":memory:"
            or self._sqlite_path.startswith("file::memory:")
            or "mode=memory" in self._sqlite_path
        )

    def _init_sync(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._sqlite_path, check_same_thread=True, autocommit=True)
        conn.row_factory = sqlite3.Row
        if not self._is_memory_db():
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA synchronous = NORMAL")
            conn.execute("PRAGMA journal_size_limit = 67108864")
        conn.execute("PRAGMA busy_timeout = 5000")
        conn.execute("PRAGMA temp_store = MEMORY")
        self._migrate_and_create_schema_sync(conn)
        self._refresh_reap_watermarks_sync(conn)
        return conn

    def _create_v2_tables_sync(self, conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS gcra_state (
                provider TEXT NOT NULL,
                quota_group TEXT NOT NULL,
                model TEXT NOT NULL,
                rpm_tat REAL NOT NULL DEFAULT 0.0,
                tpm_tat REAL NOT NULL DEFAULT 0.0,
                last_used_at REAL NOT NULL DEFAULT 0.0,
                updated_at REAL NOT NULL DEFAULT 0.0,
                PRIMARY KEY (provider, quota_group, model)
            ) STRICT
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS daily_usage (
                provider TEXT NOT NULL,
                quota_group TEXT NOT NULL,
                model TEXT NOT NULL,
                pt_date TEXT NOT NULL,
                requests INTEGER NOT NULL DEFAULT 0,
                tokens INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (provider, quota_group, model, pt_date)
            ) STRICT
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS inflight_leases (
                lease_id TEXT PRIMARY KEY,
                provider TEXT NOT NULL,
                quota_group TEXT NOT NULL,
                model TEXT NOT NULL,
                account_id TEXT NOT NULL,
                worker_id TEXT NOT NULL,
                pid INTEGER NOT NULL,
                estimated_tokens INTEGER NOT NULL,
                acquired_at REAL NOT NULL,
                heartbeat_at REAL NOT NULL,
                expires_at REAL NOT NULL
            ) STRICT
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_inflight_bucket
            ON inflight_leases (provider, quota_group, model)
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_inflight_expires
            ON inflight_leases (expires_at)
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS circuit_breakers (
                provider TEXT NOT NULL,
                quota_group TEXT NOT NULL,
                model TEXT NOT NULL,
                state TEXT NOT NULL CHECK(state IN ('CLOSED', 'OPEN', 'HALF_OPEN')),
                consecutive_failures INTEGER NOT NULL DEFAULT 0,
                open_until REAL NOT NULL DEFAULT 0.0,
                opened_at REAL NOT NULL DEFAULT 0.0,
                last_failure_at REAL NOT NULL DEFAULT 0.0,
                last_status_code INTEGER NOT NULL DEFAULT 0,
                reason TEXT NOT NULL DEFAULT '',
                probe_lease_id TEXT,
                probe_expires_at REAL,
                half_open_successes INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (provider, quota_group, model)
            ) STRICT
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_circuit_breakers_half_open
            ON circuit_breakers (probe_expires_at)
            WHERE state = 'HALF_OPEN'
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS account_cooldowns (
                provider TEXT NOT NULL,
                quota_group TEXT NOT NULL,
                open_until REAL NOT NULL,
                reason TEXT NOT NULL,
                PRIMARY KEY (provider, quota_group)
            ) STRICT
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS api_tokens (
                token_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('inference', 'admin')),
                lifetime_kind TEXT NOT NULL CHECK(lifetime_kind IN ('short', 'long')),
                token_prefix TEXT NOT NULL,
                salt TEXT NOT NULL,
                token_hash TEXT NOT NULL,
                ttl_seconds INTEGER,
                created_at REAL NOT NULL,
                expires_at REAL,
                revoked_at REAL,
                last_used_at REAL,
                created_by TEXT NOT NULL,
                allowed_models_json TEXT,
                allowed_providers_json TEXT,
                rpm_limit INTEGER,
                rpd_limit INTEGER,
                max_tokens_budget INTEGER,
                tokens_used_total INTEGER NOT NULL DEFAULT 0,
                tokens_reserved_total INTEGER NOT NULL DEFAULT 0,
                requests_used_total INTEGER NOT NULL DEFAULT 0,
                metadata_json TEXT
            ) STRICT
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_api_tokens_created
            ON api_tokens (created_at DESC)
            """
        )

    def _create_v3_tables_and_columns_sync(self, conn: sqlite3.Connection) -> None:
        token_cols = self._table_columns(conn, "api_tokens")
        alter_defs = (
            ("allowed_models_json", "TEXT"),
            ("allowed_providers_json", "TEXT"),
            ("rpm_limit", "INTEGER"),
            ("rpd_limit", "INTEGER"),
            ("max_tokens_budget", "INTEGER"),
            ("tokens_used_total", "INTEGER NOT NULL DEFAULT 0"),
            ("requests_used_total", "INTEGER NOT NULL DEFAULT 0"),
            ("metadata_json", "TEXT"),
        )
        for col_name, col_def in alter_defs:
            if col_name not in token_cols:
                conn.execute(f"ALTER TABLE api_tokens ADD COLUMN {col_name} {col_def}")

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS client_token_usage (
                token_id TEXT NOT NULL,
                pt_date TEXT NOT NULL,
                requests INTEGER NOT NULL DEFAULT 0,
                tokens INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (token_id, pt_date)
            ) STRICT
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS client_token_gcra (
                token_id TEXT PRIMARY KEY,
                rpm_tat REAL NOT NULL DEFAULT 0.0,
                updated_at REAL NOT NULL DEFAULT 0.0
            ) STRICT
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS slot_overrides (
                account_id TEXT PRIMARY KEY,
                enabled INTEGER,
                priority INTEGER,
                updated_at REAL NOT NULL DEFAULT 0.0
            ) STRICT
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS limit_overrides (
                scope_key TEXT PRIMARY KEY,
                provider TEXT NOT NULL,
                model TEXT NOT NULL DEFAULT '',
                rpm INTEGER,
                tpm INTEGER,
                rpd INTEGER,
                updated_at REAL NOT NULL DEFAULT 0.0
            ) STRICT
            """
        )

    def _create_v4_tables_and_columns_sync(self, conn: sqlite3.Connection) -> None:
        token_cols = self._table_columns(conn, "api_tokens")
        if "tokens_reserved_total" not in token_cols:
            conn.execute(
                "ALTER TABLE api_tokens ADD COLUMN tokens_reserved_total INTEGER NOT NULL DEFAULT 0"
            )

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS client_token_reservations (
                reservation_id TEXT PRIMARY KEY,
                token_id TEXT NOT NULL,
                estimated_tokens INTEGER NOT NULL,
                expires_at REAL NOT NULL
            ) STRICT
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_client_token_res_expires
            ON client_token_reservations (expires_at)
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS reaped_leases (
                lease_id TEXT PRIMARY KEY,
                reaped_at REAL NOT NULL
            ) STRICT
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_reaped_leases_at
            ON reaped_leases (reaped_at)
            """
        )

    def _table_exists(self, conn: sqlite3.Connection, table_name: str) -> bool:
        row = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
            (table_name,),
        ).fetchone()
        return row is not None

    def _table_columns(self, conn: sqlite3.Connection, table_name: str) -> set[str]:
        rows = conn.execute(f"PRAGMA table_info({table_name})").fetchall()
        return {str(row["name"]) for row in rows}

    def _migrate_and_create_schema_sync(self, conn: sqlite3.Connection) -> None:
        user_version = int(conn.execute("PRAGMA user_version").fetchone()[0])
        if user_version >= SCHEMA_VERSION:
            self._create_v2_tables_sync(conn)
            self._create_v3_tables_and_columns_sync(conn)
            self._create_v4_tables_and_columns_sync(conn)
            return

        now_ts = time.time()
        conn.execute("BEGIN IMMEDIATE")
        try:
            legacy_daily_rows: list[tuple[str, str, str, str, int, int]] = []
            legacy_cooldowns: list[tuple[str, str, str, float, str]] = []
            if user_version < 2:
                if self._table_exists(conn, "daily_usage"):
                    cols = self._table_columns(conn, "daily_usage")
                    has_provider = "provider" in cols
                    rows = conn.execute("SELECT * FROM daily_usage").fetchall()
                    for row in rows:
                        qgroup = str(row["quota_group"])
                        model = str(row["model"])
                        prov = str(row["provider"]) if has_provider else _infer_legacy_provider(qgroup, model)
                        legacy_daily_rows.append(
                            (
                                prov,
                                qgroup,
                                model,
                                str(row["pt_date"]),
                                int(row["requests"] or 0),
                                int(row["tokens"] or 0),
                            )
                        )
                    conn.execute("DROP TABLE daily_usage")

                if self._table_exists(conn, "cooldowns"):
                    cols = self._table_columns(conn, "cooldowns")
                    has_provider = "provider" in cols
                    rows = conn.execute("SELECT * FROM cooldowns").fetchall()
                    for row in rows:
                        qgroup = str(row["quota_group"])
                        model = str(row["model"])
                        prov = str(row["provider"]) if has_provider else _infer_legacy_provider(qgroup, model)
                        until = float(row["cooldown_until"])
                        if until > now_ts:
                            legacy_cooldowns.append((prov, qgroup, model, until, str(row["reason"])))
                    conn.execute("DROP TABLE cooldowns")

            self._create_v2_tables_sync(conn)
            self._create_v3_tables_and_columns_sync(conn)
            self._create_v4_tables_and_columns_sync(conn)

            for prov, qgroup, model, pt_date, reqs, toks in legacy_daily_rows:
                conn.execute(
                    """
                    INSERT INTO daily_usage (provider, quota_group, model, pt_date, requests, tokens)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(provider, quota_group, model, pt_date)
                    DO UPDATE SET
                        requests = requests + excluded.requests,
                        tokens = tokens + excluded.tokens
                    """,
                    (prov, qgroup, model, pt_date, reqs, toks),
                )

            for prov, qgroup, model, until, reason in legacy_cooldowns:
                status_code = _parse_legacy_cooldown_status(reason)
                conn.execute(
                    """
                    INSERT INTO circuit_breakers (
                        provider, quota_group, model, state, consecutive_failures,
                        open_until, opened_at, last_failure_at, last_status_code,
                        reason, probe_lease_id, probe_expires_at, half_open_successes
                    )
                    VALUES (?, ?, ?, 'OPEN', 1, ?, ?, ?, ?, ?, NULL, NULL, 0)
                    ON CONFLICT(provider, quota_group, model)
                    DO UPDATE SET
                        state = 'OPEN',
                        open_until = MAX(open_until, excluded.open_until),
                        reason = excluded.reason
                    """,
                    (prov, qgroup, model, until, now_ts, now_ts, status_code, reason),
                )
                if reason.startswith("auth_"):
                    conn.execute(
                        """
                        INSERT INTO account_cooldowns (provider, quota_group, open_until, reason)
                        VALUES (?, ?, ?, ?)
                        ON CONFLICT(provider, quota_group)
                        DO UPDATE SET open_until = MAX(open_until, excluded.open_until), reason = excluded.reason
                        """,
                        (prov, qgroup, until, reason),
                    )

            conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        if conn.in_transaction:
            conn.execute("COMMIT")

    def close(self) -> None:
        """Flush pending token touches and close SQLite connections and executors."""
        if self._closed:
            return
        self._closed = True
        try:
            self._executor.submit(self._close_sync).result()
        finally:
            self._executor.shutdown(wait=True)
            if self._ro_executor is not None:
                try:
                    self._ro_executor.submit(self._close_ro_sync).result()
                finally:
                    self._ro_executor.shutdown(wait=True)

    def _close_sync(self) -> None:
        self._flush_pending_token_touches_tx_sync()
        self._conn.close()

    def _close_ro_sync(self) -> None:
        if self._ro_conn is not None:
            self._ro_conn.close()
            self._ro_conn = None

    def _get_ro_conn_sync(self) -> sqlite3.Connection:
        if self._ro_conn is None:
            ro_uri = sqlite_ro_uri(self._sqlite_path)
            conn = sqlite3.connect(ro_uri, uri=True, check_same_thread=True, autocommit=True)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA query_only = ON")
            conn.execute("PRAGMA busy_timeout = 5000")
            conn.execute("PRAGMA temp_store = MEMORY")
            self._ro_conn = conn
        return self._ro_conn

    def _read_tx_sync(self, conn: sqlite3.Connection, fn: Callable[[sqlite3.Connection], _T]) -> _T:
        conn.execute("BEGIN DEFERRED")
        try:
            return fn(conn)
        finally:
            if conn.in_transaction:
                conn.execute("ROLLBACK")

    async def _run_read(self, fn: Callable[[sqlite3.Connection], _T]) -> _T:
        loop = asyncio.get_running_loop()
        if self._ro_executor is None:
            return await loop.run_in_executor(
                self._executor,
                lambda: self._read_tx_sync(self._conn, fn),
            )
        return await loop.run_in_executor(
            self._ro_executor,
            lambda: self._read_tx_sync(self._get_ro_conn_sync(), fn),
        )

    def _tx_sync(self, fn: Callable[[], _T]) -> _T:
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            result = fn()
        except BaseException:
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK")
            raise
        if self._conn.in_transaction:
            self._conn.execute("COMMIT")
        return result

    async def _run_db(self, fn: Callable[[], tuple[_T, list[tuple[str, dict[str, Any]]]]]) -> _T:
        loop = asyncio.get_running_loop()
        result, pending_events = await loop.run_in_executor(self._executor, lambda: self._tx_sync(fn))
        self._emit_events(pending_events)
        return result

    def _emit_events(self, pending_events: list[tuple[str, dict[str, Any]]]) -> None:
        if self._event_bus is None or not pending_events:
            return
        for event_type, kwargs in pending_events:
            self._event_bus.publish(event_type, **kwargs)

    def _refresh_lease_watermark_sync(self, conn: sqlite3.Connection | None = None) -> None:
        target = conn or self._conn
        row = target.execute("SELECT MIN(expires_at) AS m FROM inflight_leases").fetchone()
        self._next_lease_expiry_ts = float(row["m"]) if row is not None and row["m"] is not None else float("inf")

    def _refresh_probe_watermark_sync(self, conn: sqlite3.Connection | None = None) -> None:
        target = conn or self._conn
        row = target.execute(
            """
            SELECT MIN(
                CASE
                    WHEN probe_lease_id IS NULL OR probe_expires_at IS NULL THEN 0.0
                    ELSE probe_expires_at
                END
            ) AS m
            FROM circuit_breakers
            WHERE state = 'HALF_OPEN'
            """
        ).fetchone()
        self._next_probe_expiry_ts = float(row["m"]) if row is not None and row["m"] is not None else float("inf")

    def _refresh_res_watermark_sync(self, conn: sqlite3.Connection | None = None) -> None:
        target = conn or self._conn
        row = target.execute("SELECT MIN(expires_at) AS m FROM client_token_reservations").fetchone()
        self._next_res_expiry_ts = float(row["m"]) if row is not None and row["m"] is not None else float("inf")

    def _refresh_tombstone_watermark_sync(self, conn: sqlite3.Connection | None = None) -> None:
        target = conn or self._conn
        row = target.execute("SELECT MIN(reaped_at) AS m FROM reaped_leases").fetchone()
        if row is not None and row["m"] is not None:
            retention = max(86400.0, self._lease_ttl_seconds * 10.0)
            self._next_tombstone_gc_ts = float(row["m"]) + retention
        else:
            self._next_tombstone_gc_ts = float("inf")

    def _refresh_reap_watermarks_sync(self, conn: sqlite3.Connection | None = None) -> None:
        self._refresh_lease_watermark_sync(conn)
        self._refresh_probe_watermark_sync(conn)
        self._refresh_res_watermark_sync(conn)
        self._refresh_tombstone_watermark_sync(conn)

    def _needs_reap(self, now_ts: float) -> bool:
        return (
            now_ts >= self._next_lease_expiry_ts
            or now_ts >= self._next_probe_expiry_ts
            or now_ts >= self._next_res_expiry_ts
            or now_ts >= self._next_tombstone_gc_ts
        )

    def _get_gcra_sync(self, provider: str, quota_group: str, model: str) -> tuple[float, float, float]:
        row = self._conn.execute(
            """
            SELECT rpm_tat, tpm_tat, last_used_at
            FROM gcra_state
            WHERE provider = ? AND quota_group = ? AND model = ?
            """,
            (provider, quota_group, model),
        ).fetchone()
        if row is None:
            return 0.0, 0.0, 0.0
        return float(row["rpm_tat"]), float(row["tpm_tat"]), float(row["last_used_at"])

    def _refund_gcra_sync(
        self,
        *,
        provider: str,
        quota_group: str,
        model: str,
        spec: ModelQuotaSpec,
        estimated_tokens: int,
        now_ts: float,
    ) -> None:
        row = self._conn.execute(
            """
            SELECT rpm_tat, tpm_tat, last_used_at
            FROM gcra_state
            WHERE provider = ? AND quota_group = ? AND model = ?
            """,
            (provider, quota_group, model),
        ).fetchone()
        if row is None:
            return
        rpm_inc = GCRA_PERIOD_SECONDS / max(1, spec.rpm)
        tpm_inc = max(0, estimated_tokens) * (GCRA_PERIOD_SECONDS / max(1, spec.tpm))
        new_rpm_tat = max(now_ts, float(row["rpm_tat"]) - rpm_inc)
        new_tpm_tat = max(now_ts, float(row["tpm_tat"]) - tpm_inc)
        self._conn.execute(
            """
            UPDATE gcra_state
            SET rpm_tat = ?, tpm_tat = ?, updated_at = ?
            WHERE provider = ? AND quota_group = ? AND model = ?
            """,
            (new_rpm_tat, new_tpm_tat, now_ts, provider, quota_group, model),
        )

    def _reap_expired_sync(
        self,
        now_ts: float,
        config: GatewayConfig,
        events: list[tuple[str, dict[str, Any]]],
    ) -> None:
        if not self._needs_reap(now_ts):
            return

        reaped_lease_count = 0
        lease_was_due = now_ts >= self._next_lease_expiry_ts
        probe_was_due = now_ts >= self._next_probe_expiry_ts
        tombstone_was_due = now_ts >= self._next_tombstone_gc_ts
        res_was_due = now_ts >= self._next_res_expiry_ts

        if lease_was_due:
            expired_rows = self._conn.execute(
                """
                SELECT lease_id, provider, quota_group, model, account_id, estimated_tokens
                FROM inflight_leases
                WHERE expires_at <= ?
                """,
                (now_ts,),
            ).fetchall()

            for row in expired_rows:
                lease_id = str(row["lease_id"])
                provider = str(row["provider"])
                quota_group = str(row["quota_group"])
                model = str(row["model"])
                account_id = str(row["account_id"])
                est_tokens = int(row["estimated_tokens"])

                deleted = self._conn.execute(
                    "DELETE FROM inflight_leases WHERE lease_id = ?",
                    (lease_id,),
                ).rowcount
                if deleted == 0:
                    continue

                reaped_lease_count += 1
                self._conn.execute(
                    """
                    INSERT INTO reaped_leases (lease_id, reaped_at)
                    VALUES (?, ?)
                    ON CONFLICT(lease_id) DO UPDATE SET reaped_at = excluded.reaped_at
                    """,
                    (lease_id, now_ts),
                )

                spec = config.spec_for(provider, model)
                self._refund_gcra_sync(
                    provider=provider,
                    quota_group=quota_group,
                    model=model,
                    spec=spec,
                    estimated_tokens=est_tokens,
                    now_ts=now_ts,
                )
                events.append(
                    (
                        "lease_expired_reaped",
                        {
                            "provider": provider,
                            "account_id": account_id,
                            "quota_group": quota_group,
                            "resolved_model": model,
                            "reason": "lease_ttl_expired",
                        },
                    )
                )
            self._refresh_lease_watermark_sync(self._conn)

        if probe_was_due or reaped_lease_count > 0:
            stale_probes = self._conn.execute(
                """
                SELECT cb.provider, cb.quota_group, cb.model, cb.probe_lease_id
                FROM circuit_breakers AS cb
                WHERE cb.state = 'HALF_OPEN'
                  AND (
                      cb.probe_lease_id IS NULL
                      OR (cb.probe_expires_at IS NOT NULL AND cb.probe_expires_at <= ?)
                      OR NOT EXISTS (
                          SELECT 1 FROM inflight_leases AS il WHERE il.lease_id = cb.probe_lease_id
                      )
                  )
                """,
                (now_ts,),
            ).fetchall()

            for probe in stale_probes:
                prov = str(probe["provider"])
                qgroup = str(probe["quota_group"])
                model = str(probe["model"])
                self._conn.execute(
                    """
                    UPDATE circuit_breakers
                    SET state = 'OPEN',
                        open_until = ?,
                        probe_lease_id = NULL,
                        probe_expires_at = NULL
                    WHERE provider = ? AND quota_group = ? AND model = ? AND state = 'HALF_OPEN'
                    """,
                    (now_ts, prov, qgroup, model),
                )
                events.append(
                    (
                        "circuit_opened",
                        {
                            "provider": prov,
                            "quota_group": qgroup,
                            "resolved_model": model,
                            "circuit_state": "OPEN",
                            "reason": "stale_half_open_probe_reaped",
                        },
                    )
                )
            self._refresh_probe_watermark_sync(self._conn)

        if tombstone_was_due:
            tombstone_cutoff = now_ts - max(86400.0, self._lease_ttl_seconds * 10.0)
            self._conn.execute(
                "DELETE FROM reaped_leases WHERE reaped_at <= ?",
                (tombstone_cutoff,),
            )
            self._refresh_tombstone_watermark_sync(self._conn)
        elif reaped_lease_count > 0:
            self._refresh_tombstone_watermark_sync(self._conn)

        if res_was_due:
            self._reap_client_token_reservations_sync(now_ts)

    def _reap_client_token_reservations_sync(self, now_ts: float) -> None:
        if now_ts < self._next_res_expiry_ts:
            return
        expired = self._conn.execute(
            """
            SELECT reservation_id, token_id, estimated_tokens
            FROM client_token_reservations
            WHERE expires_at <= ?
            """,
            (now_ts,),
        ).fetchall()
        if not expired:
            self._refresh_res_watermark_sync(self._conn)
            return
        reclaimed_by_token: dict[str, int] = defaultdict(int)
        for row in expired:
            res_id = str(row["reservation_id"])
            tok_id = str(row["token_id"])
            est = max(0, int(row["estimated_tokens"] or 0))
            deleted = self._conn.execute(
                "DELETE FROM client_token_reservations WHERE reservation_id = ?",
                (res_id,),
            ).rowcount
            if deleted > 0 and est > 0:
                reclaimed_by_token[tok_id] += est
        for tok_id, reclaimed in reclaimed_by_token.items():
            self._conn.execute(
                """
                UPDATE api_tokens
                SET tokens_reserved_total = MAX(0, tokens_reserved_total - ?)
                WHERE token_id = ?
                """,
                (reclaimed, tok_id),
            )
        self._refresh_res_watermark_sync(self._conn)

    def _release_client_token_reservation_sync(
        self,
        *,
        token_id: str,
        reservation_id: str | None,
    ) -> None:
        if not reservation_id:
            return
        res_row = self._conn.execute(
            "SELECT token_id, estimated_tokens FROM client_token_reservations WHERE reservation_id = ?",
            (reservation_id,),
        ).fetchone()
        if res_row is None or str(res_row["token_id"]) != token_id:
            return
        deleted = self._conn.execute(
            "DELETE FROM client_token_reservations WHERE reservation_id = ?",
            (reservation_id,),
        ).rowcount
        if deleted <= 0:
            return
        est = max(0, int(res_row["estimated_tokens"] or 0))
        if est > 0:
            self._conn.execute(
                """
                UPDATE api_tokens
                SET tokens_reserved_total = MAX(0, tokens_reserved_total - ?)
                WHERE token_id = ?
                """,
                (est, token_id),
            )
        self._refresh_res_watermark_sync(self._conn)

    def _get_daily_usage_sync(
        self,
        provider: str,
        quota_group: str,
        model: str,
        pt_date: str,
    ) -> tuple[int, int]:
        row = self._conn.execute(
            """
            SELECT requests, tokens
            FROM daily_usage
            WHERE provider = ? AND quota_group = ? AND model = ? AND pt_date = ?
            """,
            (provider, quota_group, model, pt_date),
        ).fetchone()
        if row is None:
            return 0, 0
        return int(row["requests"]), int(row["tokens"])

    def _get_inflight_count_sync(self, provider: str, quota_group: str, model: str) -> int:
        row = self._conn.execute(
            """
            SELECT COUNT(*) AS cnt
            FROM inflight_leases
            WHERE provider = ? AND quota_group = ? AND model = ?
            """,
            (provider, quota_group, model),
        ).fetchone()
        return int(row["cnt"]) if row is not None else 0

    def _get_account_cooldown_sync(
        self,
        provider: str,
        quota_group: str,
        now_ts: float,
    ) -> tuple[float, str] | None:
        row = self._conn.execute(
            """
            SELECT open_until, reason
            FROM account_cooldowns
            WHERE provider = ? AND quota_group = ?
            """,
            (provider, quota_group),
        ).fetchone()
        if row is None:
            return None
        until = float(row["open_until"])
        if until <= now_ts:
            return None
        return until, str(row["reason"])

    def _get_circuit_breaker_sync(
        self,
        provider: str,
        quota_group: str,
        model: str,
    ) -> dict[str, Any]:
        row = self._conn.execute(
            """
            SELECT state, consecutive_failures, open_until, reason, probe_lease_id, probe_expires_at
            FROM circuit_breakers
            WHERE provider = ? AND quota_group = ? AND model = ?
            """,
            (provider, quota_group, model),
        ).fetchone()
        if row is None:
            return {
                "state": "CLOSED",
                "consecutive_failures": 0,
                "open_until": 0.0,
                "reason": "",
                "probe_lease_id": None,
                "probe_expires_at": None,
            }
        return {
            "state": str(row["state"]),
            "consecutive_failures": int(row["consecutive_failures"]),
            "open_until": float(row["open_until"]),
            "reason": str(row["reason"]),
            "probe_lease_id": row["probe_lease_id"],
            "probe_expires_at": float(row["probe_expires_at"]) if row["probe_expires_at"] is not None else None,
        }

    def _check_gcra_allowance(
        self,
        *,
        rpm_tat: float,
        tpm_tat: float,
        spec: ModelQuotaSpec,
        estimated_tokens: int,
        now_ts: float,
    ) -> tuple[bool, float, float, float]:
        rpm_inc = GCRA_PERIOD_SECONDS / max(1, spec.rpm)
        new_rpm_tat = max(rpm_tat, now_ts) + rpm_inc
        if new_rpm_tat > now_ts + GCRA_BURST_TOLERANCE_SECONDS + GCRA_EPSILON_SECONDS:
            return False, rpm_tat, tpm_tat, 1.0

        safe_tokens = max(0, estimated_tokens)
        tpm_inc = safe_tokens * (GCRA_PERIOD_SECONDS / max(1, spec.tpm))
        cold_tpm_bucket = tpm_tat <= now_ts + GCRA_EPSILON_SECONDS
        cold_tpm_cap = max(spec.tpm, min(spec.context_window, spec.tpm * 4))
        new_tpm_tat = max(tpm_tat, now_ts) + tpm_inc
        if cold_tpm_bucket:
            if safe_tokens > cold_tpm_cap:
                return False, rpm_tat, tpm_tat, 1.0
        elif new_tpm_tat > now_ts + GCRA_BURST_TOLERANCE_SECONDS + GCRA_EPSILON_SECONDS:
            return False, rpm_tat, tpm_tat, 1.0

        rpm_debt = max(0.0, rpm_tat - now_ts)
        rpm_ratio = min(1.0, rpm_debt / GCRA_BURST_TOLERANCE_SECONDS)
        return True, new_rpm_tat, new_tpm_tat, rpm_ratio

    def _compute_cold_ttft_baseline_ms(self) -> float:
        """Compute baseline cold-slot TTFT penalty using median observed warm TTFT (>=200ms)."""
        warm_values = [v for v in self._ttft_ewma_ms.values() if v > 0]
        if not warm_values:
            return 0.0
        median_warm = sorted(warm_values)[len(warm_values) // 2]
        return max(200.0, median_warm)

    def _score_bucket_from_state(
        self,
        *,
        provider: str,
        quota_group: str,
        model: str,
        spec: ModelQuotaSpec,
        estimated_tokens: int,
        now_ts: float,
        acct_cooldown: tuple[float, str] | None,
        cb: dict[str, Any],
        daily_reqs: int,
        in_flight: int,
        gcra: tuple[float, float, float],
        cold_baseline_ms: float | None = None,
    ) -> tuple[bool, bool, int, float, float, float, float, float, float]:
        if spec.rpm <= 0 or spec.tpm <= 0 or spec.rpd <= 0:
            return False, False, 0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0

        if acct_cooldown is not None and acct_cooldown[0] > now_ts:
            return False, False, 0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0

        cb_state = cb["state"]
        is_probe = False
        if cb_state == "HALF_OPEN":
            return False, False, 0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0
        if cb_state == "OPEN":
            if cb["open_until"] > now_ts:
                return False, False, 0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0
            is_probe = True

        if (daily_reqs + in_flight) >= spec.rpd:
            return False, False, 0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0

        rpm_tat, tpm_tat, last_used = gcra
        gcra_ok, new_rpm_tat, new_tpm_tat, rpm_ratio = self._check_gcra_allowance(
            rpm_tat=rpm_tat,
            tpm_tat=tpm_tat,
            spec=spec,
            estimated_tokens=estimated_tokens,
            now_ts=now_ts,
        )
        if not gcra_ok:
            return False, False, 0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0

        rpd_ratio = (daily_reqs + in_flight) / max(1, spec.rpd)
        ewma_ms = self._ttft_ewma_ms.get((provider, quota_group, model))
        if ewma_ms is not None and ewma_ms > 0:
            ttft_penalty = min(1.0, ewma_ms / 10000.0)
        else:
            effective_cold = (
                cold_baseline_ms
                if cold_baseline_ms is not None
                else self._compute_cold_ttft_baseline_ms()
            )
            ttft_penalty = min(1.0, effective_cold / 10000.0) if effective_cold > 0 else 0.0
        return (
            True,
            is_probe,
            in_flight,
            round(rpm_ratio, 4),
            round(rpd_ratio, 4),
            round(ttft_penalty, 4),
            last_used,
            new_rpm_tat,
            new_tpm_tat,
        )

    def _batch_get_account_cooldowns_sync(
        self,
        provider: str,
        quota_groups: list[str],
        now_ts: float,
    ) -> dict[str, tuple[float, str]]:
        result: dict[str, tuple[float, str]] = {}
        for idx in range(0, len(quota_groups), _SQLITE_IN_BATCH_SIZE):
            chunk = quota_groups[idx : idx + _SQLITE_IN_BATCH_SIZE]
            placeholders = ", ".join("?" for _ in chunk)
            rows = self._conn.execute(
                f"""
                SELECT quota_group, open_until, reason
                FROM account_cooldowns
                WHERE provider = ? AND quota_group IN ({placeholders})
                """,
                (provider, *chunk),
            ).fetchall()
            for row in rows:
                until = float(row["open_until"])
                if until > now_ts:
                    result[str(row["quota_group"])] = (until, str(row["reason"]))
        return result

    def _batch_prefetch_target_state_sync(
        self,
        *,
        provider: str,
        model: str,
        quota_groups: list[str],
        pt_date: str,
    ) -> tuple[
        dict[str, dict[str, Any]],
        dict[str, int],
        dict[str, int],
        dict[str, tuple[float, float, float]],
    ]:
        cb_map: dict[str, dict[str, Any]] = {}
        daily_map: dict[str, int] = {}
        inflight_map: dict[str, int] = {}
        gcra_map: dict[str, tuple[float, float, float]] = {}

        for idx in range(0, len(quota_groups), _SQLITE_IN_BATCH_SIZE):
            chunk = quota_groups[idx : idx + _SQLITE_IN_BATCH_SIZE]
            placeholders = ", ".join("?" for _ in chunk)

            for row in self._conn.execute(
                f"""
                SELECT quota_group, state, consecutive_failures, open_until, reason, probe_lease_id, probe_expires_at
                FROM circuit_breakers
                WHERE provider = ? AND model = ? AND quota_group IN ({placeholders})
                """,
                (provider, model, *chunk),
            ).fetchall():
                cb_map[str(row["quota_group"])] = {
                    "state": str(row["state"]),
                    "consecutive_failures": int(row["consecutive_failures"]),
                    "open_until": float(row["open_until"]),
                    "reason": str(row["reason"]),
                    "probe_lease_id": row["probe_lease_id"],
                    "probe_expires_at": float(row["probe_expires_at"]) if row["probe_expires_at"] is not None else None,
                }

            for row in self._conn.execute(
                f"""
                SELECT quota_group, requests
                FROM daily_usage
                WHERE provider = ? AND model = ? AND pt_date = ? AND quota_group IN ({placeholders})
                """,
                (provider, model, pt_date, *chunk),
            ).fetchall():
                daily_map[str(row["quota_group"])] = int(row["requests"])

            for row in self._conn.execute(
                f"""
                SELECT quota_group, COUNT(*) AS cnt
                FROM inflight_leases
                WHERE provider = ? AND model = ? AND quota_group IN ({placeholders})
                GROUP BY quota_group
                """,
                (provider, model, *chunk),
            ).fetchall():
                inflight_map[str(row["quota_group"])] = int(row["cnt"])

            for row in self._conn.execute(
                f"""
                SELECT quota_group, rpm_tat, tpm_tat, last_used_at
                FROM gcra_state
                WHERE provider = ? AND model = ? AND quota_group IN ({placeholders})
                """,
                (provider, model, *chunk),
            ).fetchall():
                gcra_map[str(row["quota_group"])] = (
                    float(row["rpm_tat"]),
                    float(row["tpm_tat"]),
                    float(row["last_used_at"]),
                )

        return cb_map, daily_map, inflight_map, gcra_map

    def _score_candidate_sync(
        self,
        *,
        account: AccountSlot,
        model: str,
        spec: ModelQuotaSpec,
        estimated_tokens: int,
        now_ts: float,
        pt_date: str,
    ) -> tuple[bool, bool, tuple[float, ...], float, float]:
        if not account.enabled or spec.rpm <= 0 or spec.tpm <= 0 or spec.rpd <= 0:
            return False, False, (), 0.0, 0.0

        acct_cd = self._get_account_cooldown_sync(account.provider, account.quota_group, now_ts)
        cb = self._get_circuit_breaker_sync(account.provider, account.quota_group, model)
        daily_reqs, _ = self._get_daily_usage_sync(account.provider, account.quota_group, model, pt_date)
        in_flight = self._get_inflight_count_sync(account.provider, account.quota_group, model)
        gcra = self._get_gcra_sync(account.provider, account.quota_group, model)

        ok, is_probe, inflight_val, rpm_r, rpd_r, ttft_p, last_used, new_rpm_tat, new_tpm_tat = (
            self._score_bucket_from_state(
                provider=account.provider,
                quota_group=account.quota_group,
                model=model,
                spec=spec,
                estimated_tokens=estimated_tokens,
                now_ts=now_ts,
                acct_cooldown=acct_cd,
                cb=cb,
                daily_reqs=daily_reqs,
                in_flight=in_flight,
                gcra=gcra,
            )
        )
        if not ok:
            return False, False, (), 0.0, 0.0
        score = (
            1.0 if is_probe else 0.0,
            float(inflight_val),
            rpm_r,
            rpd_r,
            float(account.priority),
            ttft_p,
            last_used,
        )
        return True, is_probe, score, new_rpm_tat, new_tpm_tat

    async def acquire_next_lease(
        self,
        *,
        targets: list[tuple[str, str]],
        config: GatewayConfig,
        estimated_tokens: int,
        excluded_pairs: set[tuple[str, str]] | None = None,
        lease_ttl_seconds: float | None = None,
    ) -> CandidateLease | None:
        """Select and atomically persist the highest-headroom eligible (account, model) lease."""
        excluded = excluded_pairs or set()
        effective_ttl = max(0.01, float(lease_ttl_seconds)) if lease_ttl_seconds is not None else self._lease_ttl_seconds

        def _op() -> tuple[CandidateLease | None, list[tuple[str, dict[str, Any]]]]:
            now_ts = time.time()
            pt_date = _pacific_date_str(now_ts)
            events: list[tuple[str, dict[str, Any]]] = []
            self._reap_expired_sync(now_ts, config, events)

            accounts_by_provider: dict[str, list[AccountSlot]] = defaultdict(list)
            for acc in config.accounts:
                if acc.enabled:
                    accounts_by_provider[acc.provider].append(acc)

            acct_cooldowns_by_provider: dict[str, dict[str, tuple[float, str]]] = {}
            default_cb: dict[str, Any] = {
                "state": "CLOSED",
                "consecutive_failures": 0,
                "open_until": 0.0,
                "reason": "",
                "probe_lease_id": None,
                "probe_expires_at": None,
            }

            cold_baseline_ms = self._compute_cold_ttft_baseline_ms()
            all_candidates: list[tuple[tuple[float, ...], AccountSlot, bool, float, float, str, str, Any]] = []

            for provider, model in targets:
                spec = config.spec_for(provider, model)
                if spec.rpm <= 0 or spec.tpm <= 0 or spec.rpd <= 0:
                    continue

                provider_accounts = accounts_by_provider.get(provider)
                if not provider_accounts:
                    continue

                eligible_accounts = [
                    acc for acc in provider_accounts if (acc.id, model) not in excluded
                ]
                if not eligible_accounts:
                    continue

                if provider not in acct_cooldowns_by_provider:
                    all_provider_groups = list(dict.fromkeys(acc.quota_group for acc in provider_accounts))
                    acct_cooldowns_by_provider[provider] = self._batch_get_account_cooldowns_sync(
                        provider, all_provider_groups, now_ts
                    )
                acct_cd_map = acct_cooldowns_by_provider[provider]

                quota_groups = list(dict.fromkeys(acc.quota_group for acc in eligible_accounts))
                cb_map, daily_map, inflight_map, gcra_map = self._batch_prefetch_target_state_sync(
                    provider=provider,
                    model=model,
                    quota_groups=quota_groups,
                    pt_date=pt_date,
                )

                bucket_scores: dict[str, tuple[bool, bool, int, float, float, float, float, float, float]] = {}
                for qgroup in quota_groups:
                    bucket_scores[qgroup] = self._score_bucket_from_state(
                        provider=provider,
                        quota_group=qgroup,
                        model=model,
                        spec=spec,
                        estimated_tokens=estimated_tokens,
                        now_ts=now_ts,
                        acct_cooldown=acct_cd_map.get(qgroup),
                        cb=cb_map.get(qgroup, default_cb),
                        daily_reqs=daily_map.get(qgroup, 0),
                        in_flight=inflight_map.get(qgroup, 0),
                        gcra=gcra_map.get(qgroup, (0.0, 0.0, 0.0)),
                        cold_baseline_ms=cold_baseline_ms,
                    )

                for account in eligible_accounts:
                    ok, is_probe, inflight_val, rpm_r, rpd_r, ttft_p, last_used, new_rpm_tat, new_tpm_tat = (
                        bucket_scores[account.quota_group]
                    )
                    if ok:
                        score = (
                            1.0 if is_probe else 0.0,
                            float(inflight_val),
                            rpm_r,
                            rpd_r,
                            float(account.priority),
                            ttft_p,
                            last_used,
                        )
                        all_candidates.append((score, account, is_probe, new_rpm_tat, new_tpm_tat, provider, model, spec))

            if not all_candidates:
                return None, events

            all_candidates.sort(key=lambda item: item[0])
            for _, best_account, is_probe, new_rpm_tat, new_tpm_tat, provider, model, spec in all_candidates:
                lease_id = uuid.uuid4().hex
                expires_at = now_ts + effective_ttl
                if is_probe:
                    claimed = self._conn.execute(
                        """
                        UPDATE circuit_breakers
                        SET state = 'HALF_OPEN',
                            probe_lease_id = ?,
                            probe_expires_at = ?
                        WHERE provider = ? AND quota_group = ? AND model = ?
                          AND state = 'OPEN' AND open_until <= ?
                        """,
                        (lease_id, expires_at, provider, best_account.quota_group, model, now_ts),
                    ).rowcount
                    if claimed != 1:
                        continue
                    self._next_probe_expiry_ts = min(self._next_probe_expiry_ts, expires_at)
                    events.append(
                        (
                            "circuit_half_open",
                            {
                                "provider": provider,
                                "account_id": best_account.id,
                                "quota_group": best_account.quota_group,
                                "resolved_model": model,
                                "circuit_state": "HALF_OPEN",
                                "reason": "probe_claimed",
                            },
                        )
                    )

                self._conn.execute(
                    """
                    INSERT INTO gcra_state (provider, quota_group, model, rpm_tat, tpm_tat, last_used_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(provider, quota_group, model)
                    DO UPDATE SET
                        rpm_tat = excluded.rpm_tat,
                        tpm_tat = excluded.tpm_tat,
                        last_used_at = excluded.last_used_at,
                        updated_at = excluded.updated_at
                    """,
                    (provider, best_account.quota_group, model, new_rpm_tat, new_tpm_tat, now_ts, now_ts),
                )
                self._conn.execute(
                    """
                    INSERT INTO inflight_leases (
                        lease_id, provider, quota_group, model, account_id,
                        worker_id, pid, estimated_tokens, acquired_at, heartbeat_at, expires_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        lease_id,
                        provider,
                        best_account.quota_group,
                        model,
                        best_account.id,
                        self._worker_id,
                        self._pid,
                        max(0, int(estimated_tokens)),
                        now_ts,
                        now_ts,
                        expires_at,
                    ),
                )
                self._next_lease_expiry_ts = min(self._next_lease_expiry_ts, expires_at)
                events.append(
                    (
                        "lease_acquired",
                        {
                            "provider": provider,
                            "account_id": best_account.id,
                            "quota_group": best_account.quota_group,
                            "resolved_model": model,
                            "circuit_state": "HALF_OPEN" if is_probe else "CLOSED",
                        },
                    )
                )
                return (
                    CandidateLease(
                        account=best_account,
                        model=model,
                        spec=spec,
                        estimated_tokens=estimated_tokens,
                        lease_id=lease_id,
                        acquired_at=now_ts,
                        expires_at=expires_at,
                        is_probe=is_probe,
                    ),
                    events,
                )

            return None, events

        return await self._run_db(_op)

    async def heartbeat_lease(
        self,
        lease: CandidateLease,
        *,
        lease_ttl_seconds: float | None = None,
        reservation_id: str | None = None,
    ) -> bool:
        """Extend an active lease's TTL, probe expiration, and optional client token reservation."""
        effective_ttl = max(0.01, float(lease_ttl_seconds)) if lease_ttl_seconds is not None else self._lease_ttl_seconds

        def _op() -> tuple[bool, list[tuple[str, dict[str, Any]]]]:
            now_ts = time.time()
            expires_at = now_ts + effective_ttl
            updated = self._conn.execute(
                """
                UPDATE inflight_leases
                SET heartbeat_at = ?, expires_at = ?
                WHERE lease_id = ?
                """,
                (now_ts, expires_at, lease.lease_id),
            ).rowcount
            if updated > 0:
                lease.expires_at = expires_at
                self._refresh_lease_watermark_sync(self._conn)
                probe_updated = self._conn.execute(
                    """
                    UPDATE circuit_breakers
                    SET probe_expires_at = ?
                    WHERE provider = ? AND quota_group = ? AND model = ?
                      AND state = 'HALF_OPEN' AND probe_lease_id = ?
                    """,
                    (
                        expires_at,
                        lease.account.provider,
                        lease.account.quota_group,
                        lease.model,
                        lease.lease_id,
                    ),
                ).rowcount
                if probe_updated > 0:
                    self._refresh_probe_watermark_sync(self._conn)
                if reservation_id:
                    res_updated = self._conn.execute(
                        """
                        UPDATE client_token_reservations
                        SET expires_at = ?
                        WHERE reservation_id = ?
                        """,
                        (expires_at, reservation_id),
                    ).rowcount
                    if res_updated > 0:
                        self._refresh_res_watermark_sync(self._conn)
            return updated > 0, []

        return await self._run_db(_op)

    async def commit_success(
        self,
        lease: CandidateLease,
        actual_tokens: int | None = None,
        *,
        ttft_ms: float | None = None,
    ) -> None:
        """Idempotently release lease, reconcile TPM TAT, update RPD, and close circuit breaker."""
        tokens = lease.estimated_tokens if actual_tokens is None or actual_tokens <= 0 else int(actual_tokens)

        def _op() -> tuple[None, list[tuple[str, dict[str, Any]]]]:
            now_ts = time.time()
            pt_date = _pacific_date_str(now_ts)
            events: list[tuple[str, dict[str, Any]]] = []

            deleted = self._conn.execute(
                "DELETE FROM inflight_leases WHERE lease_id = ?",
                (lease.lease_id,),
            ).rowcount
            was_reaped = False
            if deleted == 0:
                reaped_deleted = self._conn.execute(
                    "DELETE FROM reaped_leases WHERE lease_id = ?",
                    (lease.lease_id,),
                ).rowcount
                if reaped_deleted == 0:
                    return None, events
                was_reaped = True
                self._refresh_tombstone_watermark_sync(self._conn)
            elif lease.expires_at <= self._next_lease_expiry_ts + 1e-6:
                self._refresh_lease_watermark_sync(self._conn)

            provider = lease.account.provider
            qgroup = lease.account.quota_group
            model = lease.model

            if was_reaped:
                if tokens > 0:
                    charge_tat = tokens * (GCRA_PERIOD_SECONDS / max(1, lease.spec.tpm))
                    row = self._conn.execute(
                        """
                        SELECT tpm_tat
                        FROM gcra_state
                        WHERE provider = ? AND quota_group = ? AND model = ?
                        """,
                        (provider, qgroup, model),
                    ).fetchone()
                    if row is not None:
                        new_tpm_tat = max(now_ts, float(row["tpm_tat"])) + charge_tat
                        self._conn.execute(
                            """
                            UPDATE gcra_state
                            SET tpm_tat = ?, updated_at = ?
                            WHERE provider = ? AND quota_group = ? AND model = ?
                            """,
                            (new_tpm_tat, now_ts, provider, qgroup, model),
                        )
                    else:
                        self._conn.execute(
                            """
                            INSERT INTO gcra_state (
                                provider, quota_group, model, rpm_tat, tpm_tat, last_used_at, updated_at
                            )
                            VALUES (?, ?, ?, ?, ?, ?, ?)
                            """,
                            (provider, qgroup, model, now_ts, now_ts + charge_tat, now_ts, now_ts),
                        )
            else:
                delta_tokens = tokens - lease.estimated_tokens
                if delta_tokens != 0:
                    row = self._conn.execute(
                        """
                        SELECT tpm_tat
                        FROM gcra_state
                        WHERE provider = ? AND quota_group = ? AND model = ?
                        """,
                        (provider, qgroup, model),
                    ).fetchone()
                    if row is not None:
                        delta_tat = delta_tokens * (GCRA_PERIOD_SECONDS / max(1, lease.spec.tpm))
                        new_tpm_tat = max(now_ts, float(row["tpm_tat"]) + delta_tat)
                        self._conn.execute(
                            """
                            UPDATE gcra_state
                            SET tpm_tat = ?, updated_at = ?
                            WHERE provider = ? AND quota_group = ? AND model = ?
                            """,
                            (new_tpm_tat, now_ts, provider, qgroup, model),
                        )

            self._conn.execute(
                """
                INSERT INTO daily_usage (provider, quota_group, model, pt_date, requests, tokens)
                VALUES (?, ?, ?, ?, 1, ?)
                ON CONFLICT(provider, quota_group, model, pt_date)
                DO UPDATE SET
                    requests = requests + 1,
                    tokens = tokens + excluded.tokens
                """,
                (provider, qgroup, model, pt_date, tokens),
            )

            cb_row = self._conn.execute(
                """
                SELECT state, consecutive_failures, half_open_successes
                FROM circuit_breakers
                WHERE provider = ? AND quota_group = ? AND model = ?
                """,
                (provider, qgroup, model),
            ).fetchone()
            if cb_row is not None:
                prev_state = str(cb_row["state"])
                half_open_succ = int(cb_row["half_open_successes"]) + (1 if prev_state == "HALF_OPEN" else 0)
                self._conn.execute(
                    """
                    UPDATE circuit_breakers
                    SET state = 'CLOSED',
                        consecutive_failures = 0,
                        open_until = 0.0,
                        reason = '',
                        probe_lease_id = NULL,
                        probe_expires_at = NULL,
                        half_open_successes = ?
                    WHERE provider = ? AND quota_group = ? AND model = ?
                    """,
                    (half_open_succ, provider, qgroup, model),
                )
                if prev_state == "HALF_OPEN":
                    self._refresh_probe_watermark_sync(self._conn)
                if prev_state != "CLOSED":
                    events.append(
                        (
                            "circuit_closed",
                            {
                                "provider": provider,
                                "account_id": lease.account.id,
                                "quota_group": qgroup,
                                "resolved_model": model,
                                "circuit_state": "CLOSED",
                                "reason": "probe_succeeded" if prev_state == "HALF_OPEN" else "recovered",
                            },
                        )
                    )

            if ttft_ms is not None and math.isfinite(ttft_ms) and ttft_ms >= 0:
                key = (provider, qgroup, model)
                prev = self._ttft_ewma_ms.get(key)
                if prev is None:
                    self._ttft_ewma_ms[key] = float(ttft_ms)
                else:
                    alpha = 0.5 if float(ttft_ms) >= prev else 0.2
                    self._ttft_ewma_ms[key] = alpha * float(ttft_ms) + (1.0 - alpha) * prev

            events.append(
                (
                    "lease_committed",
                    {
                        "provider": provider,
                        "account_id": lease.account.id,
                        "quota_group": qgroup,
                        "resolved_model": model,
                        "total_tokens": tokens,
                        "ttft_ms": ttft_ms,
                        "circuit_state": "CLOSED",
                    },
                )
            )
            return None, events

        await self._run_db(_op)

    def _compute_failure_cooldown(
        self,
        *,
        provider: str,
        status_code: int,
        error_text: str,
        retry_after_seconds: float | str | None,
        account_wide: bool,
        consecutive_failures: int,
        now_ts: float,
    ) -> tuple[float, str, bool]:
        lower = error_text.lower()
        parsed_ra = parse_retry_after(retry_after_seconds, now_ts=now_ts)
        has_valid_ra = parsed_ra is not None and math.isfinite(parsed_ra) and parsed_ra > 0

        if status_code in (401, 403):
            return AUTH_COOLDOWN_SECONDS, f"auth_{status_code}", True

        if status_code == 429:
            is_gemini_daily = provider == "gemini" and (
                "perday" in lower
                or "daily" in lower
                or "rpd" in lower
                or ("quota" in lower and "limit: 0" in lower)
            )
            if is_gemini_daily:
                return _seconds_until_pacific_midnight(now_ts), "rpd_or_zero_quota", account_wide
            if has_valid_ra and parsed_ra is not None:
                if provider == "gemini":
                    duration = min(max(parsed_ra, MIN_RETRY_AFTER_SECONDS), _seconds_until_pacific_midnight(now_ts))
                else:
                    duration = min(max(parsed_ra, MIN_RETRY_AFTER_SECONDS), MAX_NON_GEMINI_RETRY_AFTER_SECONDS)
                return duration, "rate_limit_retry_after", account_wide
            duration = _full_jitter_backoff_seconds(
                consecutive_failures=consecutive_failures,
                base_seconds=15.0,
                cap_seconds=300.0,
                floor_seconds=MIN_RETRY_AFTER_SECONDS,
            )
            return duration, "rate_limit_429", account_wide

        if status_code >= 500 or status_code == 0:
            if status_code in (503, 529) and has_valid_ra and parsed_ra is not None:
                if provider == "gemini":
                    duration = min(max(parsed_ra, MIN_RETRY_AFTER_SECONDS), _seconds_until_pacific_midnight(now_ts))
                else:
                    duration = min(max(parsed_ra, MIN_RETRY_AFTER_SECONDS), MAX_NON_GEMINI_RETRY_AFTER_SECONDS)
                return duration, f"upstream_{status_code}_retry_after", account_wide
            duration = _full_jitter_backoff_seconds(
                consecutive_failures=consecutive_failures,
                base_seconds=5.0,
                cap_seconds=120.0,
                floor_seconds=2.0,
            )
            return duration, f"upstream_{status_code}", account_wide

        if account_wide:
            if has_valid_ra and parsed_ra is not None:
                duration = min(max(parsed_ra, MIN_RETRY_AFTER_SECONDS), MAX_NON_GEMINI_RETRY_AFTER_SECONDS)
            else:
                duration = AUTH_COOLDOWN_SECONDS
            return duration, f"account_{status_code}", True

        return 0.0, "", False

    async def mark_failure(
        self,
        lease: CandidateLease,
        *,
        status_code: int,
        error_text: str = "",
        retry_after_seconds: float | str | None = None,
        account_wide: bool = False,
    ) -> float:
        """Idempotently release lease, refund GCRA TAT, and transition circuit breaker / account cooldown."""

        def _op() -> tuple[float, list[tuple[str, dict[str, Any]]]]:
            now_ts = time.time()
            events: list[tuple[str, dict[str, Any]]] = []
            deleted = self._conn.execute(
                "DELETE FROM inflight_leases WHERE lease_id = ?",
                (lease.lease_id,),
            ).rowcount
            was_reaped = False
            if deleted == 0:
                reaped_deleted = self._conn.execute(
                    "DELETE FROM reaped_leases WHERE lease_id = ?",
                    (lease.lease_id,),
                ).rowcount
                if reaped_deleted == 0:
                    return 0.0, events
                was_reaped = True
                self._refresh_tombstone_watermark_sync(self._conn)
            elif lease.expires_at <= self._next_lease_expiry_ts + 1e-6:
                self._refresh_lease_watermark_sync(self._conn)

            provider = lease.account.provider
            qgroup = lease.account.quota_group
            model = lease.model

            if not was_reaped:
                self._refund_gcra_sync(
                    provider=provider,
                    quota_group=qgroup,
                    model=model,
                    spec=lease.spec,
                    estimated_tokens=lease.estimated_tokens,
                    now_ts=now_ts,
                )

            existing_cb = self._conn.execute(
                """
                SELECT state, consecutive_failures, opened_at
                FROM circuit_breakers
                WHERE provider = ? AND quota_group = ? AND model = ?
                """,
                (provider, qgroup, model),
            ).fetchone()
            prev_failures = int(existing_cb["consecutive_failures"]) if existing_cb is not None else 0
            new_failures = prev_failures + 1

            duration, reason, effective_account_wide = self._compute_failure_cooldown(
                provider=provider,
                status_code=status_code,
                error_text=error_text,
                retry_after_seconds=retry_after_seconds,
                account_wide=account_wide,
                consecutive_failures=new_failures,
                now_ts=now_ts,
            )

            if duration <= 0.0:
                if existing_cb is not None and str(existing_cb["state"]) == "HALF_OPEN":
                    self._conn.execute(
                        """
                        UPDATE circuit_breakers
                        SET state = 'OPEN', open_until = ?, probe_lease_id = NULL, probe_expires_at = NULL
                        WHERE provider = ? AND quota_group = ? AND model = ?
                          AND probe_lease_id = ?
                        """,
                        (now_ts, provider, qgroup, model, lease.lease_id),
                    )
                    self._refresh_probe_watermark_sync(self._conn)
                return 0.0, events

            until = now_ts + duration
            if existing_cb is not None and str(existing_cb["state"]) == "OPEN" and float(existing_cb["opened_at"]) > 0:
                opened_at = float(existing_cb["opened_at"])
            else:
                opened_at = now_ts

            self._conn.execute(
                """
                INSERT INTO circuit_breakers (
                    provider, quota_group, model, state, consecutive_failures,
                    open_until, opened_at, last_failure_at, last_status_code,
                    reason, probe_lease_id, probe_expires_at, half_open_successes
                )
                VALUES (?, ?, ?, 'OPEN', ?, ?, ?, ?, ?, ?, NULL, NULL, 0)
                ON CONFLICT(provider, quota_group, model)
                DO UPDATE SET
                    state = 'OPEN',
                    consecutive_failures = excluded.consecutive_failures,
                    open_until = excluded.open_until,
                    opened_at = excluded.opened_at,
                    last_failure_at = excluded.last_failure_at,
                    last_status_code = excluded.last_status_code,
                    reason = excluded.reason,
                    probe_lease_id = NULL,
                    probe_expires_at = NULL,
                    half_open_successes = 0
                """,
                (
                    provider,
                    qgroup,
                    model,
                    new_failures,
                    until,
                    opened_at,
                    now_ts,
                    status_code,
                    reason,
                ),
            )
            if existing_cb is not None and str(existing_cb["state"]) == "HALF_OPEN":
                self._refresh_probe_watermark_sync(self._conn)
            events.append(
                (
                    "circuit_opened",
                    {
                        "provider": provider,
                        "account_id": lease.account.id,
                        "quota_group": qgroup,
                        "resolved_model": model,
                        "status_code": status_code,
                        "cooldown_seconds": round(duration, 2),
                        "circuit_state": "OPEN",
                        "reason": reason,
                    },
                )
            )

            if effective_account_wide:
                self._conn.execute(
                    """
                    INSERT INTO account_cooldowns (provider, quota_group, open_until, reason)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(provider, quota_group)
                    DO UPDATE SET
                        open_until = MAX(open_until, excluded.open_until),
                        reason = excluded.reason
                    """,
                    (provider, qgroup, until, reason),
                )
                events.append(
                    (
                        "account_cooldown",
                        {
                            "provider": provider,
                            "account_id": lease.account.id,
                            "quota_group": qgroup,
                            "status_code": status_code,
                            "cooldown_seconds": round(duration, 2),
                            "reason": reason,
                        },
                    )
                )

            return duration, events

        return await self._run_db(_op)

    async def release_without_commit(self, lease: CandidateLease) -> None:
        """Idempotently release an in-flight lease and refund GCRA reservation."""

        def _op() -> tuple[None, list[tuple[str, dict[str, Any]]]]:
            now_ts = time.time()
            events: list[tuple[str, dict[str, Any]]] = []
            deleted = self._conn.execute(
                "DELETE FROM inflight_leases WHERE lease_id = ?",
                (lease.lease_id,),
            ).rowcount
            if deleted == 0:
                reaped_del = self._conn.execute(
                    "DELETE FROM reaped_leases WHERE lease_id = ?",
                    (lease.lease_id,),
                ).rowcount
                if reaped_del > 0:
                    self._refresh_tombstone_watermark_sync(self._conn)
                return None, events
            if lease.expires_at <= self._next_lease_expiry_ts + 1e-6:
                self._refresh_lease_watermark_sync(self._conn)

            provider = lease.account.provider
            qgroup = lease.account.quota_group
            model = lease.model
            self._refund_gcra_sync(
                provider=provider,
                quota_group=qgroup,
                model=model,
                spec=lease.spec,
                estimated_tokens=lease.estimated_tokens,
                now_ts=now_ts,
            )
            cb_released = self._conn.execute(
                """
                UPDATE circuit_breakers
                SET state = 'OPEN',
                    open_until = ?,
                    probe_lease_id = NULL,
                    probe_expires_at = NULL
                WHERE provider = ? AND quota_group = ? AND model = ?
                  AND state = 'HALF_OPEN' AND probe_lease_id = ?
                """,
                (now_ts, provider, qgroup, model, lease.lease_id),
            ).rowcount
            if cb_released > 0:
                self._refresh_probe_watermark_sync(self._conn)
            events.append(
                (
                    "lease_released",
                    {
                        "provider": provider,
                        "account_id": lease.account.id,
                        "quota_group": qgroup,
                        "resolved_model": model,
                        "reason": "released_without_commit",
                    },
                )
            )
            return None, events

        await self._run_db(_op)

    def _active_tracked_models_sync(
        self,
        config: GatewayConfig,
        pt_date: str,
        catalog: Any | None = None,
    ) -> list[tuple[str, str]]:
        available_providers = {acc.provider for acc in config.accounts}
        pairs: set[tuple[str, str]] = set()
        catalog_providers: dict[str, list[str]] = {}

        if catalog is not None and hasattr(catalog, "list_openai_payload"):
            payload = catalog.list_openai_payload(config.accounts, [])
            for item in payload.get("data", []):
                if not isinstance(item, dict):
                    continue
                mid = str(item.get("id") or "").strip()
                if not mid:
                    continue
                provs = [str(p) for p in item.get("providers", []) if p in available_providers]
                if provs:
                    catalog_providers[mid] = provs
                    for prov in provs:
                        pairs.add((prov, mid))

        for model_id in config.model_limits:
            inferred = _infer_provider_from_config(model_id, config, catalog_providers)
            if inferred and inferred in available_providers:
                pairs.add((inferred, model_id))

        for sql, params in (
            ("SELECT DISTINCT provider, model FROM daily_usage WHERE pt_date = ?", (pt_date,)),
            ("SELECT DISTINCT provider, model FROM gcra_state", ()),
            ("SELECT DISTINCT provider, model FROM circuit_breakers", ()),
            ("SELECT DISTINCT provider, model FROM inflight_leases", ()),
        ):
            for row in self._conn.execute(sql, params):
                prov = str(row["provider"])
                if prov in available_providers:
                    pairs.add((prov, str(row["model"])))

        return sorted(pairs)

    async def snapshot(self, config: GatewayConfig, catalog: Any | None = None) -> dict[str, Any]:
        """Return redacted per-account and deduplicated pooled capacity metrics."""
        available_providers = {acc.provider for acc in config.accounts}
        base_pairs: set[tuple[str, str]] = set()
        catalog_providers: dict[str, list[str]] = {}

        if catalog is not None and hasattr(catalog, "list_openai_payload"):
            payload = catalog.list_openai_payload(config.accounts, [])
            for item in payload.get("data", []):
                if not isinstance(item, dict):
                    continue
                mid = str(item.get("id") or "").strip()
                if not mid:
                    continue
                provs = [str(p) for p in item.get("providers", []) if p in available_providers]
                if provs:
                    catalog_providers[mid] = provs
                    for prov in provs:
                        base_pairs.add((prov, mid))

        for model_id in config.model_limits:
            inferred = _infer_provider_from_config(model_id, config, catalog_providers)
            if inferred and inferred in available_providers:
                base_pairs.add((inferred, model_id))

        if self._needs_reap(time.time()):
            def _reap_op() -> tuple[None, list[tuple[str, dict[str, Any]]]]:
                reap_events: list[tuple[str, dict[str, Any]]] = []
                self._reap_expired_sync(time.time(), config, reap_events)
                return None, reap_events

            await self._run_db(_reap_op)

        default_cb: dict[str, Any] = {
            "state": "CLOSED",
            "consecutive_failures": 0,
            "open_until": 0.0,
            "reason": "",
        }

        def _read_op(conn: sqlite3.Connection) -> dict[str, Any]:
            now_ts = time.time()
            pt_date = _pacific_date_str(now_ts)
            tracked_pairs = set(base_pairs)
            daily_map: dict[tuple[str, str, str], tuple[int, int]] = {}
            gcra_map: dict[tuple[str, str, str], tuple[float, float]] = {}
            cb_map: dict[tuple[str, str, str], dict[str, Any]] = {}
            inflight_map: dict[tuple[str, str, str], int] = {}
            acct_cd_map: dict[tuple[str, str], tuple[float, str]] = {}

            for row in conn.execute(
                "SELECT provider, quota_group, model, requests, tokens FROM daily_usage WHERE pt_date = ?",
                (pt_date,),
            ).fetchall():
                prov = str(row["provider"])
                model = str(row["model"])
                daily_map[(prov, str(row["quota_group"]), model)] = (
                    int(row["requests"]),
                    int(row["tokens"]),
                )
                if prov in available_providers:
                    tracked_pairs.add((prov, model))

            for row in conn.execute(
                "SELECT provider, quota_group, model, rpm_tat, tpm_tat FROM gcra_state"
            ).fetchall():
                prov = str(row["provider"])
                model = str(row["model"])
                gcra_map[(prov, str(row["quota_group"]), model)] = (
                    float(row["rpm_tat"]),
                    float(row["tpm_tat"]),
                )
                if prov in available_providers:
                    tracked_pairs.add((prov, model))

            for row in conn.execute(
                """
                SELECT provider, quota_group, model, state, consecutive_failures, open_until, reason
                FROM circuit_breakers
                """
            ).fetchall():
                prov = str(row["provider"])
                model = str(row["model"])
                cb_map[(prov, str(row["quota_group"]), model)] = {
                    "state": str(row["state"]),
                    "consecutive_failures": int(row["consecutive_failures"]),
                    "open_until": float(row["open_until"]),
                    "reason": str(row["reason"]),
                }
                if prov in available_providers:
                    tracked_pairs.add((prov, model))

            for row in conn.execute(
                """
                SELECT provider, quota_group, model, COUNT(*) AS cnt
                FROM inflight_leases
                GROUP BY provider, quota_group, model
                """
            ).fetchall():
                prov = str(row["provider"])
                model = str(row["model"])
                inflight_map[(prov, str(row["quota_group"]), model)] = int(row["cnt"])
                if prov in available_providers:
                    tracked_pairs.add((prov, model))

            for row in conn.execute(
                "SELECT provider, quota_group, open_until, reason FROM account_cooldowns"
            ).fetchall():
                until = float(row["open_until"])
                if until > now_ts:
                    acct_cd_map[(str(row["provider"]), str(row["quota_group"]))] = (
                        until,
                        str(row["reason"]),
                    )

            tracked_models = sorted(tracked_pairs)
            enabled_groups = {(acc.provider, acc.quota_group) for acc in config.accounts if acc.enabled}
            seen_pool_buckets: set[tuple[str, str, str]] = set()
            account_views: list[dict[str, Any]] = []
            pool_totals: dict[str, dict[str, int]] = {}

            for acc in config.accounts:
                model_views: dict[str, Any] = {}
                acct_cd = acct_cd_map.get((acc.provider, acc.quota_group))

                for provider, model in tracked_models:
                    if provider != acc.provider:
                        continue
                    spec = config.spec_for(provider, model)
                    bucket_key = (provider, acc.quota_group, model)
                    rpm_tat, tpm_tat = gcra_map.get(bucket_key, (0.0, 0.0))
                    daily_reqs, daily_tokens = daily_map.get(bucket_key, (0, 0))
                    in_flight = inflight_map.get(bucket_key, 0)
                    cb = cb_map.get(bucket_key, default_cb)

                    rpm_debt_sec = max(0.0, rpm_tat - now_ts)
                    emission_rpm = GCRA_PERIOD_SECONDS / max(1, spec.rpm)
                    rpm_rem_sec = max(0.0, GCRA_BURST_TOLERANCE_SECONDS - rpm_debt_sec)
                    remaining_rpm = min(
                        spec.rpm,
                        max(0, int(math.floor((rpm_rem_sec + GCRA_EPSILON_SECONDS) / emission_rpm))),
                    )
                    rpm_used = max(0, spec.rpm - remaining_rpm)

                    tpm_debt_sec = max(0.0, tpm_tat - now_ts)
                    tpm_used = max(0, int(round(tpm_debt_sec * (spec.tpm / GCRA_PERIOD_SECONDS))))
                    tpm_rem_sec = max(0.0, GCRA_BURST_TOLERANCE_SECONDS - tpm_debt_sec)
                    remaining_tpm = min(
                        spec.tpm,
                        max(0, int(math.floor(tpm_rem_sec * (spec.tpm / GCRA_PERIOD_SECONDS) + GCRA_EPSILON_SECONDS))),
                    )

                    remaining_rpd = max(0, spec.rpd - daily_reqs - in_flight)

                    model_open_until = cb["open_until"] if cb["state"] == "OPEN" and cb["open_until"] > now_ts else 0.0
                    acct_open_until = acct_cd[0] if acct_cd is not None else 0.0
                    effective_until = max(model_open_until, acct_open_until)
                    if effective_until > now_ts:
                        cooldown_seconds = round(effective_until - now_ts, 1)
                        if model_open_until >= acct_open_until and cb["reason"]:
                            cooldown_reason: str | None = cb["reason"]
                        else:
                            cooldown_reason = acct_cd[1] if acct_cd is not None else cb["reason"] or None
                    else:
                        cooldown_seconds = 0.0
                        cooldown_reason = None

                    model_views[model] = {
                        "rpm_used": rpm_used,
                        "rpm_limit": spec.rpm,
                        "rpm_remaining": remaining_rpm,
                        "tpm_used": tpm_used,
                        "tpm_limit": spec.tpm,
                        "tpm_remaining": remaining_tpm,
                        "rpd_used": daily_reqs,
                        "rpd_limit": spec.rpd,
                        "rpd_remaining": remaining_rpd,
                        "daily_tokens_used": daily_tokens,
                        "in_flight": in_flight,
                        "cooldown_seconds": cooldown_seconds,
                        "cooldown_reason": cooldown_reason,
                        "circuit_state": cb["state"],
                        "consecutive_failures": cb["consecutive_failures"],
                    }

                    if (provider, acc.quota_group) in enabled_groups and bucket_key not in seen_pool_buckets:
                        seen_pool_buckets.add(bucket_key)
                        agg = pool_totals.setdefault(
                            model,
                            {
                                "rpm_limit": 0,
                                "rpm_remaining": 0,
                                "tpm_limit": 0,
                                "tpm_remaining": 0,
                                "rpd_limit": 0,
                                "rpd_remaining": 0,
                            },
                        )
                        agg["rpm_limit"] += spec.rpm
                        agg["tpm_limit"] += spec.tpm
                        agg["rpd_limit"] += spec.rpd
                        if cooldown_seconds == 0.0 and cb["state"] != "HALF_OPEN":
                            agg["rpm_remaining"] += remaining_rpm
                            agg["tpm_remaining"] += remaining_tpm
                            agg["rpd_remaining"] += remaining_rpd

                account_views.append(
                    {
                        "id": acc.id,
                        "provider": acc.provider,
                        "quota_group": acc.quota_group,
                        "masked_key": acc.masked_key,
                        "key_fingerprint": acc.key_fingerprint,
                        "enabled": acc.enabled,
                        "priority": acc.priority,
                        "models": model_views,
                    }
                )

            return {
                "pt_date": pt_date,
                "account_count": len(config.accounts),
                "pooled_models": pool_totals,
                "accounts": account_views,
            }

        return await self._run_read(_read_op)

    async def create_api_token(
        self,
        *,
        name: str,
        role: str = "inference",
        lifetime_kind: str = "short",
        ttl_seconds: int | None = 3600,
        created_by: str = "admin",
        allowed_models: list[str] | tuple[str, ...] | None = None,
        allowed_providers: list[str] | tuple[str, ...] | None = None,
        rpm_limit: int | None = None,
        rpd_limit: int | None = None,
        max_tokens_budget: int | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Persist a salted SHA-256 dynamic API token and return public metadata, plaintext, and auth record."""
        valid_name, valid_role, valid_lifetime, valid_ttl = _validate_token_request(
            name=name,
            role=role,
            lifetime_kind=lifetime_kind,
            ttl_seconds=ttl_seconds,
        )
        constraints = normalize_token_constraints(
            allowed_models=allowed_models,
            allowed_providers=allowed_providers,
            rpm_limit=rpm_limit,
            rpd_limit=rpd_limit,
            max_tokens_budget=max_tokens_budget,
        )
        clean_metadata: dict[str, Any] | None = None
        if metadata is not None:
            if not isinstance(metadata, dict):
                raise ValueError("Token metadata must be a JSON object or None.")
            clean_metadata = dict(metadata)

        clean_created_by = (created_by or "admin").strip() if isinstance(created_by, str) else "admin"
        if not clean_created_by:
            clean_created_by = "admin"

        allowed_models_json = (
            json.dumps(list(constraints["allowed_models"]))
            if constraints["allowed_models"] is not None
            else None
        )
        allowed_providers_json = (
            json.dumps(list(constraints["allowed_providers"]))
            if constraints["allowed_providers"] is not None
            else None
        )
        metadata_json = json.dumps(clean_metadata) if clean_metadata is not None else None

        token_id = f"tok_{secrets.token_hex(6)}"
        plaintext, token_prefix, salt = generate_gateway_token_secret(valid_lifetime, token_id)
        token_hash = hash_dynamic_token(plaintext, salt)

        def _op() -> tuple[dict[str, Any], list[tuple[str, dict[str, Any]]]]:
            now_ts = time.time()
            expires_at = (now_ts + valid_ttl) if valid_ttl is not None else None
            self._conn.execute(
                """
                INSERT INTO api_tokens (
                    token_id, name, role, lifetime_kind, token_prefix, salt, token_hash,
                    ttl_seconds, created_at, expires_at, revoked_at, last_used_at, created_by,
                    allowed_models_json, allowed_providers_json, rpm_limit, rpd_limit,
                    max_tokens_budget, tokens_used_total, tokens_reserved_total, requests_used_total, metadata_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?, ?, ?, ?, ?, 0, 0, 0, ?)
                """,
                (
                    token_id,
                    valid_name,
                    valid_role,
                    valid_lifetime,
                    token_prefix,
                    salt,
                    token_hash,
                    valid_ttl,
                    now_ts,
                    expires_at,
                    clean_created_by,
                    allowed_models_json,
                    allowed_providers_json,
                    constraints["rpm_limit"],
                    constraints["rpd_limit"],
                    constraints["max_tokens_budget"],
                    metadata_json,
                ),
            )
            row_data = {
                "token_id": token_id,
                "name": valid_name,
                "role": valid_role,
                "lifetime_kind": valid_lifetime,
                "token_prefix": token_prefix,
                "ttl_seconds": valid_ttl,
                "created_at": now_ts,
                "expires_at": expires_at,
                "revoked_at": None,
                "last_used_at": None,
                "created_by": clean_created_by,
                "allowed_models_json": allowed_models_json,
                "allowed_providers_json": allowed_providers_json,
                "rpm_limit": constraints["rpm_limit"],
                "rpd_limit": constraints["rpd_limit"],
                "max_tokens_budget": constraints["max_tokens_budget"],
                "tokens_used_total": 0,
                "tokens_reserved_total": 0,
                "requests_used_total": 0,
                "metadata_json": metadata_json,
            }
            result = serialize_token_row(row_data, now_ts=now_ts)
            result["token"] = plaintext
            result["_auth_record"] = {
                "token_id": token_id,
                "role": valid_role,
                "salt": salt,
                "token_hash": token_hash,
                "expires_at": expires_at,
                "revoked_at": None,
                **constraints,
            }
            events = [
                (
                    "token.created",
                    {"reason": f"id={token_id} role={valid_role} lifetime={valid_lifetime}"},
                )
            ]
            return result, events

        return await self._run_db(_op)

    def _get_api_token_row_sync(self, token_id: str) -> sqlite3.Row | None:
        return self._conn.execute(
            f"""
            SELECT {_API_TOKEN_PUBLIC_COLUMNS}
            FROM api_tokens
            WHERE token_id = ?
            """,
            (token_id,),
        ).fetchone()

    async def list_api_tokens(self, *, include_revoked: bool = True) -> list[dict[str, Any]]:
        """List stored API tokens ordered newest-first without exposing salts or hashes."""
        with self._touch_lock:
            pending_fut = self._last_touch_future
        if pending_fut is not None and not pending_fut.done():
            try:
                await asyncio.shield(asyncio.wrap_future(pending_fut))
            except Exception:
                pass

        def _op(conn: sqlite3.Connection) -> list[dict[str, Any]]:
            now_ts = time.time()
            where_clause = "" if include_revoked else "WHERE revoked_at IS NULL"
            rows = conn.execute(
                f"""
                SELECT {_API_TOKEN_PUBLIC_COLUMNS}
                FROM api_tokens
                {where_clause}
                ORDER BY created_at DESC, rowid DESC
                """
            ).fetchall()
            return [serialize_token_row(row, now_ts=now_ts) for row in rows]

        return await self._run_read(_op)

    async def revoke_api_token(
        self,
        token_id: str,
        *,
        revoked_by: str = "admin",
    ) -> dict[str, Any] | None:
        """Idempotently revoke an API token in SQLite and return its serialized metadata."""
        clean_token_id = token_id.strip()
        if not clean_token_id:
            return None
        clean_revoked_by = (revoked_by or "admin").strip() if isinstance(revoked_by, str) else "admin"
        if not clean_revoked_by:
            clean_revoked_by = "admin"

        def _op() -> tuple[dict[str, Any] | None, list[tuple[str, dict[str, Any]]]]:
            now_ts = time.time()
            existing = self._get_api_token_row_sync(clean_token_id)
            if existing is None:
                return None, []

            events: list[tuple[str, dict[str, Any]]] = []
            if existing["revoked_at"] is None:
                self._conn.execute(
                    "UPDATE api_tokens SET revoked_at = ? WHERE token_id = ? AND revoked_at IS NULL",
                    (now_ts, clean_token_id),
                )
                updated = self._get_api_token_row_sync(clean_token_id)
                events.append(
                    (
                        "token.revoked",
                        {"reason": f"id={clean_token_id} by={clean_revoked_by}"},
                    )
                )
                target_row = updated if updated is not None else existing
            else:
                target_row = existing

            return serialize_token_row(target_row, now_ts=now_ts), events

        return await self._run_db(_op)

    def load_active_tokens_sync(self) -> list[dict[str, Any]]:
        """Load all unrevoked API token verification records synchronously on the SQLite executor."""
        if self._closed:
            return []

        def _op() -> list[dict[str, Any]]:
            rows = self._conn.execute(
                """
                SELECT token_id, role, salt, token_hash, expires_at, revoked_at,
                       allowed_models_json, allowed_providers_json, rpm_limit, rpd_limit, max_tokens_budget
                FROM api_tokens
                WHERE revoked_at IS NULL
                ORDER BY created_at DESC, rowid DESC
                """
            ).fetchall()
            records: list[dict[str, Any]] = []
            for row in rows:
                allowed_models = _decode_json_str_list(row["allowed_models_json"])
                allowed_providers = _decode_json_str_list(row["allowed_providers_json"])
                records.append(
                    {
                        "token_id": str(row["token_id"]),
                        "role": str(row["role"]),
                        "salt": str(row["salt"]),
                        "token_hash": str(row["token_hash"]),
                        "expires_at": float(row["expires_at"]) if row["expires_at"] is not None else None,
                        "revoked_at": float(row["revoked_at"]) if row["revoked_at"] is not None else None,
                        "allowed_models": tuple(allowed_models) if allowed_models is not None else None,
                        "allowed_providers": tuple(allowed_providers) if allowed_providers is not None else None,
                        "rpm_limit": int(row["rpm_limit"]) if row["rpm_limit"] is not None else None,
                        "rpd_limit": int(row["rpd_limit"]) if row["rpd_limit"] is not None else None,
                        "max_tokens_budget": (
                            int(row["max_tokens_budget"]) if row["max_tokens_budget"] is not None else None
                        ),
                    }
                )
            return records

        try:
            return self._executor.submit(_op).result()
        except RuntimeError:
            return []

    def verify_and_record_dynamic_token_sync(self, plaintext_token: str) -> ClientPrincipal | None:
        """Verify a dynamic token against SQLite in constant time and update last_used_at."""
        if self._closed or not plaintext_token:
            return None
        token_id = extract_dynamic_token_id(plaintext_token)
        if token_id is None:
            return None

        def _op() -> ClientPrincipal | None:
            now_ts = time.time()
            row = self._conn.execute(
                """
                SELECT token_id, role, salt, token_hash, expires_at, revoked_at,
                       allowed_models_json, allowed_providers_json, rpm_limit, rpd_limit, max_tokens_budget
                FROM api_tokens
                WHERE token_id = ?
                """,
                (token_id,),
            ).fetchone()
            if row is None:
                return None
            candidate_hash = hash_dynamic_token(plaintext_token, str(row["salt"]))
            if not hmac.compare_digest(candidate_hash, str(row["token_hash"])):
                return None
            if row["revoked_at"] is not None:
                return None
            expires_at = float(row["expires_at"]) if row["expires_at"] is not None else None
            if expires_at is not None and expires_at <= now_ts:
                return None
            self._conn.execute(
                "UPDATE api_tokens SET last_used_at = ? WHERE token_id = ?",
                (now_ts, token_id),
            )
            now_mono = time.monotonic()
            with self._touch_lock:
                self._last_token_touch[token_id] = (now_mono, now_ts)
                self._pending_token_touches.pop(token_id, None)
            allowed_models = _decode_json_str_list(row["allowed_models_json"])
            allowed_providers = _decode_json_str_list(row["allowed_providers_json"])
            return ClientPrincipal(
                key_id=token_id,
                role=str(row["role"]),
                expires_at=expires_at,
                allowed_models=tuple(allowed_models) if allowed_models is not None else None,
                allowed_providers=tuple(allowed_providers) if allowed_providers is not None else None,
                rpm_limit=int(row["rpm_limit"]) if row["rpm_limit"] is not None else None,
                rpd_limit=int(row["rpd_limit"]) if row["rpd_limit"] is not None else None,
                max_tokens_budget=(
                    int(row["max_tokens_budget"]) if row["max_tokens_budget"] is not None else None
                ),
            )

        try:
            return self._executor.submit(_op).result()
        except RuntimeError:
            return None

    async def check_and_reserve_client_token(
        self,
        *,
        principal: ClientPrincipal,
        estimated_tokens: int = 0,
        reservation_ttl_seconds: float | None = None,
    ) -> tuple[bool, dict[str, Any] | None]:
        """Atomically enforce per-token RPM, RPD, and pre-debited cumulative token budget limits."""
        if not principal.key_id.startswith("tok_"):
            return True, None
        if principal.rpm_limit is None and principal.rpd_limit is None and principal.max_tokens_budget is None:
            return True, None

        effective_res_ttl = (
            max(0.01, float(reservation_ttl_seconds))
            if reservation_ttl_seconds is not None
            else self._lease_ttl_seconds
        )

        def _op() -> tuple[tuple[bool, dict[str, Any] | None], list[tuple[str, dict[str, Any]]]]:
            now_ts = time.time()
            pt_date = _pacific_date_str(now_ts)
            self._reap_client_token_reservations_sync(now_ts)
            tok_row = self._conn.execute(
                """
                SELECT rpm_limit, rpd_limit, max_tokens_budget,
                       tokens_used_total, tokens_reserved_total, revoked_at, expires_at
                FROM api_tokens
                WHERE token_id = ?
                """,
                (principal.key_id,),
            ).fetchone()
            if tok_row is None or tok_row["revoked_at"] is not None:
                res: tuple[bool, dict[str, Any] | None] = (
                    False,
                    {"code": "invalid_api_key", "message": "Token has been revoked.", "status": 401},
                )
                return res, []
            exp = float(tok_row["expires_at"]) if tok_row["expires_at"] is not None else None
            if exp is not None and exp <= now_ts:
                res = (
                    False,
                    {"code": "invalid_api_key", "message": "Token has expired.", "status": 401},
                )
                return res, []

            rpm_limit = int(tok_row["rpm_limit"]) if tok_row["rpm_limit"] is not None else principal.rpm_limit
            rpd_limit = int(tok_row["rpd_limit"]) if tok_row["rpd_limit"] is not None else principal.rpd_limit
            budget_limit = (
                int(tok_row["max_tokens_budget"])
                if tok_row["max_tokens_budget"] is not None
                else principal.max_tokens_budget
            )
            tokens_used_total = int(tok_row["tokens_used_total"] or 0)
            tokens_reserved_total = max(0, int(tok_row["tokens_reserved_total"] or 0))
            effective_used = tokens_used_total + tokens_reserved_total

            if budget_limit is not None and effective_used >= budget_limit:
                msg = (
                    f"API token budget exhausted ({tokens_used_total}/{budget_limit} tokens used, "
                    f"{tokens_reserved_total} reserved)."
                    if tokens_reserved_total > 0
                    else f"API token budget exhausted ({tokens_used_total}/{budget_limit} tokens used)."
                )
                err_info: dict[str, Any] = {
                    "code": "token_budget_exceeded",
                    "message": msg,
                    "status": 429,
                }
                return (False, err_info), [
                    ("token.rate_limited", {"reason": f"id={principal.key_id} code=token_budget_exceeded"})
                ]

            usage_row = self._conn.execute(
                "SELECT requests FROM client_token_usage WHERE token_id = ? AND pt_date = ?",
                (principal.key_id, pt_date),
            ).fetchone()
            daily_reqs = int(usage_row["requests"]) if usage_row is not None else 0
            if rpd_limit is not None and daily_reqs >= rpd_limit:
                err_info = {
                    "code": "token_rpd_exceeded",
                    "message": f"API token daily request limit exceeded ({daily_reqs}/{rpd_limit} RPD).",
                    "status": 429,
                }
                return (False, err_info), [
                    ("token.rate_limited", {"reason": f"id={principal.key_id} code=token_rpd_exceeded"})
                ]

            new_rpm_tat: float | None = None
            if rpm_limit is not None:
                gcra_row = self._conn.execute(
                    "SELECT rpm_tat FROM client_token_gcra WHERE token_id = ?",
                    (principal.key_id,),
                ).fetchone()
                cur_tat = float(gcra_row["rpm_tat"]) if gcra_row is not None else 0.0
                emission = GCRA_PERIOD_SECONDS / max(1, rpm_limit)
                new_rpm_tat = max(cur_tat, now_ts) + emission
                if (new_rpm_tat - now_ts) > (GCRA_BURST_TOLERANCE_SECONDS + GCRA_EPSILON_SECONDS):
                    retry_after = max(1, math.ceil((new_rpm_tat - now_ts) - GCRA_BURST_TOLERANCE_SECONDS))
                    err_info = {
                        "code": "token_rpm_exceeded",
                        "message": f"API token rate limit exceeded ({rpm_limit} RPM).",
                        "retry_after": retry_after,
                        "status": 429,
                    }
                    return (False, err_info), [
                        ("token.rate_limited", {"reason": f"id={principal.key_id} code=token_rpm_exceeded"})
                    ]

            if new_rpm_tat is not None:
                self._conn.execute(
                    """
                    INSERT INTO client_token_gcra (token_id, rpm_tat, updated_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(token_id) DO UPDATE SET
                        rpm_tat = excluded.rpm_tat,
                        updated_at = excluded.updated_at
                    """,
                    (principal.key_id, new_rpm_tat, now_ts),
                )
            self._conn.execute(
                """
                INSERT INTO client_token_usage (token_id, pt_date, requests, tokens)
                VALUES (?, ?, 1, 0)
                ON CONFLICT(token_id, pt_date) DO UPDATE SET
                    requests = requests + 1
                """,
                (principal.key_id, pt_date),
            )

            reservation_id: str | None = None
            reserved_tokens = 0
            if budget_limit is not None:
                remaining_budget = max(0, budget_limit - effective_used)
                reserved_tokens = min(remaining_budget, max(1, int(estimated_tokens)))
                if reserved_tokens > 0:
                    reservation_id = uuid.uuid4().hex
                    res_expires_at = now_ts + effective_res_ttl
                    self._conn.execute(
                        """
                        INSERT INTO client_token_reservations (
                            reservation_id, token_id, estimated_tokens, expires_at
                        )
                        VALUES (?, ?, ?, ?)
                        """,
                        (reservation_id, principal.key_id, reserved_tokens, res_expires_at),
                    )
                    self._next_res_expiry_ts = min(self._next_res_expiry_ts, res_expires_at)
                    self._conn.execute(
                        """
                        UPDATE api_tokens
                        SET requests_used_total = requests_used_total + 1,
                            tokens_reserved_total = tokens_reserved_total + ?
                        WHERE token_id = ?
                        """,
                        (reserved_tokens, principal.key_id),
                    )
                else:
                    self._conn.execute(
                        "UPDATE api_tokens SET requests_used_total = requests_used_total + 1 WHERE token_id = ?",
                        (principal.key_id,),
                    )
            else:
                self._conn.execute(
                    "UPDATE api_tokens SET requests_used_total = requests_used_total + 1 WHERE token_id = ?",
                    (principal.key_id,),
                )

            return (
                True,
                {
                    "pt_date": pt_date,
                    "reservation_id": reservation_id,
                    "reserved_tokens": reserved_tokens,
                },
            ), []

        return await self._run_db(_op)

    async def rollback_client_token_reservation(
        self,
        *,
        token_id: str,
        pt_date: str | None = None,
        reservation_id: str | None = None,
        rollback_request_count: bool = True,
    ) -> None:
        """Roll back a client token budget reservation and optionally the request count."""
        if not token_id.startswith("tok_"):
            return
        if not rollback_request_count and not reservation_id:
            return
        resolved_date = pt_date or _pacific_date_str(time.time())

        def _op() -> tuple[None, list[tuple[str, dict[str, Any]]]]:
            self._release_client_token_reservation_sync(
                token_id=token_id,
                reservation_id=reservation_id,
            )
            if rollback_request_count:
                self._conn.execute(
                    """
                    UPDATE client_token_usage
                    SET requests = MAX(0, requests - 1)
                    WHERE token_id = ? AND pt_date = ?
                    """,
                    (token_id, resolved_date),
                )
                self._conn.execute(
                    """
                    UPDATE api_tokens
                    SET requests_used_total = MAX(0, requests_used_total - 1)
                    WHERE token_id = ?
                    """,
                    (token_id,),
                )
            return None, []

        await self._run_db(_op)

    async def record_client_token_usage(
        self,
        *,
        token_id: str,
        total_tokens: int,
        reservation_id: str | None = None,
    ) -> None:
        """Atomically release any pre-debit reservation and record actual tokens against a dynamic API token."""
        if not token_id.startswith("tok_"):
            return
        safe_tokens = max(0, int(total_tokens))
        if safe_tokens == 0 and not reservation_id:
            return

        def _op() -> tuple[None, list[tuple[str, dict[str, Any]]]]:
            self._release_client_token_reservation_sync(
                token_id=token_id,
                reservation_id=reservation_id,
            )
            if safe_tokens > 0:
                pt_date = _pacific_date_str(time.time())
                self._conn.execute(
                    """
                    INSERT INTO client_token_usage (token_id, pt_date, requests, tokens)
                    VALUES (?, ?, 0, ?)
                    ON CONFLICT(token_id, pt_date) DO UPDATE SET
                        tokens = tokens + excluded.tokens
                    """,
                    (token_id, pt_date, safe_tokens),
                )
                self._conn.execute(
                    "UPDATE api_tokens SET tokens_used_total = tokens_used_total + ? WHERE token_id = ?",
                    (safe_tokens, token_id),
                )
            return None, []

        await self._run_db(_op)

    def apply_runtime_overrides_sync(self, config: GatewayConfig) -> None:
        """Apply persisted SQLite slot and limit overrides onto live GatewayConfig."""
        if self._closed:
            return

        def _op() -> None:
            slot_rows = self._conn.execute(
                "SELECT account_id, enabled, priority FROM slot_overrides"
            ).fetchall()
            slot_map = {str(r["account_id"]): r for r in slot_rows}
            for acc in config.accounts:
                override = slot_map.get(acc.id)
                if override is None:
                    continue
                if override["enabled"] is not None:
                    acc.enabled = bool(int(override["enabled"]))
                if override["priority"] is not None:
                    acc.priority = int(override["priority"])

            limit_rows = self._conn.execute(
                "SELECT provider, model, rpm, tpm, rpd FROM limit_overrides"
            ).fetchall()
            for r in limit_rows:
                prov = str(r["provider"]).strip().lower()
                model = str(r["model"] or "").strip()
                base = (
                    config.spec_for(prov, model)
                    if model
                    else (
                        config.providers[prov].defaults
                        if prov in config.providers
                        else config.provider_defaults.get(prov, ModelQuotaSpec())
                    )
                )
                updated = ModelQuotaSpec(
                    rpm=int(r["rpm"]) if r["rpm"] is not None else base.rpm,
                    tpm=int(r["tpm"]) if r["tpm"] is not None else base.tpm,
                    rpd=int(r["rpd"]) if r["rpd"] is not None else base.rpd,
                    context_window=base.context_window,
                )
                if model:
                    config.model_limits[model] = updated
                else:
                    config.provider_defaults[prov] = updated
                    if prov in config.providers:
                        config.providers[prov].defaults = updated

        try:
            self._executor.submit(_op).result()
        except RuntimeError:
            pass

    async def set_slot_override(
        self,
        *,
        config: GatewayConfig,
        account_id: str,
        enabled: bool | None = None,
        priority: int | None = None,
    ) -> dict[str, Any] | None:
        """Persist and apply a live enable/disable or priority override for an account slot."""
        clean_id = account_id.strip()
        target_acc = next((acc for acc in config.accounts if acc.id == clean_id), None)
        if target_acc is None:
            return None
        if enabled is None and priority is None:
            raise ValueError("Provide at least one of enabled or priority.")
        if priority is not None:
            if isinstance(priority, bool) or not isinstance(priority, int) or not (1 <= priority <= 100):
                raise ValueError("priority must be an integer between 1 and 100.")
        if enabled is not None and not isinstance(enabled, bool):
            raise ValueError("enabled must be a boolean.")

        new_enabled = enabled if enabled is not None else target_acc.enabled
        new_priority = priority if priority is not None else target_acc.priority

        def _op() -> tuple[dict[str, Any], list[tuple[str, dict[str, Any]]]]:
            now_ts = time.time()
            self._conn.execute(
                """
                INSERT INTO slot_overrides (account_id, enabled, priority, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(account_id) DO UPDATE SET
                    enabled = excluded.enabled,
                    priority = excluded.priority,
                    updated_at = excluded.updated_at
                """,
                (target_acc.id, 1 if new_enabled else 0, new_priority, now_ts),
            )
            target_acc.enabled = new_enabled
            target_acc.priority = new_priority
            payload = {
                "id": target_acc.id,
                "provider": target_acc.provider,
                "quota_group": target_acc.quota_group,
                "masked_key": target_acc.masked_key,
                "enabled": target_acc.enabled,
                "priority": target_acc.priority,
            }
            events = [
                (
                    "slot.updated",
                    {"provider": target_acc.provider, "account_id": target_acc.id, "reason": f"enabled={new_enabled} priority={new_priority}"},
                )
            ]
            return payload, events

        return await self._run_db(_op)

    async def set_limit_override(
        self,
        *,
        config: GatewayConfig,
        provider: str,
        model: str | None = None,
        rpm: int | None = None,
        tpm: int | None = None,
        rpd: int | None = None,
    ) -> dict[str, Any]:
        """Persist and apply a runtime RPM/TPM/RPD override for a provider or model."""
        if not isinstance(provider, str) or not provider.strip():
            raise ValueError("provider is required.")
        prov = resolve_provider_alias(provider, config.providers.keys())
        known_providers = set(config.providers.keys()) | set(config.provider_defaults.keys()) | {
            acc.provider for acc in config.accounts
        }
        if prov not in known_providers:
            raise ValueError(f"Unknown provider '{provider}'.")

        clean_model = model.strip() if isinstance(model, str) and model.strip() else ""
        if rpm is None and tpm is None and rpd is None:
            raise ValueError("Provide at least one positive limit among rpm, tpm, or rpd.")
        for field_name, val in (("rpm", rpm), ("tpm", tpm), ("rpd", rpd)):
            if val is not None and (isinstance(val, bool) or not isinstance(val, int) or val < 1 or val > 100_000_000):
                raise ValueError(f"{field_name} must be an integer between 1 and 100000000.")

        base = (
            config.spec_for(prov, clean_model)
            if clean_model
            else (
                config.providers[prov].defaults
                if prov in config.providers
                else config.provider_defaults.get(prov, ModelQuotaSpec())
            )
        )
        new_rpm = rpm if rpm is not None else base.rpm
        new_tpm = tpm if tpm is not None else base.tpm
        new_rpd = rpd if rpd is not None else base.rpd
        updated_spec = ModelQuotaSpec(
            rpm=new_rpm,
            tpm=new_tpm,
            rpd=new_rpd,
            context_window=base.context_window,
        )
        scope_key = f"{prov}:{clean_model}"

        def _op() -> tuple[dict[str, Any], list[tuple[str, dict[str, Any]]]]:
            now_ts = time.time()
            self._conn.execute(
                """
                INSERT INTO limit_overrides (scope_key, provider, model, rpm, tpm, rpd, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(scope_key) DO UPDATE SET
                    rpm = excluded.rpm,
                    tpm = excluded.tpm,
                    rpd = excluded.rpd,
                    updated_at = excluded.updated_at
                """,
                (scope_key, prov, clean_model, new_rpm, new_tpm, new_rpd, now_ts),
            )
            if clean_model:
                config.model_limits[clean_model] = updated_spec
            else:
                config.provider_defaults[prov] = updated_spec
                if prov in config.providers:
                    config.providers[prov].defaults = updated_spec
            payload = {
                "provider": prov,
                "model": clean_model or None,
                "rpm": new_rpm,
                "tpm": new_tpm,
                "rpd": new_rpd,
                "context_window": updated_spec.context_window,
            }
            events = [
                (
                    "limits.updated",
                    {"provider": prov, "resolved_model": clean_model or None, "reason": f"rpm={new_rpm} tpm={new_tpm} rpd={new_rpd}"},
                )
            ]
            return payload, events

        return await self._run_db(_op)

    async def reset_circuit_breakers(
        self,
        *,
        provider: str | None = None,
        quota_group: str | None = None,
        model: str | None = None,
    ) -> dict[str, int]:
        """Manually reset open/half-open circuit breakers and optional account cooldowns."""
        clean_prov = resolve_provider_alias(provider, BUILTIN_PROVIDER_SPECS.keys()) if provider and provider.strip() else None
        clean_group = quota_group.strip() if isinstance(quota_group, str) and quota_group.strip() else None
        clean_model = model.strip() if isinstance(model, str) and model.strip() else None

        clauses: list[str] = []
        params: list[Any] = []
        if clean_prov is not None:
            clauses.append("provider = ?")
            params.append(clean_prov)
        if clean_group is not None:
            clauses.append("quota_group = ?")
            params.append(clean_group)
        if clean_model is not None:
            clauses.append("model = ?")
            params.append(clean_model)

        where_cb = f"WHERE {' AND '.join(clauses)}" if clauses else ""

        acct_clauses: list[str] = []
        acct_params: list[Any] = []
        if clean_prov is not None:
            acct_clauses.append("provider = ?")
            acct_params.append(clean_prov)
        if clean_group is not None:
            acct_clauses.append("quota_group = ?")
            acct_params.append(clean_group)
        where_acct = f"WHERE {' AND '.join(acct_clauses)}" if acct_clauses else ""

        def _op() -> tuple[dict[str, int], list[tuple[str, dict[str, Any]]]]:
            cb_cursor = self._conn.execute(
                f"""
                UPDATE circuit_breakers
                SET state = 'CLOSED',
                    consecutive_failures = 0,
                    open_until = 0.0,
                    opened_at = 0.0,
                    last_failure_at = 0.0,
                    last_status_code = 0,
                    reason = '',
                    probe_lease_id = NULL,
                    probe_expires_at = NULL,
                    half_open_successes = 0
                {where_cb}
                """,
                tuple(params),
            )
            cleared_cooldowns = 0
            if clean_model is None:
                acct_cursor = self._conn.execute(
                    f"DELETE FROM account_cooldowns {where_acct}",
                    tuple(acct_params),
                )
                cleared_cooldowns = int(acct_cursor.rowcount or 0)
            reset_count = int(cb_cursor.rowcount or 0)
            if reset_count > 0:
                self._refresh_probe_watermark_sync(self._conn)
            events = [
                (
                    "circuit_closed",
                    {
                        "provider": clean_prov,
                        "quota_group": clean_group,
                        "resolved_model": clean_model,
                        "circuit_state": "CLOSED",
                        "reason": f"manual_reset circuits={reset_count} cooldowns={cleared_cooldowns}",
                    },
                )
            ]
            return {"reset_circuits": reset_count, "cleared_account_cooldowns": cleared_cooldowns}, events

        return await self._run_db(_op)

    def _flush_pending_token_touches_tx_sync(self) -> None:
        with self._touch_lock:
            if not self._pending_token_touches:
                return
            items = [(wall_ts, tok_id) for tok_id, wall_ts in self._pending_token_touches.items()]
            self._pending_token_touches.clear()

        def _write() -> None:
            self._conn.executemany(
                "UPDATE api_tokens SET last_used_at = ? WHERE token_id = ? AND revoked_at IS NULL",
                items,
            )

        try:
            self._tx_sync(_write)
        except sqlite3.Error:
            pass

    def touch_api_token_last_used(self, token_id: str, used_at: float | None = None) -> None:
        """Debounced best-effort update of last_used_at after cached token verification."""
        if self._closed or not token_id:
            return
        now_mono = time.monotonic()
        wall_ts = time.time() if used_at is None else float(used_at)
        should_flush = False
        with self._touch_lock:
            prev = self._last_token_touch.get(token_id)
            self._pending_token_touches[token_id] = wall_ts
            if prev is None or (now_mono - prev[0]) >= TOUCH_DEBOUNCE_SECONDS:
                self._last_token_touch[token_id] = (now_mono, wall_ts)
                should_flush = True
        if not should_flush:
            return
        try:
            fut = self._executor.submit(self._flush_pending_token_touches_tx_sync)
            with self._touch_lock:
                self._last_touch_future = fut
        except RuntimeError:
            pass
