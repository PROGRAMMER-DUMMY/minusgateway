"""Modality-aware prompt token estimation and binary media header parsers."""

from __future__ import annotations

import base64
import binascii
import math
import struct
from typing import Any

IMAGE_HEADER_B64_PREFIX_CHARS = 32768
DEFAULT_IMAGE_TOKENS = 1105
MIN_IMAGE_TOKENS = 255
MAX_IMAGE_TOKENS = 2805
PDF_BYTES_PER_CHUNK = 50000
PDF_TOKENS_PER_CHUNK = 560
AUDIO_BYTES_PER_SECOND = 16000
AUDIO_TOKENS_PER_SECOND = 32
MIN_AUDIO_TOKENS = 64
DEFAULT_OUTPUT_RESERVATION = 512
DEFAULT_OUTPUT_TOKEN_LIMIT = 131072
_OUTPUT_LIMIT_KEYS = ("max_completion_tokens", "max_tokens", "max_output_tokens")


def _split_ascii_non_ascii(text: str) -> tuple[int, int]:
    """Count ASCII vs non-ASCII characters quickly using C-level str.isascii/encode."""
    if text.isascii():
        return len(text), 0
    ascii_count = len(text.encode("ascii", "ignore"))
    return ascii_count, len(text) - ascii_count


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


def _estimate_document_block(block: dict[str, Any]) -> tuple[int, int, int]:
    source = block.get("source")
    if isinstance(source, dict) and source.get("type") == "text" and isinstance(source.get("data"), str):
        a, na = _split_ascii_non_ascii(source["data"])
        return a, na, 0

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
        return 0, 0, PDF_TOKENS_PER_CHUNK

    uri_tokens = _estimate_data_uri_tokens(raw)
    if uri_tokens is not None:
        return 0, 0, uri_tokens

    decoded_bytes = _estimate_b64_decoded_bytes(raw)
    lower_hint = mime_hint.lower()
    if lower_hint.startswith("image/") or lower_hint.endswith((".png", ".jpg", ".jpeg", ".webp", ".gif")):
        return 0, 0, _estimate_image_tokens_from_b64(raw)
    if lower_hint.startswith("audio/") or lower_hint.endswith((".wav", ".mp3", ".ogg", ".flac", ".m4a")):
        return 0, 0, _estimate_audio_tokens(decoded_bytes)
    return 0, 0, _estimate_pdf_tokens(decoded_bytes)


def _estimate_inline_data_block(inline_obj: dict[str, Any]) -> tuple[int, int, int]:
    """Estimate (ascii_chars, non_ascii_chars, media_tokens) for Gemini inlineData / inline_data blocks."""
    mime = str(
        inline_obj.get("mimeType")
        or inline_obj.get("mime_type")
        or inline_obj.get("media_type")
        or ""
    ).strip().lower()
    raw_data = inline_obj.get("data")
    if not isinstance(raw_data, str) or not raw_data:
        if mime.startswith("image/"):
            return 0, 0, DEFAULT_IMAGE_TOKENS
        if mime.startswith("audio/"):
            return 0, 0, MIN_AUDIO_TOKENS
        if mime.startswith("text/"):
            return 0, 0, 0
        return 0, 0, PDF_TOKENS_PER_CHUNK

    uri_tokens = _estimate_data_uri_tokens(raw_data)
    if uri_tokens is not None:
        return 0, 0, uri_tokens

    decoded_bytes = _estimate_b64_decoded_bytes(raw_data)
    if mime.startswith("image/"):
        return 0, 0, _estimate_image_tokens_from_b64(raw_data)
    if mime.startswith("audio/"):
        return 0, 0, _estimate_audio_tokens(decoded_bytes)
    if mime.startswith("text/"):
        return decoded_bytes, 0, 0
    return 0, 0, _estimate_pdf_tokens(decoded_bytes)


def _walk_content_counts(obj: Any) -> tuple[int, int, int]:
    """Return (ascii_chars, non_ascii_chars, media_tokens) while skipping raw base64 character counts."""
    if obj is None:
        return 0, 0, 0
    if isinstance(obj, str):
        uri_tokens = _estimate_data_uri_tokens(obj)
        if uri_tokens is not None:
            return 0, 0, uri_tokens
        a, na = _split_ascii_non_ascii(obj)
        return a, na, 0
    if isinstance(obj, (list, tuple)):
        ascii_chars = 0
        non_ascii_chars = 0
        media = 0
        for item in obj:
            a, na, m = _walk_content_counts(item)
            ascii_chars += a
            non_ascii_chars += na
            media += m
        return ascii_chars, non_ascii_chars, media
    if isinstance(obj, dict):
        if "inlineData" in obj or "inline_data" in obj:
            ascii_chars = 0
            non_ascii_chars = 0
            media = 0
            for key, val in obj.items():
                if key in ("inlineData", "inline_data"):
                    if isinstance(val, dict):
                        a, na, m = _estimate_inline_data_block(val)
                    elif isinstance(val, str):
                        a, na, m = _estimate_inline_data_block({"data": val})
                    else:
                        a, na, m = 0, 0, PDF_TOKENS_PER_CHUNK
                else:
                    a, na, m = _walk_content_counts(val)
                ascii_chars += a
                non_ascii_chars += na
                media += m
            return ascii_chars, non_ascii_chars, media

        block_type = str(obj.get("type") or "").lower()
        if block_type in ("image_url", "input_image", "image") or any(
            k in obj for k in ("image_url", "input_image", "image")
        ):
            return 0, 0, _estimate_image_block(obj)
        if block_type == "input_audio" or "input_audio" in obj:
            return 0, 0, _estimate_audio_block(obj)
        if block_type in ("document", "input_file", "file") or any(
            k in obj for k in ("file_data", "document", "input_file")
        ):
            return _estimate_document_block(obj)
        if ("mimeType" in obj or "mime_type" in obj) and isinstance(obj.get("data"), str):
            return _estimate_inline_data_block(obj)
        if block_type in ("text", "input_text") and isinstance(obj.get("text"), str):
            a, na = _split_ascii_non_ascii(obj["text"])
            return a, na, 0

        ascii_chars = 0
        non_ascii_chars = 0
        media = 0
        for val in obj.values():
            a, na, m = _walk_content_counts(val)
            ascii_chars += a
            non_ascii_chars += na
            media += m
        return ascii_chars, non_ascii_chars, media

    a, na = _split_ascii_non_ascii(str(obj))
    return a, na, 0


def resolve_output_token_limit(payload: dict[str, Any]) -> int:
    """Resolve the requested output token reservation without capping at 8192 or swallowing 0."""
    resolved: int | None = None
    for key in _OUTPUT_LIMIT_KEYS:
        if key not in payload or payload[key] is None:
            continue
        raw = payload[key]
        if isinstance(raw, bool):
            continue
        try:
            resolved = max(0, min(int(raw), DEFAULT_OUTPUT_TOKEN_LIMIT))
            break
        except (TypeError, ValueError):
            continue

    base_out = DEFAULT_OUTPUT_RESERVATION if resolved is None else resolved

    thinking = payload.get("thinking")
    if isinstance(thinking, dict) and thinking.get("type") != "disabled":
        raw_budget = thinking.get("budget_tokens")
        if raw_budget is not None and not isinstance(raw_budget, bool):
            try:
                budget = max(0, min(int(raw_budget), DEFAULT_OUTPUT_TOKEN_LIMIT))
                base_out = max(base_out, budget)
            except (TypeError, ValueError):
                pass

    return max(0, min(base_out, DEFAULT_OUTPUT_TOKEN_LIMIT))


def estimate_request_tokens(payload: dict[str, Any], *, include_output: bool = True) -> int:
    """Estimate modality- and script-aware prompt tokens plus optional output token reservation."""
    ascii_chars = 0
    non_ascii_chars = 0
    media_tokens = 0

    for top_key in ("system", "instructions", "systemInstruction"):
        if top_key in payload and payload[top_key] is not None:
            a, na, m = _walk_content_counts(payload[top_key])
            ascii_chars += a
            non_ascii_chars += na
            media_tokens += m

    messages = payload.get("messages")
    if isinstance(messages, list):
        for msg in messages:
            if isinstance(msg, dict):
                a, na, m = _walk_content_counts(msg.get("content"))
                ascii_chars += a
                non_ascii_chars += na
                media_tokens += m
                if msg.get("tool_calls"):
                    ta, tna, tm = _walk_content_counts(msg["tool_calls"])
                    ascii_chars += ta
                    non_ascii_chars += tna
                    media_tokens += tm

    if "input" in payload and not messages:
        a, na, m = _walk_content_counts(payload["input"])
        ascii_chars += a
        non_ascii_chars += na
        media_tokens += m

    if "contents" in payload and not messages and "input" not in payload:
        a, na, m = _walk_content_counts(payload["contents"])
        ascii_chars += a
        non_ascii_chars += na
        media_tokens += m

    if payload.get("tools"):
        ta, tna, tm = _walk_content_counts(payload["tools"])
        ascii_chars += ta
        non_ascii_chars += tna
        media_tokens += tm

    # Rationale: ASCII averages ~4 chars/token; CJK/Indic/non-ASCII scripts average ~1.5 tokens/char.
    non_ascii_tokens = (non_ascii_chars * 3 + 1) // 2
    prompt_est = max(1, (ascii_chars // 4) + non_ascii_tokens + 16) + media_tokens
    if not include_output:
        return prompt_est

    per_choice_out = resolve_output_token_limit(payload)

    raw_n = payload.get("n")
    if raw_n is None or isinstance(raw_n, bool):
        n_choices = 1
    else:
        try:
            n_choices = max(1, min(int(raw_n), 16))
        except (TypeError, ValueError):
            n_choices = 1

    return prompt_est + (per_choice_out * n_choices)
