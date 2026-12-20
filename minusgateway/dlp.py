"""Pure-Python deterministic DLP and PII redaction helpers."""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from collections.abc import Iterable
from typing import Any

from minusgateway.security import scrub_secrets, scrub_secrets_full

_SCRUB_DIRECT_LIMIT = 65536
_MAX_RECURSION_DEPTH = 64
_MAX_DECODED_BLOBS = 16
_MAX_DECODED_BYTES = 8192

_INVISIBLE_CONTROLS_RE = re.compile(
    "["
    "\u200b-\u200d\u2060\ufeff"
    "\u202a-\u202e\u2066-\u2069"
    "\U000e0000-\U000e007f"
    "]+"
)
_BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,1024}={0,2}(?![A-Za-z0-9+/=])")
_HEX_CANDIDATE_RE = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{32,1024}(?![0-9A-Fa-f])")
_UNICODE_ESCAPE_RE = re.compile(r"\\u([0-9A-Fa-f]{4})")

_AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_SCRUB_MARKER_RE = re.compile(r"\[REDACTED(?::[A-Z0-9_]+)?\]")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,128}\.[A-Za-z]{2,24}\b")
_SSN_RE = re.compile(r"(?<![\d-])\d{3}-\d{2}-\d{4}(?![\d-])")
_CARD_CANDIDATE_RE = re.compile(
    r"(?<!\d)(?:\d{13,19}|\d{4}(?:-\d{1,6}){2,4}|\d{4}(?: \d{1,6}){2,4})(?!\d)"
)
_US_PHONE_RE = re.compile(
    r"(?<![\dA-Za-z])(?<!\d-)(?:\+?1[-.\s])?(?:\(\d{3}\)[-.\s]?|\d{3}[-.\s])\d{3}[-.\s]\d{4}(?!\d)"
)
_INTL_PHONE_RE = re.compile(
    r"(?<![\dA-Za-z+])\+[1-9](?:[-.\s]\(\d{1,4}\)[-.\s]?\d|[-.\s]?\d){6,14}(?!\d)"
)


def _luhn_valid(digits: str) -> bool:
    """Return True if a digit string passes the Luhn mod-10 checksum."""
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        num = ord(ch) - 48
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


def _card_replacer(match: re.Match[str], counts: dict[str, int]) -> str:
    candidate = match.group(0)
    digits = candidate.replace(" ", "").replace("-", "")
    if 13 <= len(digits) <= 19 and len(set(digits)) > 1 and _luhn_valid(digits):
        counts["card"] = counts.get("card", 0) + 1
        return "[REDACTED_CARD]"

    # Rationale: When a space-separated card is immediately followed by a phone
    # number or numeric token, greedy matching can absorb trailing space-delimited
    # groups. Peel trailing space-separated groups only (never slice contiguous or
    # hyphenated IDs).
    if " " in candidate and "-" not in candidate:
        parts = candidate.split(" ")
        for end in range(len(parts) - 1, 2, -1):
            prefix = " ".join(parts[:end])
            prefix_digits = prefix.replace(" ", "")
            if (
                13 <= len(prefix_digits) <= 19
                and len(set(prefix_digits)) > 1
                and _luhn_valid(prefix_digits)
            ):
                counts["card"] = counts.get("card", 0) + 1
                suffix = " ".join(parts[end:])
                return f"[REDACTED_CARD] {suffix}"

    return candidate


def _intl_phone_replacer(match: re.Match[str], counts: dict[str, int]) -> str:
    candidate = match.group(0)
    digit_count = sum(1 for ch in candidate if "0" <= ch <= "9")
    if digit_count < 7 or digit_count > 15:
        return candidate
    counts["phone"] = counts.get("phone", 0) + 1
    return "[REDACTED_PHONE]"


def strip_invisible_controls(text: str) -> str:
    """Remove zero-width, bidi override/isolate, and Unicode TAG control code points."""
    if not text:
        return text
    return _INVISIBLE_CONTROLS_RE.sub("", text)


def _decode_unicode_escapes_bounded(text: str) -> str:
    if "\\u" not in text:
        return text

    def _replace_escape(match: re.Match[str]) -> str:
        code = int(match.group(1), 16)
        if code < 32 or code == 127:
            return match.group(0)
        return chr(code)

    return _UNICODE_ESCAPE_RE.sub(_replace_escape, text)


def _contains_sensitive_signal(text: str, known_secrets: tuple[str, ...]) -> bool:
    if not text:
        return False
    _, raw_counts = _redact_plain_text(text, known_secrets)
    return bool(raw_counts)


def _redact_encoded_blobs(
    text: str,
    known_secrets: tuple[str, ...],
    counts: dict[str, int],
) -> str:
    decoded_count = 0

    def _b64_replacer(match: re.Match[str]) -> str:
        nonlocal decoded_count
        if decoded_count >= _MAX_DECODED_BLOBS:
            return match.group(0)
        candidate = match.group(0)
        if len(candidate) % 4 != 0:
            return candidate
        decoded_count += 1
        try:
            raw = base64.b64decode(candidate, validate=True)
        except (binascii.Error, ValueError):
            return candidate
        if not raw or len(raw) > _MAX_DECODED_BYTES:
            return candidate
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError:
            return candidate
        if _contains_sensitive_signal(decoded, known_secrets):
            counts["secret"] = counts.get("secret", 0) + 1
            return "[REDACTED_ENCODED]"
        return candidate

    def _hex_replacer(match: re.Match[str]) -> str:
        nonlocal decoded_count
        if decoded_count >= _MAX_DECODED_BLOBS:
            return match.group(0)
        candidate = match.group(0)
        if len(candidate) % 2 != 0:
            return candidate
        decoded_count += 1
        try:
            raw = bytes.fromhex(candidate)
        except ValueError:
            return candidate
        if not raw or len(raw) > _MAX_DECODED_BYTES:
            return candidate
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError:
            return candidate
        if _contains_sensitive_signal(decoded, known_secrets):
            counts["secret"] = counts.get("secret", 0) + 1
            return "[REDACTED_ENCODED]"
        return candidate

    out = _BASE64_CANDIDATE_RE.sub(_b64_replacer, text)
    out = _HEX_CANDIDATE_RE.sub(_hex_replacer, out)
    return out


def _scrub_tokens(text: str, known_secrets: tuple[str, ...]) -> tuple[str, int]:
    """Delegate token/header/JWT/URL credential scrubbing to minusgateway.security."""
    if len(text) <= _SCRUB_DIRECT_LIMIT:
        before_markers = len(_SCRUB_MARKER_RE.findall(text))
        scrubbed = scrub_secrets(text, known_secrets=known_secrets, include_pii=False)
        after_markers = len(_SCRUB_MARKER_RE.findall(scrubbed))
        delta = after_markers - before_markers
        if delta < 0:
            delta = 1 if scrubbed != text else 0
        elif delta == 0 and scrubbed != text:
            delta = 1
        return scrubbed, delta

    # Rationale: scrub_secrets_full uses 2,048-char overlapping windows so secrets
    # straddling chunk boundaries without whitespace never escape detection.
    before_markers = len(_SCRUB_MARKER_RE.findall(text))
    scrubbed = scrub_secrets_full(text, known_secrets=known_secrets, include_pii=False)
    after_markers = len(_SCRUB_MARKER_RE.findall(scrubbed))
    delta = after_markers - before_markers
    if delta < 0:
        delta = 1 if scrubbed != text else 0
    elif delta == 0 and scrubbed != text:
        delta = 1
    return scrubbed, delta


def _redact_plain_text(
    text: str,
    known_secrets: tuple[str, ...],
) -> tuple[str, dict[str, int]]:
    counts: dict[str, int] = {}

    # Rationale: AWS access keys run before scrub_secrets so they receive the
    # [REDACTED_SECRET] label rather than security.scrub_secrets's [REDACTED:AWS_KEY].
    out, aws_hits = _AWS_KEY_RE.subn("[REDACTED_SECRET]", text)
    if aws_hits:
        counts["secret"] = counts.get("secret", 0) + aws_hits

    out, scrub_hits = _scrub_tokens(out, known_secrets)
    if scrub_hits:
        counts["secret"] = counts.get("secret", 0) + scrub_hits

    out, email_hits = _EMAIL_RE.subn("[REDACTED_EMAIL]", out)
    if email_hits:
        counts["email"] = email_hits

    out, ssn_hits = _SSN_RE.subn("[REDACTED_SSN]", out)
    if ssn_hits:
        counts["ssn"] = ssn_hits

    out = _CARD_CANDIDATE_RE.sub(lambda m: _card_replacer(m, counts), out)

    out, us_phone_hits = _US_PHONE_RE.subn("[REDACTED_PHONE]", out)
    if us_phone_hits:
        counts["phone"] = counts.get("phone", 0) + us_phone_hits

    out = _INTL_PHONE_RE.sub(lambda m: _intl_phone_replacer(m, counts), out)

    return out, counts


def _redact_text_with_tuple(
    text: str,
    known_secrets: tuple[str, ...],
) -> tuple[str, dict[str, int]]:
    if not text:
        return text, {}

    out, counts = _redact_plain_text(text, known_secrets)
    out = _redact_encoded_blobs(out, known_secrets, counts)

    # Rationale: Catch NFKC fullwidth, zero-width, Unicode TAG, bidi, and JSON
    # \uXXXX obfuscation using a normalized inspection copy without mutating clean text.
    normalized = _decode_unicode_escapes_bounded(
        unicodedata.normalize("NFKC", strip_invisible_controls(out))
    )
    if normalized != out:
        norm_redacted, norm_counts = _redact_plain_text(normalized, known_secrets)
        if norm_counts:
            _merge_counts(counts, norm_counts)
            return norm_redacted, counts

    return out, counts


def redact_text(
    text: str,
    *,
    known_secrets: Iterable[str] = (),
) -> tuple[str, dict[str, int]]:
    """Redact secrets and PII from text, returning (redacted_text, counts_by_category)."""
    secret_tuple = tuple(known_secrets)
    return _redact_text_with_tuple(text, secret_tuple)


def _merge_counts(target: dict[str, int], delta: dict[str, int]) -> None:
    for key, value in delta.items():
        if value:
            target[key] = target.get(key, 0) + value


def _redact_payload_inner(
    obj: Any,
    known_secrets: tuple[str, ...],
    counts: dict[str, int],
    depth: int,
) -> Any:
    if depth > _MAX_RECURSION_DEPTH:
        return "[TRUNCATED]"
    if isinstance(obj, str):
        redacted, item_counts = _redact_text_with_tuple(obj, known_secrets)
        _merge_counts(counts, item_counts)
        return redacted
    if isinstance(obj, dict):
        cleaned: dict[Any, Any] = {}
        for key, value in obj.items():
            if isinstance(key, str):
                redacted_key, key_counts = _redact_text_with_tuple(key, known_secrets)
                _merge_counts(counts, key_counts)
                out_key: Any = redacted_key
            else:
                out_key = key
            cleaned[out_key] = _redact_payload_inner(value, known_secrets, counts, depth + 1)
        return cleaned
    if isinstance(obj, list):
        return [
            _redact_payload_inner(item, known_secrets, counts, depth + 1)
            for item in obj
        ]
    if isinstance(obj, tuple):
        return tuple(
            _redact_payload_inner(item, known_secrets, counts, depth + 1)
            for item in obj
        )
    return obj


def redact_payload(
    obj: Any,
    *,
    known_secrets: Iterable[str] = (),
) -> tuple[Any, dict[str, int]]:
    """Recursively redact strings (and dict keys) without mutating input."""
    secret_tuple = tuple(known_secrets)
    counts: dict[str, int] = {}
    redacted = _redact_payload_inner(obj, secret_tuple, counts, 0)
    return redacted, counts


class StreamingDLPRedactor:
    """Incremental sliding-window DLP redactor for SSE text and tool-call argument chunks."""

    def __init__(
        self,
        *,
        known_secrets: Iterable[str] = (),
        tail_chars: int = 256,
    ) -> None:
        if isinstance(tail_chars, bool) or not isinstance(tail_chars, int) or tail_chars < 0:
            raise ValueError("tail_chars must be a non-negative integer.")
        self._known_secrets = tuple(known_secrets)
        self._tail_chars = tail_chars
        self._pending = ""
        self.counts: dict[str, int] = {}

    def feed(self, chunk: str) -> str:
        """Buffer tail_chars and emit safely redacted text prior to the trailing window."""
        if not chunk:
            return ""
        combined = self._pending + chunk
        redacted, delta = _redact_text_with_tuple(combined, self._known_secrets)
        _merge_counts(self.counts, delta)
        if self._tail_chars == 0 or len(redacted) <= self._tail_chars:
            self._pending = redacted
            return ""
        cut = len(redacted) - self._tail_chars
        # Avoid splitting an emitted [REDACTED...] marker across chunks.
        marker_open = redacted.rfind("[REDACTED", max(0, cut - 32), cut + 1)
        if marker_open >= 0 and "]" not in redacted[marker_open:cut]:
            cut = marker_open
        emit = redacted[:cut]
        self._pending = redacted[cut:]
        return emit

    def flush(self) -> str:
        """Flush and redact any remaining buffered tail text at stream EOF."""
        if not self._pending:
            return ""
        redacted, delta = _redact_text_with_tuple(self._pending, self._known_secrets)
        _merge_counts(self.counts, delta)
        self._pending = ""
        return redacted
