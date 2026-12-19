"""Pure-Python deterministic DLP and PII redaction helpers."""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

from minusgateway.security import scrub_secrets

_SCRUB_CHUNK_LIMIT = 60000
_SCRUB_DIRECT_LIMIT = 65536
_MAX_RECURSION_DEPTH = 64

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
_AUTH_PREFIX_TAIL_RE = re.compile(
    r"(?i)(?:\b(?:authorization|x-api-key|api-key)\s*[:=]\s*(?:bearer|basic)?|\b(?:bearer|basic))\s+$"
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


def _apply_known_secrets(text: str, known_secrets: tuple[str, ...]) -> tuple[str, int]:
    """Replace exact configured secrets (length >= 8) across full text before chunking."""
    if not known_secrets:
        return text, 0
    ordered = sorted({s for s in known_secrets if s and len(s) >= 8}, key=len, reverse=True)
    replaced = 0
    out = text
    for secret in ordered:
        occurrences = out.count(secret)
        if occurrences:
            out = out.replace(secret, "[REDACTED:CONFIG_KEY]")
            replaced += occurrences
    return out, replaced


def _split_for_scrub(text: str) -> list[str]:
    """Split text exceeding scrub_secrets' direct cap on safe boundaries without truncating."""
    chunks: list[str] = []
    start = 0
    length = len(text)
    while start < length:
        end = min(start + _SCRUB_CHUNK_LIMIT, length)
        if end < length:
            newline_pos = text.rfind("\n", start + 1, end)
            if newline_pos > start:
                end = newline_pos + 1
            else:
                space_pos = text.rfind(" ", start + 1, end)
                while space_pos > start and _AUTH_PREFIX_TAIL_RE.search(
                    text[max(start, space_pos - 32) : space_pos + 1]
                ):
                    space_pos = text.rfind(" ", start + 1, space_pos)
                if space_pos > start:
                    end = space_pos + 1
        chunks.append(text[start:end])
        start = end
    return chunks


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

    out, known_hits = _apply_known_secrets(text, known_secrets)
    rebuilt: list[str] = []
    total_hits = known_hits
    for chunk in _split_for_scrub(out):
        before_markers = len(_SCRUB_MARKER_RE.findall(chunk))
        scrubbed = scrub_secrets(chunk, known_secrets=(), include_pii=False)
        after_markers = len(_SCRUB_MARKER_RE.findall(scrubbed))
        delta = after_markers - before_markers
        if delta > 0:
            total_hits += delta
        elif scrubbed != chunk:
            total_hits += 1
        rebuilt.append(scrubbed)
    return "".join(rebuilt), total_hits


def _redact_text_with_tuple(
    text: str,
    known_secrets: tuple[str, ...],
) -> tuple[str, dict[str, int]]:
    if not text:
        return text, {}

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
        return {
            key: _redact_payload_inner(value, known_secrets, counts, depth + 1)
            for key, value in obj.items()
        }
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
    """Recursively redact strings inside dicts, lists, and tuples without mutating input."""
    secret_tuple = tuple(known_secrets)
    counts: dict[str, int] = {}
    redacted = _redact_payload_inner(obj, secret_tuple, counts, 0)
    return redacted, counts
