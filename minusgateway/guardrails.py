"""Declarative zero-eval request and response guardrail evaluator."""

from __future__ import annotations

import json
import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

MAX_BLOCKED_REGEXES = 64
MAX_REGEX_LENGTH = 512


@dataclass(frozen=True)
class GuardrailPolicy:
    """Immutable declarative policy for request and response checks."""

    blocked_regexes: tuple[str, ...] = ()
    max_input_chars: int | None = None
    max_output_chars: int | None = None
    max_output_tokens: int | None = None
    required_json_keys: tuple[str, ...] = ()
    forbidden_json_keys: tuple[str, ...] = ()
    require_valid_json: bool = False


@dataclass(frozen=True)
class GuardrailViolation:
    """Structured violation emitted when a request or response breaches policy."""

    rule: str
    target: Literal["request", "response"]
    detail: str


def _validate_non_negative_int(name: str, value: int | None) -> None:
    if value is None:
        return
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a non-negative integer or None.")


def _validate_key_tuple(name: str, keys: tuple[str, ...]) -> None:
    for idx, key in enumerate(keys):
        if not isinstance(key, str) or not key:
            raise ValueError(f"{name}[{idx}] must be a non-empty string.")


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant not allowed: {token}")


def _extract_content_texts(content: Any) -> list[str]:
    if isinstance(content, str):
        return [content]
    if isinstance(content, Sequence) and not isinstance(content, (bytes, bytearray)):
        chunks: list[str] = []
        for item in content:
            if isinstance(item, str):
                chunks.append(item)
            elif isinstance(item, Mapping):
                text = item.get("text")
                if isinstance(text, str):
                    chunks.append(text)
                else:
                    nested = item.get("content")
                    if nested is not None:
                        chunks.extend(_extract_content_texts(nested))
        return chunks
    return []


def _extract_request_texts(payload: Mapping[str, Any]) -> list[str]:
    texts: list[str] = []
    system = payload.get("system")
    if system is not None:
        texts.extend(_extract_content_texts(system))

    instructions = payload.get("instructions")
    if isinstance(instructions, str):
        texts.append(instructions)

    messages = payload.get("messages")
    if isinstance(messages, Sequence) and not isinstance(messages, (str, bytes, bytearray)):
        for message in messages:
            if isinstance(message, Mapping):
                content = message.get("content")
                if content is not None:
                    texts.extend(_extract_content_texts(content))
            elif isinstance(message, str):
                texts.append(message)

    input_value = payload.get("input")
    if input_value is not None:
        texts.extend(_extract_content_texts(input_value))

    prompt = payload.get("prompt")
    if prompt is not None:
        texts.extend(_extract_content_texts(prompt))

    return texts


class DeclarativeGuardrails:
    """Evaluates declarative regex, size, token-cap, and JSON-shape rules without eval."""

    def __init__(self, policy: GuardrailPolicy) -> None:
        _validate_non_negative_int("max_input_chars", policy.max_input_chars)
        _validate_non_negative_int("max_output_chars", policy.max_output_chars)
        _validate_non_negative_int("max_output_tokens", policy.max_output_tokens)
        _validate_key_tuple("required_json_keys", policy.required_json_keys)
        _validate_key_tuple("forbidden_json_keys", policy.forbidden_json_keys)

        if len(policy.blocked_regexes) > MAX_BLOCKED_REGEXES:
            raise ValueError(
                f"blocked_regexes count {len(policy.blocked_regexes)} exceeds limit {MAX_BLOCKED_REGEXES}."
            )

        compiled: list[re.Pattern[str]] = []
        for idx, pattern in enumerate(policy.blocked_regexes):
            if not isinstance(pattern, str) or not pattern:
                raise ValueError(f"blocked_regexes[{idx}] must be a non-empty string.")
            if len(pattern) > MAX_REGEX_LENGTH:
                raise ValueError(
                    f"blocked_regexes[{idx}] length {len(pattern)} exceeds limit {MAX_REGEX_LENGTH}."
                )
            try:
                compiled.append(re.compile(pattern))
            except re.error as exc:
                raise ValueError(
                    f"Invalid blocked regex at index {idx}: {exc}"
                ) from exc

        self._policy = policy
        self._blocked_patterns: tuple[re.Pattern[str], ...] = tuple(compiled)

    @property
    def policy(self) -> GuardrailPolicy:
        """Return the immutable policy bound to this evaluator."""
        return self._policy

    def check_request(self, payload: Mapping[str, Any]) -> list[GuardrailViolation]:
        """Validate a request payload against input size, regex, and token-cap rules."""
        violations: list[GuardrailViolation] = []
        texts = _extract_request_texts(payload)

        if self._policy.max_input_chars is not None:
            total_chars = sum(len(chunk) for chunk in texts)
            if total_chars > self._policy.max_input_chars:
                violations.append(
                    GuardrailViolation(
                        rule="max_input_chars",
                        target="request",
                        detail=(
                            f"Input text length {total_chars} exceeds "
                            f"max_input_chars {self._policy.max_input_chars}."
                        ),
                    )
                )

        for idx, pattern in enumerate(self._blocked_patterns):
            if any(pattern.search(chunk) for chunk in texts):
                violations.append(
                    GuardrailViolation(
                        rule="blocked_regex",
                        target="request",
                        detail=f"Request matched blocked regex #{idx}: {pattern.pattern[:64]}",
                    )
                )

        if self._policy.max_output_tokens is not None:
            for field_name in ("max_tokens", "max_completion_tokens", "max_output_tokens"):
                raw_value = payload.get(field_name)
                if (
                    raw_value is not None
                    and not isinstance(raw_value, bool)
                    and isinstance(raw_value, (int, float))
                    and math.isfinite(float(raw_value))
                    and raw_value > self._policy.max_output_tokens
                ):
                    violations.append(
                        GuardrailViolation(
                            rule="max_output_tokens",
                            target="request",
                            detail=(
                                f"{field_name} value {raw_value} exceeds "
                                f"max_output_tokens {self._policy.max_output_tokens}."
                            ),
                        )
                    )

        return violations

    def check_response_text(self, text: str) -> list[GuardrailViolation]:
        """Validate response text against output size, regex, and JSON schema rules."""
        violations: list[GuardrailViolation] = []

        if (
            self._policy.max_output_chars is not None
            and len(text) > self._policy.max_output_chars
        ):
            violations.append(
                GuardrailViolation(
                    rule="max_output_chars",
                    target="response",
                    detail=(
                        f"Response length {len(text)} exceeds "
                        f"max_output_chars {self._policy.max_output_chars}."
                    ),
                )
            )

        for idx, pattern in enumerate(self._blocked_patterns):
            if pattern.search(text):
                violations.append(
                    GuardrailViolation(
                        rule="blocked_regex",
                        target="response",
                        detail=f"Response matched blocked regex #{idx}: {pattern.pattern[:64]}",
                    )
                )

        needs_key_checks = bool(
            self._policy.required_json_keys or self._policy.forbidden_json_keys
        )
        if self._policy.require_valid_json or needs_key_checks:
            try:
                parsed = json.loads(text, parse_constant=_reject_json_constant)
            except ValueError as exc:
                violations.append(
                    GuardrailViolation(
                        rule="require_valid_json",
                        target="response",
                        detail=f"Response is not valid JSON: {exc}",
                    )
                )
                return violations

            if needs_key_checks:
                if not isinstance(parsed, dict):
                    violations.append(
                        GuardrailViolation(
                            rule="require_valid_json",
                            target="response",
                            detail=(
                                "Response JSON must be an object for key validation, "
                                f"got {type(parsed).__name__}."
                            ),
                        )
                    )
                    return violations

                missing = [
                    key for key in self._policy.required_json_keys if key not in parsed
                ]
                if missing:
                    violations.append(
                        GuardrailViolation(
                            rule="required_json_keys",
                            target="response",
                            detail=f"Missing required JSON keys: {', '.join(missing)}.",
                        )
                    )

                forbidden = [
                    key for key in self._policy.forbidden_json_keys if key in parsed
                ]
                if forbidden:
                    violations.append(
                        GuardrailViolation(
                            rule="forbidden_json_keys",
                            target="response",
                            detail=f"Forbidden JSON keys present: {', '.join(forbidden)}.",
                        )
                    )

        return violations
