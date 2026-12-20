"""Deterministic complexity-based model selection and escalation cascade."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from minusgateway.routing_policy import classify_request_complexity

_STRUCTURED_RESPONSE_TYPES = frozenset({"json_object", "json_schema"})


@dataclass(frozen=True)
class CascadeTierConfig:
    """Configuration defining the ordered simple -> standard -> complex model cascade."""

    simple_model: str
    standard_model: str
    complex_model: str
    require_json_for_structured: bool = True
    max_escalations: int = 2

    def __post_init__(self) -> None:
        for field_name in ("simple_model", "standard_model", "complex_model"):
            value = getattr(self, field_name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{field_name} must be a non-empty string.")
        if (
            isinstance(self.max_escalations, bool)
            or not isinstance(self.max_escalations, int)
            or self.max_escalations < 0
        ):
            raise ValueError("max_escalations must be a non-negative integer.")


def _extract_required_schema_keys(response_format: Mapping[str, Any]) -> list[str]:
    schema_root: Any = response_format.get("json_schema")
    if isinstance(schema_root, Mapping) and isinstance(schema_root.get("schema"), Mapping):
        schema_root = schema_root["schema"]
    elif schema_root is None and isinstance(response_format.get("schema"), Mapping):
        schema_root = response_format["schema"]

    if not isinstance(schema_root, Mapping):
        return []
    required = schema_root.get("required")
    if not isinstance(required, Sequence) or isinstance(required, (str, bytes, bytearray)):
        return []
    return [key for key in required if isinstance(key, str)]


class CascadingModelRouter:
    """Selects an initial model tier and decides when responses should escalate."""

    def __init__(self, config: CascadeTierConfig) -> None:
        self._config = config
        self._tier_models = (
            config.simple_model,
            config.standard_model,
            config.complex_model,
        )

    @property
    def config(self) -> CascadeTierConfig:
        """Return the immutable tier configuration."""
        return self._config

    def select_initial_model(
        self,
        payload: Mapping[str, Any],
        *,
        estimated_tokens: int = 0,
    ) -> tuple[str, str]:
        """Classify request complexity and return (model, complexity)."""
        complexity = classify_request_complexity(payload, estimated_tokens=estimated_tokens)
        if complexity == "simple":
            return (self._config.simple_model, complexity)
        if complexity == "complex":
            return (self._config.complex_model, complexity)
        return (self._config.standard_model, complexity)

    def next_escalation_model(self, current_model: str) -> str | None:
        """Return the next distinct higher-tier model, or None at the top/unknown tier."""
        if self._config.max_escalations == 0:
            return None
        if not isinstance(current_model, str):
            return None
        normalized = current_model.strip()
        if not normalized:
            return None

        tier_pairs = [(model, model.strip()) for model in self._tier_models]
        start_idx: int | None = None
        for idx, (_, norm_model) in enumerate(tier_pairs):
            if norm_model == normalized:
                start_idx = idx
                break
        if start_idx is None:
            return None

        for model, norm_model in tier_pairs[start_idx + 1 :]:
            if norm_model != normalized:
                return model
        return None

    def should_escalate_response(
        self,
        payload: Mapping[str, Any],
        response_text: str,
        *,
        finish_reason: str | None = None,
    ) -> tuple[bool, str]:
        """Return (should_escalate, reason) for a completed candidate response."""
        if not isinstance(response_text, str) or not response_text.strip():
            return (True, "empty_response")

        if isinstance(finish_reason, str) and finish_reason.strip().lower() == "length":
            return (True, "truncated_output")

        if self._config.require_json_for_structured:
            response_format = payload.get("response_format")
            if isinstance(response_format, Mapping):
                rf_type = response_format.get("type")
                normalized_type = rf_type.strip().lower() if isinstance(rf_type, str) else ""
                if normalized_type in _STRUCTURED_RESPONSE_TYPES:
                    try:
                        parsed = json.loads(response_text)
                    except (TypeError, ValueError):
                        return (True, "invalid_json_schema")
                    if not isinstance(parsed, dict):
                        return (True, "invalid_json_schema")
                    if normalized_type == "json_schema":
                        for key in _extract_required_schema_keys(response_format):
                            if key not in parsed:
                                return (True, "invalid_json_schema")

        return (False, "")
