"""Configurable per-model token pricing table and USD cost calculation."""

from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal

PriceSource = Literal["exact", "estimated", "free"]
CostSource = Literal["exact", "estimated", "free", "unconfigured"]

_TOKENS_PER_MILLION = 1_000_000.0
_USD_ROUND_DIGITS = 10
_VALID_PRICE_SOURCES = frozenset({"exact", "estimated", "free"})


def _validate_rate(name: str, value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a non-negative finite number.")
    rate = float(value)
    if not math.isfinite(rate) or rate < 0.0:
        raise ValueError(f"{name} must be a non-negative finite number.")
    return rate


def _validate_source(source: str) -> PriceSource:
    if not isinstance(source, str) or source not in _VALID_PRICE_SOURCES:
        allowed = ", ".join(sorted(_VALID_PRICE_SOURCES))
        raise ValueError(f"source must be one of {allowed}, got {source!r}.")
    return source  # type: ignore[return-value]


def _is_missing_or_zero(value: Any) -> bool:
    if value is None:
        return True
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return value == 0


def _positive_int_or_zero(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0
    return int(value) if value > 0 else 0


@dataclass(frozen=True)
class CostResult:
    """Computed USD cost together with its provenance source."""

    cost_usd: float
    cost_source: CostSource


@dataclass(frozen=True)
class ModelPriceSpec:
    """USD price per 1,000,000 tokens for a model."""

    input_per_1m: float = 0.0
    output_per_1m: float = 0.0
    cached_input_per_1m: float | None = None
    source: PriceSource = "exact"

    def __post_init__(self) -> None:
        object.__setattr__(self, "input_per_1m", _validate_rate("input_per_1m", self.input_per_1m))
        object.__setattr__(
            self, "output_per_1m", _validate_rate("output_per_1m", self.output_per_1m)
        )
        if self.cached_input_per_1m is not None:
            object.__setattr__(
                self,
                "cached_input_per_1m",
                _validate_rate("cached_input_per_1m", self.cached_input_per_1m),
            )
        object.__setattr__(self, "source", _validate_source(self.source))


class PricingTable:
    """Lookup table supporting exact, provider-scoped, and wildcard-suffix prefix keys."""

    def __init__(self, prices: Mapping[str, ModelPriceSpec] | None = None) -> None:
        self._exact: dict[str, ModelPriceSpec] = {}
        self._scoped_prefixes: list[tuple[str, ModelPriceSpec]] = []
        self._model_prefixes: list[tuple[str, ModelPriceSpec]] = []

        if not prices:
            return

        for raw_key, spec in prices.items():
            if not isinstance(raw_key, str):
                raise ValueError("Pricing table keys must be strings.")
            if not isinstance(spec, ModelPriceSpec):
                raise ValueError(f"Pricing entry for {raw_key!r} must be a ModelPriceSpec.")
            key = raw_key.strip().lower()
            if not key:
                raise ValueError("Pricing table keys must not be empty.")
            if key.endswith("*"):
                prefix = key[:-1]
                if ":" in prefix:
                    self._scoped_prefixes.append((prefix, spec))
                else:
                    self._model_prefixes.append((prefix, spec))
            else:
                self._exact[key] = spec

        # Rationale: Longest prefix first guarantees more specific patterns win
        # (for example, "openai:gpt-4*" beats "openai:*").
        self._scoped_prefixes.sort(key=lambda item: len(item[0]), reverse=True)
        self._model_prefixes.sort(key=lambda item: len(item[0]), reverse=True)

    @property
    def entries(self) -> dict[str, ModelPriceSpec]:
        """Return a shallow copy of all configured pricing entries."""
        result = dict(self._exact)
        for prefix, spec in self._scoped_prefixes:
            result[f"{prefix}*"] = spec
        for prefix, spec in self._model_prefixes:
            result[f"{prefix}*"] = spec
        return result

    def lookup(self, provider: str, model: str) -> ModelPriceSpec | None:
        """Resolve a ModelPriceSpec using scoped exact, model exact, then prefix fallback."""
        norm_provider = (provider or "").strip().lower()
        norm_model = (model or "").strip().lower()
        scoped_key = f"{norm_provider}:{norm_model}" if norm_provider else ""

        if scoped_key and scoped_key in self._exact:
            return self._exact[scoped_key]
        if norm_model and norm_model in self._exact:
            return self._exact[norm_model]

        if scoped_key:
            for prefix, spec in self._scoped_prefixes:
                if scoped_key.startswith(prefix):
                    return spec

        if norm_model:
            for prefix, spec in self._model_prefixes:
                if norm_model.startswith(prefix):
                    return spec

        return None

    def merge(self, overlay: PricingTable) -> PricingTable:
        """Return a new PricingTable where overlay entries override base entries."""
        if not isinstance(overlay, PricingTable):
            raise ValueError("overlay must be a PricingTable.")
        combined = self.entries
        combined.update(overlay.entries)
        return PricingTable(combined)

    def compute_cost(
        self,
        provider: str,
        model: str,
        *,
        prompt_tokens: int,
        completion_tokens: int,
        cached_tokens: int = 0,
    ) -> CostResult:
        """Compute rounded USD cost >= 0.0 and return its provenance source."""
        spec = self.lookup(provider, model)
        if spec is None:
            return CostResult(0.0, "unconfigured")
        if spec.source == "free":
            return CostResult(0.0, "free")

        prompt_count = max(0, int(prompt_tokens))
        completion_count = max(0, int(completion_tokens))
        cached_count = min(max(0, int(cached_tokens)), prompt_count)
        uncached_prompt = prompt_count - cached_count

        cached_rate = (
            spec.input_per_1m
            if spec.cached_input_per_1m is None
            else spec.cached_input_per_1m
        )
        total = (
            uncached_prompt * spec.input_per_1m
            + cached_count * cached_rate
            + completion_count * spec.output_per_1m
        ) / _TOKENS_PER_MILLION

        if total <= 0.0:
            return CostResult(0.0, spec.source)
        return CostResult(round(total, _USD_ROUND_DIGITS), spec.source)

    def compute_cost_usd(
        self,
        provider: str,
        model: str,
        *,
        prompt_tokens: int,
        completion_tokens: int,
        cached_tokens: int = 0,
    ) -> float:
        """Compute rounded USD cost >= 0.0 without double-charging cached input tokens."""
        return self.compute_cost(
            provider,
            model,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            cached_tokens=cached_tokens,
        ).cost_usd


def enrich_usage_dict(
    data: dict[str, Any],
    *,
    prompt_tokens: int,
    completion_tokens: int,
    cached_tokens: int = 0,
    reasoning_tokens: int = 0,
    cost_result: CostResult | None = None,
) -> dict[str, Any]:
    """Return a shallow copy of a response dict with normalized usage and optional cost."""
    prompt_count = max(0, int(prompt_tokens))
    completion_count = max(0, int(completion_tokens))
    cached_count = max(0, int(cached_tokens))
    reasoning_count = max(0, int(reasoning_tokens))

    has_signal = (
        prompt_count > 0
        or completion_count > 0
        or cached_count > 0
        or reasoning_count > 0
        or cost_result is not None
    )

    raw_usage = data.get("usage")
    if isinstance(raw_usage, dict):
        usage = dict(raw_usage)
    elif has_signal:
        usage = {}
    else:
        return dict(data)

    if prompt_count > 0 and _is_missing_or_zero(usage.get("prompt_tokens")):
        usage["prompt_tokens"] = prompt_count
    if completion_count > 0 and _is_missing_or_zero(usage.get("completion_tokens")):
        usage["completion_tokens"] = completion_count

    extracted_total = prompt_count + completion_count
    if extracted_total > 0 and _is_missing_or_zero(usage.get("total_tokens")):
        total_prompt = _positive_int_or_zero(usage.get("prompt_tokens"))
        total_completion = _positive_int_or_zero(usage.get("completion_tokens"))
        combined_total = total_prompt + total_completion
        usage["total_tokens"] = combined_total if combined_total > 0 else extracted_total

    raw_prompt_details = usage.get("prompt_tokens_details")
    prompt_details = dict(raw_prompt_details) if isinstance(raw_prompt_details, dict) else {}
    if _is_missing_or_zero(prompt_details.get("cached_tokens")):
        prompt_details["cached_tokens"] = cached_count
    usage["prompt_tokens_details"] = prompt_details

    if reasoning_count > 0:
        raw_comp_details = usage.get("completion_tokens_details")
        comp_details = dict(raw_comp_details) if isinstance(raw_comp_details, dict) else {}
        if _is_missing_or_zero(comp_details.get("reasoning_tokens")):
            comp_details["reasoning_tokens"] = reasoning_count
        usage["completion_tokens_details"] = comp_details

    if cost_result is not None:
        usage["cost"] = float(cost_result.cost_usd)
        usage["cost_source"] = cost_result.cost_source

    result = dict(data)
    result["usage"] = usage
    return result


def builtin_default_pricing() -> PricingTable:
    """Return an empty PricingTable so no fabricated default rates are assumed."""
    return PricingTable()
