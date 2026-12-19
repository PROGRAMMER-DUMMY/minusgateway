"""Configurable per-model token pricing table and USD cost calculation."""

from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass

_TOKENS_PER_MILLION = 1_000_000.0
_USD_ROUND_DIGITS = 10


def _validate_rate(name: str, value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a non-negative finite number.")
    rate = float(value)
    if not math.isfinite(rate) or rate < 0.0:
        raise ValueError(f"{name} must be a non-negative finite number.")
    return rate


@dataclass(frozen=True)
class ModelPriceSpec:
    """USD price per 1,000,000 tokens for a model."""

    input_per_1m: float = 0.0
    output_per_1m: float = 0.0
    cached_input_per_1m: float | None = None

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
        spec = self.lookup(provider, model)
        if spec is None:
            return 0.0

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
            return 0.0
        return round(total, _USD_ROUND_DIGITS)


def builtin_default_pricing() -> PricingTable:
    """Return an empty PricingTable so no fabricated default rates are assumed."""
    return PricingTable()
