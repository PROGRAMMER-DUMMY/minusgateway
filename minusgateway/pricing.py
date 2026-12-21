"""Configurable per-model token pricing table and USD cost calculation."""

from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass, field
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation
from typing import Any, Literal

PriceSource = Literal["exact", "estimated", "free"]
CostSource = Literal["exact", "estimated", "free", "unconfigured"]
BillingSource = Literal[
    "upstream_pooled",
    "upstream_byok",
    "gateway_exact_cache",
    "gateway_semantic_cache",
    "batch_discount",
]

NANODOLLARS_PER_USD: int = 1_000_000_000
_NANODOLLARS_PER_USD_DEC = Decimal(NANODOLLARS_PER_USD)
_TOKENS_PER_MILLION_DEC = Decimal("1000000")
_BPS_DENOMINATOR_DEC = Decimal("10000")
_ANTHROPIC_CACHE_5M_MULT = Decimal("1.25")
_ANTHROPIC_CACHE_1H_MULT = Decimal("2.0")
_USD_QUANT = Decimal("0.0000000001")
_ZERO_DEC = Decimal("0")
_ONE_DEC = Decimal("1")
_VALID_PRICE_SOURCES = frozenset({"exact", "estimated", "free"})
_MAX_BATCH_DISCOUNT_BPS = 10_000


def usd_to_nanodollars(usd: float | int | Decimal | str) -> int:
    """Convert a non-negative finite USD amount to integer nanodollars using Decimal math."""
    if isinstance(usd, bool) or not isinstance(usd, (int, float, Decimal, str)):
        raise ValueError("usd must be a non-negative finite numeric value.")
    try:
        dec = usd if isinstance(usd, Decimal) else Decimal(str(usd).strip())
    except InvalidOperation as exc:
        raise ValueError(f"Invalid USD amount: {usd!r}.") from exc
    if not dec.is_finite():
        raise ValueError("usd must be a finite numeric value.")
    if dec < _ZERO_DEC:
        raise ValueError("usd must be non-negative.")
    if dec == _ZERO_DEC:
        return 0
    return int((dec * _NANODOLLARS_PER_USD_DEC).quantize(_ONE_DEC, rounding=ROUND_HALF_UP))


def nanodollars_to_usd(nanos: int) -> float:
    """Convert an integer nanodollar amount to a float USD value."""
    if isinstance(nanos, bool) or not isinstance(nanos, int):
        raise ValueError("nanos must be an integer.")
    if nanos == 0:
        return 0.0
    return float(Decimal(nanos) / _NANODOLLARS_PER_USD_DEC)


def classify_billing_source(
    is_byok: bool = False,
    cache_kind: str | None = None,
    batch_discount: bool = False,
) -> BillingSource:
    """Classify the billing provenance category for a gateway request."""
    if cache_kind is not None:
        normalized_cache = cache_kind.strip().lower()
        if normalized_cache in ("exact", "gateway_exact_cache"):
            return "gateway_exact_cache"
        if normalized_cache in ("semantic", "gateway_semantic_cache"):
            return "gateway_semantic_cache"
    if is_byok:
        return "upstream_byok"
    if batch_discount:
        return "batch_discount"
    return "upstream_pooled"


def _finite_nonneg_usd(value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0.0
    converted = float(value)
    if not math.isfinite(converted) or converted < 0.0:
        return 0.0
    return converted


def _validate_rate(name: str, value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a non-negative finite number.")
    rate = float(value)
    if not math.isfinite(rate) or rate < 0.0:
        raise ValueError(f"{name} must be a non-negative finite number.")
    return rate


def _validate_source(source: str) -> PriceSource:
    if isinstance(source, str):
        if source == "exact":
            return "exact"
        if source == "estimated":
            return "estimated"
        if source == "free":
            return "free"
    allowed = ", ".join(sorted(_VALID_PRICE_SOURCES))
    raise ValueError(f"source must be one of {allowed}, got {source!r}.")


def _validate_nonneg_int(name: str, value: int, *, maximum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a non-negative integer.")
    if maximum is not None and value > maximum:
        raise ValueError(f"{name} must be <= {maximum}, got {value}.")
    return value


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
    """Computed USD cost together with its provenance source and integer nanodollars."""

    cost_usd: float
    cost_source: CostSource
    # Rationale: compare=False preserves backward compatibility with existing
    # equality checks constructing CostResult(cost_usd=..., cost_source=...).
    cost_nanodollars: int = field(default=0, compare=False)


@dataclass(frozen=True)
class ModelPriceSpec:
    """USD price per 1,000,000 tokens for a model."""

    input_per_1m: float = 0.0
    output_per_1m: float = 0.0
    cached_input_per_1m: float | None = None
    source: PriceSource = "exact"
    cache_creation_5m_per_1m: float | None = None
    cache_creation_1h_per_1m: float | None = None
    reasoning_output_per_1m: float | None = None
    batch_discount_bps: int = 0
    min_cache_tokens: int = 0
    effective_from: str = ""
    currency: str = "USD"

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
        if self.cache_creation_5m_per_1m is not None:
            object.__setattr__(
                self,
                "cache_creation_5m_per_1m",
                _validate_rate("cache_creation_5m_per_1m", self.cache_creation_5m_per_1m),
            )
        if self.cache_creation_1h_per_1m is not None:
            object.__setattr__(
                self,
                "cache_creation_1h_per_1m",
                _validate_rate("cache_creation_1h_per_1m", self.cache_creation_1h_per_1m),
            )
        if self.reasoning_output_per_1m is not None:
            object.__setattr__(
                self,
                "reasoning_output_per_1m",
                _validate_rate("reasoning_output_per_1m", self.reasoning_output_per_1m),
            )
        object.__setattr__(
            self,
            "batch_discount_bps",
            _validate_nonneg_int(
                "batch_discount_bps",
                self.batch_discount_bps,
                maximum=_MAX_BATCH_DISCOUNT_BPS,
            ),
        )
        object.__setattr__(
            self,
            "min_cache_tokens",
            _validate_nonneg_int("min_cache_tokens", self.min_cache_tokens),
        )
        if not isinstance(self.effective_from, str):
            raise ValueError("effective_from must be a string.")
        object.__setattr__(self, "effective_from", self.effective_from.strip())
        if not isinstance(self.currency, str) or not self.currency.strip():
            raise ValueError("currency must be a non-empty string.")
        object.__setattr__(self, "currency", self.currency.strip().upper())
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
        candidates = [norm_model]
        if norm_provider == "gemini" and norm_model:
            if norm_model.startswith("models/"):
                candidates.append(norm_model[7:])
            else:
                candidates.append(f"models/{norm_model}")

        for cand_model in candidates:
            scoped_key = f"{norm_provider}:{cand_model}" if norm_provider else ""
            if scoped_key and scoped_key in self._exact:
                return self._exact[scoped_key]
            if cand_model and cand_model in self._exact:
                return self._exact[cand_model]

        for cand_model in candidates:
            scoped_key = f"{norm_provider}:{cand_model}" if norm_provider else ""
            if scoped_key:
                for prefix, spec in self._scoped_prefixes:
                    if scoped_key.startswith(prefix):
                        return spec

        for cand_model in candidates:
            if cand_model:
                for prefix, spec in self._model_prefixes:
                    if cand_model.startswith(prefix):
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
        cache_creation_tokens: int = 0,
        cache_creation_1h_tokens: int = 0,
        reasoning_tokens: int = 0,
        reasoning_separate: bool = False,
        batch_mode: bool = False,
    ) -> CostResult:
        """Compute Decimal-exact USD cost and integer nanodollars without float drift."""
        spec = self.lookup(provider, model)
        if spec is None:
            return CostResult(0.0, "unconfigured", cost_nanodollars=0)
        if spec.source == "free":
            return CostResult(0.0, "free", cost_nanodollars=0)

        prompt_count = max(0, int(prompt_tokens))
        completion_count = max(0, int(completion_tokens))
        write_5m_count = max(0, int(cache_creation_tokens))
        write_1h_count = max(0, int(cache_creation_1h_tokens))
        reasoning_count = max(0, int(reasoning_tokens))

        # Rationale: Avoid double-charging cached/cache-write tokens inside prompt_count.
        cached_count = min(max(0, int(cached_tokens)), prompt_count)
        remaining_prompt = prompt_count - cached_count
        if write_5m_count > 0 or write_1h_count > 0:
            # If caller passed total prompt including cache creation, keep uncached >= 0;
            # Anthropic-style separate counts leave prompt_count holding only uncached+read.
            if remaining_prompt >= write_5m_count + write_1h_count:
                uncached_prompt = remaining_prompt - write_5m_count - write_1h_count
            else:
                uncached_prompt = remaining_prompt
        else:
            uncached_prompt = remaining_prompt

        input_rate = Decimal(str(spec.input_per_1m))
        output_rate = Decimal(str(spec.output_per_1m))
        cached_rate = (
            input_rate
            if spec.cached_input_per_1m is None
            else Decimal(str(spec.cached_input_per_1m))
        )
        write_5m_rate = (
            input_rate * _ANTHROPIC_CACHE_5M_MULT
            if spec.cache_creation_5m_per_1m is None
            else Decimal(str(spec.cache_creation_5m_per_1m))
        )
        write_1h_rate = (
            input_rate * _ANTHROPIC_CACHE_1H_MULT
            if spec.cache_creation_1h_per_1m is None
            else Decimal(str(spec.cache_creation_1h_per_1m))
        )
        reasoning_rate = (
            output_rate
            if spec.reasoning_output_per_1m is None
            else Decimal(str(spec.reasoning_output_per_1m))
        )

        # Rationale: Gemini reports thoughtsTokenCount separately from candidatesTokenCount,
        # while OpenAI includes reasoning_tokens inside completion_tokens.
        if reasoning_separate:
            regular_output = completion_count
            separate_reasoning = reasoning_count
        else:
            separate_reasoning = min(reasoning_count, completion_count)
            regular_output = completion_count - separate_reasoning

        raw_usd = (
            Decimal(uncached_prompt) * input_rate
            + Decimal(cached_count) * cached_rate
            + Decimal(write_5m_count) * write_5m_rate
            + Decimal(write_1h_count) * write_1h_rate
            + Decimal(regular_output) * output_rate
            + Decimal(separate_reasoning) * reasoning_rate
        ) / _TOKENS_PER_MILLION_DEC

        if batch_mode and spec.batch_discount_bps > 0:
            discount_factor = (_BPS_DENOMINATOR_DEC - Decimal(spec.batch_discount_bps)) / _BPS_DENOMINATOR_DEC
            raw_usd = raw_usd * discount_factor

        if raw_usd <= _ZERO_DEC:
            return CostResult(0.0, spec.source, cost_nanodollars=0)

        nanos = int((raw_usd * _NANODOLLARS_PER_USD_DEC).quantize(_ONE_DEC, rounding=ROUND_HALF_UP))
        rounded_usd = float(raw_usd.quantize(_USD_QUANT, rounding=ROUND_HALF_UP))
        return CostResult(rounded_usd, spec.source, cost_nanodollars=nanos)

    def compute_cost_usd(
        self,
        provider: str,
        model: str,
        *,
        prompt_tokens: int,
        completion_tokens: int,
        cached_tokens: int = 0,
        cache_creation_tokens: int = 0,
        cache_creation_1h_tokens: int = 0,
        reasoning_tokens: int = 0,
        reasoning_separate: bool = False,
        batch_mode: bool = False,
    ) -> float:
        """Compute rounded USD cost >= 0.0 without double-charging cached input tokens."""
        return self.compute_cost(
            provider,
            model,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            cached_tokens=cached_tokens,
            cache_creation_tokens=cache_creation_tokens,
            cache_creation_1h_tokens=cache_creation_1h_tokens,
            reasoning_tokens=reasoning_tokens,
            reasoning_separate=reasoning_separate,
            batch_mode=batch_mode,
        ).cost_usd


def enrich_usage_dict(
    data: dict[str, Any],
    *,
    prompt_tokens: int,
    completion_tokens: int,
    cached_tokens: int = 0,
    cache_creation_tokens: int = 0,
    reasoning_tokens: int = 0,
    reasoning_separate: bool = False,
    cost_result: CostResult | None = None,
) -> dict[str, Any]:
    """Return a shallow copy of a response dict with normalized usage and optional cost."""
    prompt_count = max(0, int(prompt_tokens))
    completion_count = max(0, int(completion_tokens))
    cached_count = max(0, int(cached_tokens))
    cache_creation_count = max(0, int(cache_creation_tokens))
    reasoning_count = max(0, int(reasoning_tokens))

    has_signal = (
        prompt_count > 0
        or completion_count > 0
        or cached_count > 0
        or cache_creation_count > 0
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

    extra_reasoning = reasoning_count if reasoning_separate else 0
    extracted_total = prompt_count + completion_count + extra_reasoning
    if extracted_total > 0 and _is_missing_or_zero(usage.get("total_tokens")):
        total_prompt = _positive_int_or_zero(usage.get("prompt_tokens"))
        total_completion = _positive_int_or_zero(usage.get("completion_tokens"))
        combined_total = total_prompt + total_completion + extra_reasoning
        usage["total_tokens"] = combined_total if combined_total > 0 else extracted_total

    raw_prompt_details = usage.get("prompt_tokens_details")
    prompt_details = dict(raw_prompt_details) if isinstance(raw_prompt_details, dict) else {}
    if _is_missing_or_zero(prompt_details.get("cached_tokens")):
        prompt_details["cached_tokens"] = cached_count
    if cache_creation_count > 0 and _is_missing_or_zero(usage.get("cache_creation_input_tokens")):
        usage["cache_creation_input_tokens"] = cache_creation_count
    usage["prompt_tokens_details"] = prompt_details

    if reasoning_count > 0:
        raw_comp_details = usage.get("completion_tokens_details")
        comp_details = dict(raw_comp_details) if isinstance(raw_comp_details, dict) else {}
        if _is_missing_or_zero(comp_details.get("reasoning_tokens")):
            comp_details["reasoning_tokens"] = reasoning_count
        usage["completion_tokens_details"] = comp_details

    if cost_result is not None:
        usage["cost"] = _finite_nonneg_usd(cost_result.cost_usd)
        usage["cost_source"] = cost_result.cost_source

    result = dict(data)
    result["usage"] = usage
    return result


def builtin_default_pricing() -> PricingTable:
    """Return an empty PricingTable so no fabricated default rates are assumed."""
    return PricingTable()
