"""Opt-in bundled reference pricing catalog and strict offline feed parser."""

from __future__ import annotations

from typing import Any

from minusgateway.pricing import ModelPriceSpec, PricingTable

PRICING_CATALOG_VERSION: str = "2026-12-20"

_ALLOWED_FEED_KEYS = frozenset({"version", "models"})
_REQUIRED_MODEL_KEYS = frozenset({"input_per_1m", "output_per_1m", "source"})
_ALLOWED_MODEL_KEYS = frozenset(
    {
        "input_per_1m",
        "output_per_1m",
        "cached_input_per_1m",
        "source",
        "cache_creation_5m_per_1m",
        "cache_creation_1h_per_1m",
        "reasoning_output_per_1m",
        "batch_discount_bps",
        "min_cache_tokens",
        "effective_from",
        "currency",
    }
)

BUNDLED_REFERENCE_PRICING: dict[str, ModelPriceSpec] = {
    # Verified against live Cloudflare neuron metering: 1000 neurons = $0.011.
    "cloudflare:@cf/qwen/qwen2.5-coder-32b-instruct": ModelPriceSpec(
        input_per_1m=0.66,
        output_per_1m=1.00,
        source="exact",
    ),
    # Published API reference rate.
    "nvidia:nvidia/nemotron-3.5-super-vl-120b-a12b": ModelPriceSpec(
        input_per_1m=0.15,
        output_per_1m=0.50,
        cached_input_per_1m=0.03,
        source="estimated",
    ),
}

# Rationale: Keep BUNDLED_REFERENCE_PRICING limited to the two original entries
# for backward compatibility while exposing widely documented standard tiers
# in EXTENDED_REFERENCE_PRICING clearly marked source="estimated".
EXTENDED_REFERENCE_PRICING: dict[str, ModelPriceSpec] = {
    **BUNDLED_REFERENCE_PRICING,
    # OpenAI widely documented standard tiers (50% batch discount).
    "openai:gpt-4o": ModelPriceSpec(
        input_per_1m=2.50,
        output_per_1m=10.00,
        cached_input_per_1m=1.25,
        batch_discount_bps=5000,
        min_cache_tokens=1024,
        source="estimated",
    ),
    "openai:gpt-4o-mini": ModelPriceSpec(
        input_per_1m=0.15,
        output_per_1m=0.60,
        cached_input_per_1m=0.075,
        batch_discount_bps=5000,
        min_cache_tokens=1024,
        source="estimated",
    ),
    "openai:gpt-4.1": ModelPriceSpec(
        input_per_1m=2.00,
        output_per_1m=8.00,
        cached_input_per_1m=0.50,
        batch_discount_bps=5000,
        min_cache_tokens=1024,
        source="estimated",
    ),
    "openai:gpt-4.1-mini": ModelPriceSpec(
        input_per_1m=0.40,
        output_per_1m=1.60,
        cached_input_per_1m=0.10,
        batch_discount_bps=5000,
        min_cache_tokens=1024,
        source="estimated",
    ),
    "openai:gpt-4.1-nano": ModelPriceSpec(
        input_per_1m=0.10,
        output_per_1m=0.40,
        cached_input_per_1m=0.025,
        batch_discount_bps=5000,
        min_cache_tokens=1024,
        source="estimated",
    ),
    "openai:o3": ModelPriceSpec(
        input_per_1m=2.00,
        output_per_1m=8.00,
        cached_input_per_1m=0.50,
        batch_discount_bps=5000,
        min_cache_tokens=1024,
        source="estimated",
    ),
    "openai:o3-mini": ModelPriceSpec(
        input_per_1m=1.10,
        output_per_1m=4.40,
        cached_input_per_1m=0.55,
        batch_discount_bps=5000,
        min_cache_tokens=1024,
        source="estimated",
    ),
    "openai:o4-mini": ModelPriceSpec(
        input_per_1m=1.10,
        output_per_1m=4.40,
        cached_input_per_1m=0.275,
        batch_discount_bps=5000,
        min_cache_tokens=1024,
        source="estimated",
    ),
    # Anthropic widely documented standard tiers (1.25x 5m write, 2.0x 1h write, 50% batch).
    "anthropic:claude-opus-4": ModelPriceSpec(
        input_per_1m=15.00,
        output_per_1m=75.00,
        cached_input_per_1m=1.50,
        cache_creation_5m_per_1m=18.75,
        cache_creation_1h_per_1m=30.00,
        batch_discount_bps=5000,
        min_cache_tokens=1024,
        source="estimated",
    ),
    "anthropic:claude-sonnet-4": ModelPriceSpec(
        input_per_1m=3.00,
        output_per_1m=15.00,
        cached_input_per_1m=0.30,
        cache_creation_5m_per_1m=3.75,
        cache_creation_1h_per_1m=6.00,
        batch_discount_bps=5000,
        min_cache_tokens=1024,
        source="estimated",
    ),
    "anthropic:claude-3-7-sonnet-20250219": ModelPriceSpec(
        input_per_1m=3.00,
        output_per_1m=15.00,
        cached_input_per_1m=0.30,
        cache_creation_5m_per_1m=3.75,
        cache_creation_1h_per_1m=6.00,
        batch_discount_bps=5000,
        min_cache_tokens=1024,
        source="estimated",
    ),
    "anthropic:claude-3-5-sonnet-20241022": ModelPriceSpec(
        input_per_1m=3.00,
        output_per_1m=15.00,
        cached_input_per_1m=0.30,
        cache_creation_5m_per_1m=3.75,
        cache_creation_1h_per_1m=6.00,
        batch_discount_bps=5000,
        min_cache_tokens=1024,
        source="estimated",
    ),
    "anthropic:claude-3-5-haiku-20241022": ModelPriceSpec(
        input_per_1m=0.80,
        output_per_1m=4.00,
        cached_input_per_1m=0.08,
        cache_creation_5m_per_1m=1.00,
        cache_creation_1h_per_1m=1.60,
        batch_discount_bps=5000,
        min_cache_tokens=2048,
        source="estimated",
    ),
    # Gemini widely documented standard tiers (50% batch discount).
    "gemini:gemini-2.5-pro": ModelPriceSpec(
        input_per_1m=1.25,
        output_per_1m=10.00,
        cached_input_per_1m=0.3125,
        batch_discount_bps=5000,
        min_cache_tokens=2048,
        source="estimated",
    ),
    "gemini:gemini-2.5-flash": ModelPriceSpec(
        input_per_1m=0.30,
        output_per_1m=2.50,
        cached_input_per_1m=0.075,
        batch_discount_bps=5000,
        min_cache_tokens=1024,
        source="estimated",
    ),
    "gemini:gemini-2.5-flash-lite": ModelPriceSpec(
        input_per_1m=0.10,
        output_per_1m=0.40,
        cached_input_per_1m=0.025,
        batch_discount_bps=5000,
        min_cache_tokens=1024,
        source="estimated",
    ),
    "gemini:gemini-2.0-flash": ModelPriceSpec(
        input_per_1m=0.10,
        output_per_1m=0.40,
        cached_input_per_1m=0.025,
        batch_discount_bps=5000,
        min_cache_tokens=1024,
        source="estimated",
    ),
}

_EXTENDED_REFERENCE_TABLE = PricingTable(EXTENDED_REFERENCE_PRICING)


def load_bundled_reference_pricing() -> PricingTable:
    """Return an opt-in PricingTable seeded with curated reference pricing entries."""
    return PricingTable(BUNDLED_REFERENCE_PRICING)


def load_reference_pricing() -> PricingTable:
    """Return an opt-in PricingTable seeded with all bundled and extended reference tiers."""
    return PricingTable(EXTENDED_REFERENCE_PRICING)


def lookup_reference_price(provider: str, model: str) -> ModelPriceSpec | None:
    """Lookup a reference ModelPriceSpec by provider and model, stripping any 'models/' prefix."""
    found = _EXTENDED_REFERENCE_TABLE.lookup(provider, model)
    if found is not None:
        return found
    norm_model = (model or "").strip()
    if norm_model.lower().startswith("models/"):
        return _EXTENDED_REFERENCE_TABLE.lookup(provider, norm_model[7:])
    return None


def parse_pricing_feed_json(raw: dict[str, Any]) -> PricingTable:
    """Validate and parse an offline pricing feed dict into a PricingTable."""
    if not isinstance(raw, dict):
        raise ValueError("Pricing feed must be a JSON object.")

    unknown_top_keys = set(raw.keys()) - _ALLOWED_FEED_KEYS
    if unknown_top_keys:
        extras = ", ".join(sorted(str(k) for k in unknown_top_keys))
        raise ValueError(f"Unexpected top-level pricing feed keys: {extras}.")

    missing_top_keys = _ALLOWED_FEED_KEYS - set(raw.keys())
    if missing_top_keys:
        missing = ", ".join(sorted(missing_top_keys))
        raise ValueError(f"Missing required top-level pricing feed keys: {missing}.")

    version = raw["version"]
    if not isinstance(version, str) or not version.strip():
        raise ValueError("Pricing feed 'version' must be a non-empty string.")

    models = raw["models"]
    if not isinstance(models, dict):
        raise ValueError("Pricing feed 'models' must be a dict.")

    specs: dict[str, ModelPriceSpec] = {}
    for key, entry in models.items():
        if not isinstance(key, str) or not key.strip():
            raise ValueError("Pricing feed model keys must be non-empty strings.")
        if not isinstance(entry, dict):
            raise ValueError(f"Pricing feed entry for {key!r} must be a dict.")

        unknown_entry_keys = set(entry.keys()) - _ALLOWED_MODEL_KEYS
        if unknown_entry_keys:
            extras = ", ".join(sorted(str(k) for k in unknown_entry_keys))
            raise ValueError(
                f"Unexpected keys in pricing feed entry for {key!r}: {extras}."
            )

        missing_entry_keys = _REQUIRED_MODEL_KEYS - set(entry.keys())
        if missing_entry_keys:
            missing = ", ".join(sorted(missing_entry_keys))
            raise ValueError(
                f"Missing required keys in pricing feed entry for {key!r}: {missing}."
            )

        specs[key] = ModelPriceSpec(
            input_per_1m=entry["input_per_1m"],
            output_per_1m=entry["output_per_1m"],
            cached_input_per_1m=entry.get("cached_input_per_1m"),
            source=entry["source"],
            cache_creation_5m_per_1m=entry.get("cache_creation_5m_per_1m"),
            cache_creation_1h_per_1m=entry.get("cache_creation_1h_per_1m"),
            reasoning_output_per_1m=entry.get("reasoning_output_per_1m"),
            batch_discount_bps=entry.get("batch_discount_bps", 0),
            min_cache_tokens=entry.get("min_cache_tokens", 0),
            effective_from=entry.get("effective_from", ""),
            currency=entry.get("currency", "USD"),
        )

    return PricingTable(specs)
