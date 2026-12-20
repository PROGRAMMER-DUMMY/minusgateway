"""Opt-in bundled reference pricing catalog and strict offline feed parser."""

from __future__ import annotations

from typing import Any

from minusgateway.pricing import ModelPriceSpec, PricingTable

PRICING_CATALOG_VERSION: str = "2026-12-20"

_ALLOWED_FEED_KEYS = frozenset({"version", "models"})
_REQUIRED_MODEL_KEYS = frozenset({"input_per_1m", "output_per_1m", "source"})
_ALLOWED_MODEL_KEYS = frozenset(
    {"input_per_1m", "output_per_1m", "cached_input_per_1m", "source"}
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


def load_bundled_reference_pricing() -> PricingTable:
    """Return an opt-in PricingTable seeded with curated reference pricing entries."""
    return PricingTable(BUNDLED_REFERENCE_PRICING)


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
        )

    return PricingTable(specs)
