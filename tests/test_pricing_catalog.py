"""Unit tests for pricing CostResult, merge, enrich_usage_dict, and pricing_catalog."""

from __future__ import annotations

import copy
import math
from typing import Any

import pytest

from minusgateway.pricing import (
    CostResult,
    ModelPriceSpec,
    PricingTable,
    builtin_default_pricing,
    enrich_usage_dict,
)
from minusgateway.pricing_catalog import (
    BUNDLED_REFERENCE_PRICING,
    PRICING_CATALOG_VERSION,
    load_bundled_reference_pricing,
    parse_pricing_feed_json,
)


def test_model_price_spec_source_validation() -> None:
    assert ModelPriceSpec().source == "exact"
    assert ModelPriceSpec(source="estimated").source == "estimated"
    assert ModelPriceSpec(source="free").source == "free"

    for bad_source in ("unknown", "EXACT", " exact ", "", None, 123, True):
        with pytest.raises(ValueError):
            ModelPriceSpec(source=bad_source)  # type: ignore[arg-type]


def test_compute_cost_sources_and_backwards_compat() -> None:
    table = PricingTable(
        {
            "provider-a:exact-model": ModelPriceSpec(
                input_per_1m=2.0,
                output_per_1m=4.0,
                cached_input_per_1m=0.5,
                source="exact",
            ),
            "provider-b:estimated-model": ModelPriceSpec(
                input_per_1m=1.0,
                output_per_1m=3.0,
                source="estimated",
            ),
            "provider-c:free-model": ModelPriceSpec(
                input_per_1m=0.0,
                output_per_1m=0.0,
                source="free",
            ),
            "provider-c:free-override": ModelPriceSpec(
                input_per_1m=5.0,
                output_per_1m=10.0,
                source="free",
            ),
            "provider-d:zero-exact": ModelPriceSpec(
                input_per_1m=0.0,
                output_per_1m=0.0,
                source="exact",
            ),
        }
    )

    exact = table.compute_cost(
        "provider-a",
        "exact-model",
        prompt_tokens=1000,
        completion_tokens=500,
        cached_tokens=400,
    )
    # 600 * 2 + 400 * 0.5 + 500 * 4 = 3400 / 1_000_000 = 0.0034
    assert exact == CostResult(cost_usd=0.0034, cost_source="exact")
    assert math.isclose(
        table.compute_cost_usd(
            "provider-a",
            "exact-model",
            prompt_tokens=1000,
            completion_tokens=500,
            cached_tokens=400,
        ),
        exact.cost_usd,
        rel_tol=0.0,
        abs_tol=1e-12,
    )

    estimated = table.compute_cost(
        "provider-b",
        "estimated-model",
        prompt_tokens=1000,
        completion_tokens=1000,
    )
    assert estimated == CostResult(cost_usd=0.004, cost_source="estimated")

    free = table.compute_cost(
        "provider-c",
        "free-model",
        prompt_tokens=1000,
        completion_tokens=1000,
    )
    assert free == CostResult(cost_usd=0.0, cost_source="free")

    free_override = table.compute_cost(
        "provider-c",
        "free-override",
        prompt_tokens=1000,
        completion_tokens=1000,
    )
    assert free_override == CostResult(cost_usd=0.0, cost_source="free")

    zero_exact = table.compute_cost(
        "provider-d",
        "zero-exact",
        prompt_tokens=1000,
        completion_tokens=1000,
    )
    assert zero_exact == CostResult(cost_usd=0.0, cost_source="exact")

    unconfigured = table.compute_cost(
        "missing-provider",
        "missing-model",
        prompt_tokens=1000,
        completion_tokens=1000,
    )
    assert unconfigured == CostResult(cost_usd=0.0, cost_source="unconfigured")
    assert (
        table.compute_cost_usd(
            "missing-provider",
            "missing-model",
            prompt_tokens=1000,
            completion_tokens=1000,
        )
        == 0.0
    )


def test_pricing_table_merge_precedence_and_immutability() -> None:
    base_only = ModelPriceSpec(input_per_1m=1.0, output_per_1m=2.0, source="estimated")
    base_shared = ModelPriceSpec(input_per_1m=3.0, output_per_1m=6.0, source="estimated")
    overlay_shared = ModelPriceSpec(input_per_1m=9.0, output_per_1m=18.0, source="exact")
    overlay_only = ModelPriceSpec(input_per_1m=0.0, output_per_1m=0.0, source="free")

    base = PricingTable(
        {
            "base:only": base_only,
            "shared:model": base_shared,
            "shared:*": ModelPriceSpec(input_per_1m=4.0, output_per_1m=8.0),
        }
    )
    overlay = PricingTable(
        {
            "SHARED:MODEL": overlay_shared,
            "overlay:only": overlay_only,
        }
    )

    merged = base.merge(overlay)

    assert merged.lookup("base", "only") == base_only
    assert merged.lookup("shared", "model") == overlay_shared
    assert merged.lookup("overlay", "only") == overlay_only
    assert merged.lookup("shared", "other") == ModelPriceSpec(
        input_per_1m=4.0,
        output_per_1m=8.0,
    )
    # Neither base nor overlay was mutated.
    assert base.lookup("shared", "model") == base_shared
    assert base.lookup("overlay", "only") is None
    assert overlay.lookup("base", "only") is None

    with pytest.raises(ValueError):
        base.merge({})  # type: ignore[arg-type]


def test_enrich_usage_dict_no_usage_and_no_signal_does_not_create_usage() -> None:
    original: dict[str, Any] = {"id": "resp-1", "choices": []}
    snapshot = copy.deepcopy(original)

    enriched = enrich_usage_dict(
        original,
        prompt_tokens=0,
        completion_tokens=0,
        cached_tokens=0,
        reasoning_tokens=0,
        cost_result=None,
    )

    assert enriched == original
    assert enriched is not original
    assert "usage" not in enriched
    assert original == snapshot


def test_enrich_usage_dict_creates_usage_when_signal_present() -> None:
    original: dict[str, Any] = {"id": "resp-2", "choices": [{"index": 0}]}
    enriched = enrich_usage_dict(
        original,
        prompt_tokens=120,
        completion_tokens=30,
        cached_tokens=20,
        reasoning_tokens=10,
        cost_result=CostResult(0.00123, "exact"),
    )

    assert "usage" not in original
    assert enriched["usage"] == {
        "prompt_tokens": 120,
        "completion_tokens": 30,
        "total_tokens": 150,
        "prompt_tokens_details": {"cached_tokens": 20},
        "completion_tokens_details": {"reasoning_tokens": 10},
        "cost": 0.00123,
        "cost_source": "exact",
    }

    cost_only = enrich_usage_dict(
        original,
        prompt_tokens=0,
        completion_tokens=0,
        cost_result=CostResult(0.0, "unconfigured"),
    )
    assert "usage" not in original
    assert cost_only["usage"] == {
        "prompt_tokens_details": {"cached_tokens": 0},
        "cost": 0.0,
        "cost_source": "unconfigured",
    }


def test_enrich_usage_dict_preserves_upstream_fields_and_does_not_mutate() -> None:
    original: dict[str, Any] = {
        "id": "resp-3",
        "usage": {
            "prompt_tokens": 100,
            "completion_tokens": 0,
            "total_tokens": 0,
            "neurons": 42,
            "prompt_tokens_details": {
                "cached_tokens": 40,
                "audio_tokens": 7,
            },
            "completion_tokens_details": {
                "accepted_prediction_tokens": 5,
            },
        },
    }
    snapshot = copy.deepcopy(original)

    enriched = enrich_usage_dict(
        original,
        prompt_tokens=999,
        completion_tokens=50,
        cached_tokens=10,
        reasoning_tokens=12,
        cost_result=CostResult(0.02, "estimated"),
    )

    # Original and nested dicts remain untouched.
    assert original == snapshot
    assert enriched["usage"] is not original["usage"]
    assert (
        enriched["usage"]["prompt_tokens_details"]
        is not original["usage"]["prompt_tokens_details"]
    )
    assert (
        enriched["usage"]["completion_tokens_details"]
        is not original["usage"]["completion_tokens_details"]
    )

    assert enriched["usage"] == {
        "prompt_tokens": 100,
        "completion_tokens": 50,
        "total_tokens": 150,
        "neurons": 42,
        "prompt_tokens_details": {
            "cached_tokens": 40,
            "audio_tokens": 7,
        },
        "completion_tokens_details": {
            "accepted_prediction_tokens": 5,
            "reasoning_tokens": 12,
        },
        "cost": 0.02,
        "cost_source": "estimated",
    }


def test_enrich_usage_dict_preserves_nonzero_total_and_reasoning_and_omits_zero_reasoning() -> None:
    original: dict[str, Any] = {
        "usage": {
            "prompt_tokens": 80,
            "completion_tokens": 20,
            "total_tokens": 105,
            "completion_tokens_details": {"reasoning_tokens": 15},
        }
    }
    enriched = enrich_usage_dict(
        original,
        prompt_tokens=10,
        completion_tokens=5,
        cached_tokens=0,
        reasoning_tokens=3,
    )
    assert enriched["usage"]["prompt_tokens"] == 80
    assert enriched["usage"]["completion_tokens"] == 20
    assert enriched["usage"]["total_tokens"] == 105
    assert enriched["usage"]["prompt_tokens_details"] == {"cached_tokens": 0}
    assert enriched["usage"]["completion_tokens_details"] == {"reasoning_tokens": 15}
    assert "cost" not in enriched["usage"]
    assert "cost_source" not in enriched["usage"]

    no_reasoning = enrich_usage_dict(
        {"usage": {"prompt_tokens": 10, "completion_tokens": 5}},
        prompt_tokens=10,
        completion_tokens=5,
        cached_tokens=0,
        reasoning_tokens=0,
    )
    assert "completion_tokens_details" not in no_reasoning["usage"]
    assert no_reasoning["usage"]["total_tokens"] == 15
    assert no_reasoning["usage"]["prompt_tokens_details"] == {"cached_tokens": 0}


def test_bundled_reference_pricing_and_empty_builtin_default() -> None:
    assert isinstance(PRICING_CATALOG_VERSION, str)
    assert PRICING_CATALOG_VERSION == "2026-12-20"

    assert set(BUNDLED_REFERENCE_PRICING.keys()) == {
        "cloudflare:@cf/qwen/qwen2.5-coder-32b-instruct",
        "nvidia:nvidia/nemotron-3.5-super-vl-120b-a12b",
    }

    defaults = builtin_default_pricing()
    assert defaults.entries == {}
    assert defaults.compute_cost(
        "cloudflare",
        "@cf/qwen/qwen2.5-coder-32b-instruct",
        prompt_tokens=1000,
        completion_tokens=1000,
    ) == CostResult(0.0, "unconfigured")

    table = load_bundled_reference_pricing()
    cf_cost = table.compute_cost(
        "cloudflare",
        "@cf/qwen/qwen2.5-coder-32b-instruct",
        prompt_tokens=1_000_000,
        completion_tokens=1_000_000,
    )
    assert cf_cost == CostResult(1.66, "exact")

    nv_cost = table.compute_cost(
        "nvidia",
        "nvidia/nemotron-3.5-super-vl-120b-a12b",
        prompt_tokens=1_000_000,
        completion_tokens=1_000_000,
        cached_tokens=500_000,
    )
    # 500k * 0.15 + 500k * 0.03 + 1M * 0.50 = 0.075 + 0.015 + 0.50 = 0.59
    assert nv_cost == CostResult(0.59, "estimated")


def test_parse_pricing_feed_json_valid() -> None:
    feed = {
        "version": "2026-12-20",
        "models": {
            "provider:exact-model": {
                "input_per_1m": 1.25,
                "output_per_1m": 2.5,
                "cached_input_per_1m": 0.25,
                "source": "exact",
            },
            "provider:no-cache-key": {
                "input_per_1m": 0.5,
                "output_per_1m": 1.0,
                "source": "estimated",
            },
            "provider:null-cache": {
                "input_per_1m": 0.0,
                "output_per_1m": 0.0,
                "cached_input_per_1m": None,
                "source": "free",
            },
        },
    }

    table = parse_pricing_feed_json(feed)
    assert table.compute_cost(
        "provider",
        "exact-model",
        prompt_tokens=1_000_000,
        completion_tokens=1_000_000,
        cached_tokens=500_000,
    ) == CostResult(3.25, "exact")
    assert table.compute_cost(
        "provider",
        "no-cache-key",
        prompt_tokens=1_000_000,
        completion_tokens=1_000_000,
    ) == CostResult(1.5, "estimated")
    assert table.compute_cost(
        "provider",
        "null-cache",
        prompt_tokens=1000,
        completion_tokens=1000,
    ) == CostResult(0.0, "free")


@pytest.mark.parametrize(
    "bad_feed",
    [
        "not-a-dict",
        [],
        None,
        {},
        {"version": "2026-12-20"},
        {"models": {}},
        {"version": "", "models": {}},
        {"version": "   ", "models": {}},
        {"version": 123, "models": {}},
        {"version": "2026-12-20", "models": []},
        {"version": "2026-12-20", "models": {}, "extra": True},
        {"version": "2026-12-20", "models": {"": {"input_per_1m": 1.0, "output_per_1m": 2.0, "source": "exact"}}},
        {"version": "2026-12-20", "models": {"m": "not-a-dict"}},
        {"version": "2026-12-20", "models": {"m": {"input_per_1m": 1.0, "output_per_1m": 2.0}}},
        {"version": "2026-12-20", "models": {"m": {"input_per_1m": 1.0, "output_per_1m": 2.0, "source": "guess"}}},
        {"version": "2026-12-20", "models": {"m": {"input_per_1m": 1.0, "output_per_1m": 2.0, "source": "exact", "extra": 1}}},
        {"version": "2026-12-20", "models": {"m": {"input_per_1m": -0.1, "output_per_1m": 2.0, "source": "exact"}}},
        {"version": "2026-12-20", "models": {"m": {"input_per_1m": 1.0, "output_per_1m": -1.0, "source": "exact"}}},
        {"version": "2026-12-20", "models": {"m": {"input_per_1m": 1.0, "output_per_1m": 2.0, "cached_input_per_1m": -0.5, "source": "exact"}}},
        {"version": "2026-12-20", "models": {"m": {"input_per_1m": float("nan"), "output_per_1m": 2.0, "source": "exact"}}},
        {"version": "2026-12-20", "models": {"m": {"input_per_1m": 1.0, "output_per_1m": float("inf"), "source": "exact"}}},
        {"version": "2026-12-20", "models": {"m": {"input_per_1m": 1.0, "output_per_1m": 2.0, "cached_input_per_1m": float("-inf"), "source": "exact"}}},
        {"version": "2026-12-20", "models": {"m": {"input_per_1m": True, "output_per_1m": 2.0, "source": "exact"}}},
        {"version": "2026-12-20", "models": {"m": {"input_per_1m": 1.0, "output_per_1m": False, "source": "exact"}}},
        {"version": "2026-12-20", "models": {"m": {"input_per_1m": 1.0, "output_per_1m": 2.0, "cached_input_per_1m": True, "source": "exact"}}},
        {"version": "2026-12-20", "models": {"m": {"input_per_1m": "1.0", "output_per_1m": 2.0, "source": "exact"}}},
    ],
)
def test_parse_pricing_feed_json_rejects_invalid_inputs(bad_feed: Any) -> None:
    with pytest.raises(ValueError):
        parse_pricing_feed_json(bad_feed)
