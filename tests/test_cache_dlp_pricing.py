"""Unit tests for response_cache, dlp, and pricing modules."""

from __future__ import annotations

import math
import threading
import time

import pytest

from minusgateway.dlp import redact_payload, redact_text
from minusgateway.pricing import ModelPriceSpec, PricingTable, builtin_default_pricing
from minusgateway.response_cache import ExactResponseCache, build_cache_key, should_use_cache


class _FakeClock:
    def __init__(self, start: float = 100.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


# --- Response Cache ---


def test_build_cache_key_is_deterministic_and_excludes_transient_fields() -> None:
    base_payload = {
        "model": "gpt-4o-mini",
        "messages": [{"role": "user", "content": "hello"}],
        "temperature": 0,
        "top_p": 1.0,
        "tools": [{"type": "function", "function": {"name": "ping"}}],
        "tool_choice": "auto",
        "response_format": {"type": "json_object"},
        "max_tokens": 128,
        "max_completion_tokens": 128,
        "stop": ["END"],
        "n": 1,
        "seed": 42,
        "user": "alice",
        "stream": False,
        "request_id": "req-1",
        "metadata": {"trace": "a"},
    }
    variant_payload = {
        "seed": 42,
        "n": 1,
        "stop": ["END"],
        "max_completion_tokens": 128,
        "max_tokens": 128,
        "response_format": {"type": "json_object"},
        "tool_choice": "auto",
        "tools": [{"function": {"name": "ping"}, "type": "function"}],
        "top_p": 1.0,
        "temperature": 0,
        "messages": [{"content": "hello", "role": "user"}],
        "model": "alias-name",
        "user": "bob",
        "stream": True,
        "stream_options": {"include_usage": True},
        "request_id": "req-2",
        "idempotency_key": "idem-2",
        "metadata": {"trace": "b"},
    }

    k1 = build_cache_key("openai/gpt-4o-mini", base_payload, namespace="tenant-a")
    k2 = build_cache_key("openai/gpt-4o-mini", variant_payload, namespace="tenant-a")
    assert k1 == k2
    assert len(k1) == 64


def test_build_cache_key_isolates_namespaces_models_and_generation_params() -> None:
    payload = {"messages": [{"role": "user", "content": "hi"}], "temperature": 0}
    k_a = build_cache_key("model-x", payload, namespace="tenant-a")
    k_b = build_cache_key("model-x", payload, namespace="tenant-b")
    k_m = build_cache_key("model-y", payload, namespace="tenant-a")
    k_spoof = build_cache_key(
        "model-x",
        {**payload, "namespace": "tenant-b"},
        namespace="tenant-a",
    )
    k_seed = build_cache_key("model-x", {**payload, "seed": 7}, namespace="tenant-a")
    k_input = build_cache_key(
        "model-x",
        {"input": "hi", "temperature": 0},
        namespace="tenant-a",
    )

    assert len({k_a, k_b, k_m, k_spoof, k_seed, k_input}) == 6


@pytest.mark.parametrize(
    ("enabled", "payload", "header", "expected"),
    [
        (False, {"temperature": 0}, "on", False),
        (True, {"temperature": 0, "stream": True}, "on", False),
        (True, {"temperature": 0, "stream": 1}, None, False),
        (True, {"temperature": 0}, "off", False),
        (True, {"temperature": 0}, "NO", False),
        (True, {"temperature": 0}, " false ", False),
        (True, {"temperature": 0}, "0", False),
        (True, {"temperature": 0.9}, "on", True),
        (True, {"temperature": 0.9}, "YES", True),
        (True, {"temperature": 0.9}, " true ", True),
        (True, {"temperature": 0.9}, "1", True),
        (True, {"temperature": 0}, None, True),
        (True, {"temperature": 0.0}, None, True),
        (True, {"temperature": False}, None, False),
        (True, {"temperature": 0.5}, None, False),
        (True, {"temperature": "0"}, None, False),
        (True, {}, None, False),
        (True, {"temperature": 0}, "unknown", True),
    ],
)
def test_should_use_cache_rules(
    enabled: bool,
    payload: dict[str, object],
    header: str | None,
    expected: bool,
) -> None:
    assert should_use_cache(payload, cache_header=header, enabled=enabled) is expected


def test_cache_ttl_expiry_and_stats() -> None:
    clock = _FakeClock()
    cache = ExactResponseCache(max_entries=4, ttl_seconds=10.0, clock=clock)

    assert cache.get("missing") is None
    assert cache.set("k1", {"choices": [{"text": "ok"}]}, status_code=200) is True
    assert cache.get("k1") == ({"choices": [{"text": "ok"}]}, 200)

    clock.advance(9.9)
    assert cache.get("k1") is not None

    clock.advance(0.1)
    assert cache.get("k1") is None
    assert cache.stats() == {"hits": 2, "misses": 2, "entries": 0, "evictions": 0}


def test_cache_lru_eviction_order() -> None:
    clock = _FakeClock()
    cache = ExactResponseCache(max_entries=2, ttl_seconds=60.0, clock=clock)

    assert cache.set("k1", {"id": 1}) is True
    assert cache.set("k2", {"id": 2}) is True
    # Touch k1 so k2 becomes least recently used.
    assert cache.get("k1") == ({"id": 1}, 200)
    assert cache.set("k3", {"id": 3}) is True

    assert cache.get("k2") is None
    assert cache.get("k1") == ({"id": 1}, 200)
    assert cache.get("k3") == ({"id": 3}, 200)
    assert cache.stats() == {"hits": 3, "misses": 1, "entries": 2, "evictions": 1}


def test_cache_purges_expired_before_lru_evicting_live_entry() -> None:
    clock = _FakeClock()
    cache = ExactResponseCache(max_entries=2, ttl_seconds=5.0, clock=clock)

    assert cache.set("k1", {"id": 1}) is True
    clock.advance(3.0)
    assert cache.set("k2", {"id": 2}) is True
    clock.advance(2.5)  # k1 expired, k2 still live
    assert cache.set("k3", {"id": 3}) is True

    assert cache.get("k2") == ({"id": 2}, 200)
    assert cache.get("k3") == ({"id": 3}, 200)
    assert cache.stats()["evictions"] == 0
    assert cache.stats()["entries"] == 2


def test_cache_status_code_size_limit_and_mutation_isolation() -> None:
    cache = ExactResponseCache(max_entries=4, ttl_seconds=60.0, max_entry_bytes=64)

    assert cache.set("err", {"error": "boom"}, status_code=500) is False
    assert cache.set("big", {"data": "x" * 100}, status_code=200) is False
    assert cache.set("nan", {"v": float("nan")}, status_code=200) is False
    assert cache.stats()["entries"] == 0

    original = {"nested": {"items": [1, 2, 3]}}
    assert cache.set("ok", original, status_code=200) is True
    original["nested"]["items"].append(99)

    fetched = cache.get("ok")
    assert fetched is not None
    body, status = fetched
    assert status == 200
    assert body == {"nested": {"items": [1, 2, 3]}}
    body["nested"]["items"].append(42)

    refetched = cache.get("ok")
    assert refetched == ({"nested": {"items": [1, 2, 3]}}, 200)

    cache.clear()
    assert cache.stats()["entries"] == 0
    assert cache.get("ok") is None


def test_cache_validation_and_thread_safety() -> None:
    with pytest.raises(ValueError):
        ExactResponseCache(max_entries=-1)
    with pytest.raises(ValueError):
        ExactResponseCache(ttl_seconds=-0.5)
    with pytest.raises(ValueError):
        ExactResponseCache(ttl_seconds=float("inf"))
    with pytest.raises(ValueError):
        ExactResponseCache(max_entry_bytes=-1)

    cache = ExactResponseCache(max_entries=64, ttl_seconds=60.0)
    errors: list[Exception] = []

    def worker(worker_id: int) -> None:
        try:
            for i in range(50):
                key = f"w{worker_id}-k{i % 10}"
                cache.set(key, {"w": worker_id, "i": i})
                cache.get(key)
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(idx,)) for idx in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert errors == []
    stats = cache.stats()
    assert stats["entries"] <= 64
    assert stats["hits"] + stats["misses"] == 300


# --- DLP ---


def test_dlp_redacts_pii_and_secrets_with_accurate_counts() -> None:
    aws_key = "AKIA" + "IOSFODNN7EXAMPLE"
    temp_aws = "ASIA" + "1234567890ABCDEF"
    api_key = "sk-proj-" + "AbCdEfGhIjKlMnOpQrStUv1234"
    sample = (
        "Email alice.smith+tag@example.co.uk, SSN 123-45-6789, "
        "Visa 4111-1111-1111-1111, Amex 3782 822463 10005, "
        "US (415) 555-1234, Intl +44 20 7946 0958, "
        f"AWS {aws_key} and {temp_aws}, "
        f"Token {api_key}, Auth Bearer mysecrettokenvalue123, "
        "Custom super_secret_custom_value_99"
    )
    redacted, counts = redact_text(sample, known_secrets=["super_secret_custom_value_99"])

    assert "[REDACTED_EMAIL]" in redacted
    assert "alice.smith+tag@example.co.uk" not in redacted
    assert "[REDACTED_SSN]" in redacted
    assert "123-45-6789" not in redacted
    assert redacted.count("[REDACTED_CARD]") == 2
    assert "4111-1111-1111-1111" not in redacted
    assert "3782 822463 10005" not in redacted
    assert redacted.count("[REDACTED_PHONE]") == 2
    assert "(415) 555-1234" not in redacted
    assert "+44 20 7946 0958" not in redacted
    assert redacted.count("[REDACTED_SECRET]") == 2
    assert aws_key not in redacted
    assert temp_aws not in redacted
    assert api_key not in redacted
    assert "mysecrettokenvalue123" not in redacted
    assert "super_secret_custom_value_99" not in redacted

    assert counts == {"email": 1, "ssn": 1, "card": 2, "phone": 2, "secret": 5}


def test_dlp_does_not_false_positive_on_non_luhn_or_plain_numbers() -> None:
    text = (
        "Invalid card 4111-1111-1111-1112, order 1234567890123456, "
        "all zeros 0000-0000-0000-0000, date 2026-12-19, version 1.2.3.4, "
        "timestamp 1700000000000, hyphenated 1234-5678-9012-3456, "
        "plain id 9876543210, short +123."
    )
    redacted, counts = redact_text(text)
    assert redacted == text
    assert counts == {}


def test_dlp_handles_adjacent_card_and_phone_numbers() -> None:
    text1 = "4111-1111-1111-1111 415-555-1234"
    r1, c1 = redact_text(text1)
    assert r1 == "[REDACTED_CARD] [REDACTED_PHONE]"
    assert c1 == {"card": 1, "phone": 1}

    text2 = "4111 1111 1111 1111 415 555 1234"
    r2, c2 = redact_text(text2)
    assert r2 == "[REDACTED_CARD] [REDACTED_PHONE]"
    assert c2 == {"card": 1, "phone": 1}


def test_dlp_redact_payload_is_recursive_and_non_mutating() -> None:
    payload = {
        "messages": [
            {"role": "user", "content": "Reach me at bob@example.com or 415-555-0199"},
            {"role": "assistant", "content": ("card 4111111111111111", 42, True, None)},
        ],
        "meta": {"secret": "custom_token_value_12345"},
    }
    secret_gen = (s for s in ["custom_token_value_12345"])
    redacted, counts = redact_payload(payload, known_secrets=secret_gen)

    # Original structure must remain completely untouched.
    assert "bob@example.com" in payload["messages"][0]["content"]
    assert "4111111111111111" in payload["messages"][1]["content"][0]
    assert payload["meta"]["secret"] == "custom_token_value_12345"

    assert redacted["messages"][0]["content"] == "Reach me at [REDACTED_EMAIL] or [REDACTED_PHONE]"
    assert redacted["messages"][1]["content"] == ("card [REDACTED_CARD]", 42, True, None)
    assert redacted["meta"]["secret"] == "[REDACTED:CONFIG_KEY]"
    assert counts == {"email": 1, "phone": 1, "card": 1, "secret": 1}


def test_dlp_handles_large_text_without_truncating() -> None:
    padding = "hello world line\n" * 5000  # > 80,000 chars
    secret = "custom_large_payload_secret_xyz"
    text = f"{padding}tail email user@example.com secret {secret}"
    redacted, counts = redact_text(text, known_secrets=[secret])

    assert len(redacted) > 70000
    assert redacted.endswith("tail email [REDACTED_EMAIL] secret [REDACTED:CONFIG_KEY]")
    assert counts == {"email": 1, "secret": 1}


def test_dlp_linear_time_on_adversarial_inputs() -> None:
    adversarial = (
        "1-" * 5000
        + "a@"
        + "b." * 2000
        + "+1 "
        + "1 " * 2000
        + "Bearer "
        + "x" * 2000
    )
    start = time.monotonic()
    redact_text(adversarial)
    elapsed = time.monotonic() - start
    assert elapsed < 1.0


# --- Pricing ---


def test_model_price_spec_validation() -> None:
    spec = ModelPriceSpec(input_per_1m=2, output_per_1m=8, cached_input_per_1m=0.5)
    assert spec.input_per_1m == 2.0
    assert spec.output_per_1m == 8.0
    assert spec.cached_input_per_1m == 0.5

    for bad in (-0.01, float("nan"), float("inf"), float("-inf"), True):
        with pytest.raises(ValueError):
            ModelPriceSpec(input_per_1m=bad)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            ModelPriceSpec(output_per_1m=bad)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            ModelPriceSpec(cached_input_per_1m=bad)  # type: ignore[arg-type]


def test_pricing_table_lookup_precedence() -> None:
    default_spec = ModelPriceSpec(input_per_1m=1.0, output_per_1m=2.0)
    model_prefix_spec = ModelPriceSpec(input_per_1m=3.0, output_per_1m=6.0)
    provider_wild_spec = ModelPriceSpec(input_per_1m=4.0, output_per_1m=8.0)
    scoped_prefix_spec = ModelPriceSpec(input_per_1m=5.0, output_per_1m=10.0)
    model_exact_spec = ModelPriceSpec(input_per_1m=7.0, output_per_1m=14.0)
    scoped_exact_spec = ModelPriceSpec(input_per_1m=9.0, output_per_1m=18.0)

    table = PricingTable(
        {
            "*": default_spec,
            "gpt-4*": model_prefix_spec,
            "openai:*": provider_wild_spec,
            "openai:gpt-4*": scoped_prefix_spec,
            "gpt-4o": model_exact_spec,
            "OpenAI:GPT-4o": scoped_exact_spec,
        }
    )

    assert table.lookup("openai", "gpt-4o") == scoped_exact_spec
    assert table.lookup("azure", "gpt-4o") == model_exact_spec
    assert table.lookup("openai", "gpt-4-turbo") == scoped_prefix_spec
    assert table.lookup("openai", "o3-mini") == provider_wild_spec
    assert table.lookup("azure", "gpt-4-turbo") == model_prefix_spec
    assert table.lookup("other", "custom-model") == default_spec
    assert len(table.entries) == 6


def test_pricing_compute_cost_cached_tokens_and_clamping() -> None:
    table = PricingTable(
        {
            "openai:test-cached": ModelPriceSpec(
                input_per_1m=10.0,
                output_per_1m=20.0,
                cached_input_per_1m=2.0,
            ),
            "openai:test-uncached": ModelPriceSpec(
                input_per_1m=10.0,
                output_per_1m=20.0,
                cached_input_per_1m=None,
            ),
        }
    )

    # 600 uncached * 10 + 400 cached * 2 + 500 output * 20 = 16,800 / 1,000,000 = 0.0168
    cost = table.compute_cost_usd(
        "openai",
        "test-cached",
        prompt_tokens=1000,
        completion_tokens=500,
        cached_tokens=400,
    )
    assert math.isclose(cost, 0.0168, rel_tol=0.0, abs_tol=1e-12)

    # cached_input_per_1m is None -> cached tokens billed once at input_per_1m.
    cost_no_discount = table.compute_cost_usd(
        "openai",
        "test-uncached",
        prompt_tokens=1000,
        completion_tokens=500,
        cached_tokens=400,
    )
    assert math.isclose(cost_no_discount, 0.02, rel_tol=0.0, abs_tol=1e-12)

    # cached_tokens > prompt_tokens is clamped to prompt_tokens (never negative uncached).
    cost_clamped = table.compute_cost_usd(
        "openai",
        "test-cached",
        prompt_tokens=1000,
        completion_tokens=0,
        cached_tokens=1500,
    )
    assert math.isclose(cost_clamped, 0.002, rel_tol=0.0, abs_tol=1e-12)

    # Negative tokens clamp to 0.
    assert (
        table.compute_cost_usd(
            "openai",
            "test-cached",
            prompt_tokens=-100,
            completion_tokens=-50,
            cached_tokens=-10,
        )
        == 0.0
    )

    # Unknown model returns 0.0.
    assert (
        table.compute_cost_usd(
            "unknown",
            "missing",
            prompt_tokens=1000,
            completion_tokens=1000,
        )
        == 0.0
    )


def test_builtin_default_pricing_is_empty() -> None:
    defaults = builtin_default_pricing()
    assert defaults.entries == {}
    assert defaults.lookup("openai", "gpt-4o") is None
    assert (
        defaults.compute_cost_usd(
            "openai",
            "gpt-4o",
            prompt_tokens=1000,
            completion_tokens=1000,
        )
        == 0.0
    )
