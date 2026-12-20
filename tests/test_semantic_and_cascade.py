"""Unit tests for semantic response cache and cascading complexity router."""

from __future__ import annotations

import math
import threading
from typing import Any

import pytest

from minusgateway.complexity_router import CascadeTierConfig, CascadingModelRouter
from minusgateway.semantic_cache import SemanticResponseCache, cosine_similarity


class _FakeClock:
    def __init__(self, start: float = 100.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def test_cosine_similarity_math_and_edge_cases() -> None:
    assert cosine_similarity([1.0, 2.0, 3.0], [1.0, 2.0, 3.0]) == pytest.approx(1.0)
    assert cosine_similarity([1.0, 2.0, 3.0], [10.0, 20.0, 30.0]) == pytest.approx(1.0)
    assert cosine_similarity([1.0, 0.0], [0.0, 1.0]) == pytest.approx(0.0)
    assert cosine_similarity([1.0, -2.0], [-1.0, 2.0]) == pytest.approx(-1.0)
    assert cosine_similarity([1.0, 1.0], [1.0, 0.0]) == pytest.approx(1.0 / math.sqrt(2.0))
    assert cosine_similarity([1e200, 1e200], [1e-200, 1e-200]) == pytest.approx(1.0)


def test_cosine_similarity_zero_vectors() -> None:
    assert cosine_similarity([0.0, 0.0], [1.0, 2.0]) == 0.0
    assert cosine_similarity([1.0, 2.0], [0.0, 0.0]) == 0.0
    assert cosine_similarity([0.0, 0.0], [0.0, 0.0]) == 0.0


@pytest.mark.parametrize(
    ("vec_a", "vec_b"),
    [
        ([1.0, 2.0], [1.0]),
        ([], []),
        ([1.0], []),
        ([float("nan"), 1.0], [1.0, 1.0]),
        ([float("inf"), 1.0], [1.0, 1.0]),
        ([1.0, float("-inf")], [1.0, 1.0]),
        ([True, 1.0], [1.0, 1.0]),
    ],
)
def test_cosine_similarity_validation_errors(
    vec_a: list[Any],
    vec_b: list[Any],
) -> None:
    with pytest.raises(ValueError):
        cosine_similarity(vec_a, vec_b)


def test_semantic_cache_hit_above_and_miss_below_threshold() -> None:
    cache = SemanticResponseCache(similarity_threshold=0.92)
    stored = cache.store(
        namespace="tenant-a",
        model="gpt-4o-mini",
        embedding=[1.0, 0.0, 0.0],
        response={"choices": [{"message": {"content": "hello"}}]},
        status_code=200,
    )
    assert stored is True

    hit = cache.lookup(
        namespace="tenant-a",
        model="gpt-4o-mini",
        embedding=[0.96, 0.28, 0.0],
    )
    assert hit is not None
    body, status_code, score = hit
    assert body == {"choices": [{"message": {"content": "hello"}}]}
    assert status_code == 200
    assert score == pytest.approx(0.96)

    miss = cache.lookup(
        namespace="tenant-a",
        model="gpt-4o-mini",
        embedding=[0.80, 0.60, 0.0],
    )
    assert miss is None
    assert cache.stats() == {"entries": 1, "hits": 1, "misses": 1, "evictions": 0}


def test_semantic_cache_selects_best_match() -> None:
    cache = SemanticResponseCache(similarity_threshold=0.80)
    assert cache.store(
        namespace="t1",
        model="m1",
        embedding=[0.90, 0.43588989],
        response={"id": "closer-to-0.9"},
    )
    assert cache.store(
        namespace="t1",
        model="m1",
        embedding=[1.0, 0.0],
        response={"id": "exact"},
    )
    hit = cache.lookup(namespace="t1", model="m1", embedding=[0.99, 0.01])
    assert hit is not None
    assert hit[0] == {"id": "exact"}
    assert hit[2] > 0.99


def test_semantic_cache_namespace_and_model_isolation() -> None:
    cache = SemanticResponseCache(similarity_threshold=0.50)
    assert cache.store(
        namespace="tenant-a",
        model="model-a",
        embedding=[1.0, 0.0],
        response={"secret_answer": "tenant-a-only"},
    )

    assert cache.lookup(namespace="tenant-b", model="model-a", embedding=[1.0, 0.0]) is None
    assert cache.lookup(namespace="tenant-a", model="model-b", embedding=[1.0, 0.0]) is None
    assert cache.lookup(namespace="tenant-a", model="model-a", embedding=[1.0, 0.0]) is not None
    assert cache.stats() == {"entries": 1, "hits": 1, "misses": 2, "evictions": 0}


def test_semantic_cache_redacts_secrets_and_pii_before_storage() -> None:
    custom_secret = "custom-tenant-secret-token-987654"
    cache = SemanticResponseCache(
        similarity_threshold=0.90,
        known_secrets=(custom_secret,),
    )
    original = {
        "choices": [
            {
                "message": {
                    "content": (
                        f"email alice@example.com ssn 123-45-6789 "
                        f"api sk-proj-abcdefghijklmnop token {custom_secret}"
                    )
                }
            }
        ]
    }
    assert cache.store(
        namespace="tenant-a",
        model="model-a",
        embedding=[1.0, 0.0],
        response=original,
    )

    # Original caller object is not mutated.
    assert "alice@example.com" in original["choices"][0]["message"]["content"]
    assert custom_secret in original["choices"][0]["message"]["content"]

    hit = cache.lookup(namespace="tenant-a", model="model-a", embedding=[1.0, 0.0])
    assert hit is not None
    cached_text = hit[0]["choices"][0]["message"]["content"]
    assert "alice@example.com" not in cached_text
    assert "123-45-6789" not in cached_text
    assert "sk-proj-abcdefghijklmnop" not in cached_text
    assert custom_secret not in cached_text
    assert "[REDACTED_EMAIL]" in cached_text
    assert "[REDACTED_SSN]" in cached_text
    assert "[REDACTED:SK_KEY]" in cached_text
    assert "[REDACTED:CONFIG_KEY]" in cached_text


def test_semantic_cache_ttl_expiry() -> None:
    clock = _FakeClock(start=10.0)
    cache = SemanticResponseCache(ttl_seconds=30.0, clock=clock)
    assert cache.store(
        namespace="tenant-a",
        model="model-a",
        embedding=[1.0, 0.0],
        response={"ok": True},
    )

    clock.advance(29.9)
    assert cache.lookup(namespace="tenant-a", model="model-a", embedding=[1.0, 0.0]) is not None

    clock.advance(0.1)
    assert cache.lookup(namespace="tenant-a", model="model-a", embedding=[1.0, 0.0]) is None
    assert cache.stats() == {"entries": 0, "hits": 1, "misses": 1, "evictions": 0}


def test_semantic_cache_lru_eviction() -> None:
    cache = SemanticResponseCache(max_entries=2, similarity_threshold=0.95)
    assert cache.store(namespace="t", model="m", embedding=[1.0, 0.0], response={"id": 1})
    assert cache.store(namespace="t", model="m", embedding=[0.0, 1.0], response={"id": 2})

    # Promote entry 1 to MRU; entry 2 becomes LRU.
    hit = cache.lookup(namespace="t", model="m", embedding=[1.0, 0.0])
    assert hit is not None and hit[0] == {"id": 1}

    assert cache.store(namespace="t", model="m", embedding=[-1.0, 0.0], response={"id": 3})

    assert cache.lookup(namespace="t", model="m", embedding=[0.0, 1.0]) is None
    hit_1 = cache.lookup(namespace="t", model="m", embedding=[1.0, 0.0])
    hit_3 = cache.lookup(namespace="t", model="m", embedding=[-1.0, 0.0])
    assert hit_1 is not None and hit_1[0] == {"id": 1}
    assert hit_3 is not None and hit_3[0] == {"id": 3}
    assert cache.stats() == {"entries": 2, "hits": 3, "misses": 1, "evictions": 1}


def test_semantic_cache_skips_invalid_status_oversized_and_zero_norm() -> None:
    cache = SemanticResponseCache(max_entry_bytes=40)
    assert not cache.store(
        namespace="t",
        model="m",
        embedding=[1.0, 0.0],
        response={"ok": True},
        status_code=500,
    )
    assert not cache.store(
        namespace="t",
        model="m",
        embedding=[1.0, 0.0],
        response={"ok": True},
        status_code=True,
    )
    assert not cache.store(
        namespace="t",
        model="m",
        embedding=[1.0, 0.0],
        response={"payload": "x" * 100},
    )
    assert not cache.store(
        namespace="t",
        model="m",
        embedding=[0.0, 0.0],
        response={"ok": True},
    )
    assert cache.lookup(namespace="t", model="m", embedding=[0.0, 0.0]) is None
    assert cache.stats() == {"entries": 0, "hits": 0, "misses": 1, "evictions": 0}


def test_semantic_cache_defensive_copy_immutability_and_clear() -> None:
    cache = SemanticResponseCache()
    source: dict[str, Any] = {"items": [{"text": "original"}]}
    assert cache.store(namespace="t", model="m", embedding=[1.0, 0.0], response=source)

    source["items"][0]["text"] = "mutated-source"

    first_hit = cache.lookup(namespace="t", model="m", embedding=[1.0, 0.0])
    assert first_hit is not None
    assert first_hit[0]["items"][0]["text"] == "original"
    first_hit[0]["items"].append({"text": "mutated-caller"})

    second_hit = cache.lookup(namespace="t", model="m", embedding=[1.0, 0.0])
    assert second_hit is not None
    assert second_hit[0] == {"items": [{"text": "original"}]}

    cache.clear()
    assert cache.stats() == {"entries": 0, "hits": 2, "misses": 0, "evictions": 0}


def test_semantic_cache_skips_dimension_mismatch_and_handles_threads() -> None:
    cache = SemanticResponseCache(similarity_threshold=0.9)
    assert cache.store(namespace="t", model="m", embedding=[1.0, 0.0], response={"dim": 2})
    assert cache.lookup(namespace="t", model="m", embedding=[1.0, 0.0, 0.0]) is None

    errors: list[Exception] = []

    def worker(idx: int) -> None:
        try:
            cache.store(
                namespace="t",
                model="m",
                embedding=[float(idx + 1), 1.0],
                response={"worker": idx},
            )
            cache.lookup(namespace="t", model="m", embedding=[float(idx + 1), 1.0])
        except Exception as exc:  # pragma: no cover
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert errors == []


def test_semantic_cache_constructor_validation() -> None:
    with pytest.raises(ValueError):
        SemanticResponseCache(similarity_threshold=0.0)
    with pytest.raises(ValueError):
        SemanticResponseCache(similarity_threshold=1.1)
    with pytest.raises(ValueError):
        SemanticResponseCache(max_entries=-1)
    with pytest.raises(ValueError):
        SemanticResponseCache(ttl_seconds=-1.0)
    with pytest.raises(ValueError):
        SemanticResponseCache(max_entry_bytes=-1)


def test_cascade_tier_config_validation() -> None:
    with pytest.raises(ValueError):
        CascadeTierConfig(simple_model="", standard_model="std", complex_model="cmp")
    with pytest.raises(ValueError):
        CascadeTierConfig(simple_model="smp", standard_model="std", complex_model="cmp", max_escalations=-1)
    with pytest.raises(ValueError):
        CascadeTierConfig(simple_model="smp", standard_model="std", complex_model="cmp", max_escalations=True)


def test_cascading_router_initial_model_selection() -> None:
    config = CascadeTierConfig(
        simple_model="tier-simple",
        standard_model="tier-standard",
        complex_model="tier-complex",
    )
    router = CascadingModelRouter(config)

    simple_payload = {"messages": [{"role": "user", "content": "hi"}]}
    assert router.select_initial_model(simple_payload, estimated_tokens=50) == (
        "tier-simple",
        "simple",
    )

    standard_payload = {
        "messages": [{"role": "user", "content": "summarize"}],
        "tools": [{"type": "function", "function": {"name": "search"}}],
    }
    assert router.select_initial_model(standard_payload, estimated_tokens=600) == (
        "tier-standard",
        "standard",
    )

    complex_payload = {
        "messages": [{"role": "user", "content": "deep analysis"}],
        "reasoning_effort": "high",
    }
    assert router.select_initial_model(complex_payload, estimated_tokens=200) == (
        "tier-complex",
        "complex",
    )


def test_cascading_router_escalation_chain() -> None:
    router = CascadingModelRouter(
        CascadeTierConfig(
            simple_model="m-small",
            standard_model="m-mid",
            complex_model="m-large",
        )
    )
    assert router.next_escalation_model("m-small") == "m-mid"
    assert router.next_escalation_model("m-mid") == "m-large"
    assert router.next_escalation_model("m-large") is None
    assert router.next_escalation_model("m-unknown") is None

    dedup_router = CascadingModelRouter(
        CascadeTierConfig(
            simple_model="m-shared",
            standard_model="m-shared",
            complex_model="m-top",
        )
    )
    assert dedup_router.next_escalation_model("m-shared") == "m-top"
    assert dedup_router.next_escalation_model("m-top") is None

    disabled_router = CascadingModelRouter(
        CascadeTierConfig(
            simple_model="m-small",
            standard_model="m-mid",
            complex_model="m-large",
            max_escalations=0,
        )
    )
    assert disabled_router.next_escalation_model("m-small") is None


def test_cascading_router_should_escalate_response() -> None:
    router = CascadingModelRouter(
        CascadeTierConfig(
            simple_model="m-small",
            standard_model="m-mid",
            complex_model="m-large",
            require_json_for_structured=True,
        )
    )
    plain_payload: dict[str, Any] = {"messages": [{"role": "user", "content": "hi"}]}
    assert router.should_escalate_response(plain_payload, "") == (True, "empty_response")
    assert router.should_escalate_response(plain_payload, "   \n\t ") == (True, "empty_response")
    assert router.should_escalate_response(
        plain_payload,
        "partial text",
        finish_reason="length",
    ) == (True, "truncated_output")
    assert router.should_escalate_response(plain_payload, "ok", finish_reason="stop") == (
        False,
        "",
    )

    json_obj_payload: dict[str, Any] = {
        "messages": [{"role": "user", "content": "return json"}],
        "response_format": {"type": "json_object"},
    }
    assert router.should_escalate_response(json_obj_payload, "not json") == (
        True,
        "invalid_json_schema",
    )
    assert router.should_escalate_response(json_obj_payload, "[1, 2, 3]") == (
        True,
        "invalid_json_schema",
    )
    assert router.should_escalate_response(json_obj_payload, '{"ok": true}') == (False, "")

    schema_payload: dict[str, Any] = {
        "messages": [{"role": "user", "content": "extract"}],
        "response_format": {
            "type": "json_schema",
            "json_schema": {
                "name": "item",
                "schema": {
                    "type": "object",
                    "required": ["id", "name"],
                },
            },
        },
    }
    assert router.should_escalate_response(schema_payload, '{"id": 1}') == (
        True,
        "invalid_json_schema",
    )
    assert router.should_escalate_response(schema_payload, '{"id": 1, "name": "widget"}') == (
        False,
        "",
    )

    lenient_router = CascadingModelRouter(
        CascadeTierConfig(
            simple_model="m-small",
            standard_model="m-mid",
            complex_model="m-large",
            require_json_for_structured=False,
        )
    )
    assert lenient_router.should_escalate_response(schema_payload, "plain answer") == (
        False,
        "",
    )
