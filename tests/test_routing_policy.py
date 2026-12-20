"""Unit tests for minusgateway.routing_policy."""

from __future__ import annotations

import ast
import hashlib
import pathlib
import sys
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from minusgateway.routing_policy import (
    SUPPORTED_ROUTING_STRATEGIES,
    CandidateScoreMeta,
    SessionLoopDetector,
    classify_request_complexity,
    compute_affinity_key,
    rank_candidates,
)


class _FakeClock:
    def __init__(self, start: float = 100.0) -> None:
        self._now = start

    def __call__(self) -> float:
        return self._now

    def advance(self, seconds: float) -> None:
        self._now += seconds


def _cand(
    account_id: str,
    *,
    provider: str = "openai",
    model: str = "gpt-test",
    priority: int = 1,
    is_free_tier: bool = False,
    estimated_cost_per_1m: float | None = None,
    ewma_ttft_ms: float | None = None,
    headroom_score: float = 0.0,
) -> CandidateScoreMeta:
    return CandidateScoreMeta(
        account_id=account_id,
        provider=provider,
        model=model,
        priority=priority,
        is_free_tier=is_free_tier,
        estimated_cost_per_1m=estimated_cost_per_1m,
        ewma_ttft_ms=ewma_ttft_ms,
        headroom_score=headroom_score,
    )


def _expected_hrw_winner(
    affinity_key: str,
    candidates: list[CandidateScoreMeta],
) -> CandidateScoreMeta:
    return max(
        candidates,
        key=lambda c: hashlib.sha256(
            f"{affinity_key}|{c.account_id}|{c.provider}|{c.model}".encode("utf-8")
        ).digest(),
    )


def test_supported_strategies_constant() -> None:
    assert SUPPORTED_ROUTING_STRATEGIES == (
        "headroom",
        "strict_priority",
        "free_then_paid",
        "cheapest_within_slo",
        "lowest_ewma_ttft",
    )


def test_rank_candidates_empty_and_non_mutating() -> None:
    assert rank_candidates([], strategy="headroom") == []
    original = [
        _cand("b", headroom_score=0.4),
        _cand("a", headroom_score=0.9),
    ]
    snapshot = list(original)
    ranked = rank_candidates(original, strategy="headroom")
    assert [c.account_id for c in ranked] == ["a", "b"]
    assert original == snapshot
    assert ranked is not original


def test_rank_candidates_invalid_inputs() -> None:
    sample = [_cand("a")]
    with pytest.raises(ValueError, match="Unsupported routing strategy"):
        rank_candidates(sample, strategy="random_pick")
    with pytest.raises(ValueError, match="Unsupported routing strategy"):
        rank_candidates(sample, strategy=123)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="max_ttft_ms"):
        rank_candidates(sample, strategy="cheapest_within_slo", max_ttft_ms=-1.0)
    with pytest.raises(ValueError, match="max_ttft_ms"):
        rank_candidates(sample, strategy="cheapest_within_slo", max_ttft_ms=float("nan"))
    with pytest.raises(ValueError, match="max_ttft_ms"):
        rank_candidates(sample, strategy="cheapest_within_slo", max_ttft_ms=True)  # type: ignore[arg-type]


def test_rank_headroom_strategy() -> None:
    candidates = [
        _cand("c", priority=2, headroom_score=0.8),
        _cand("b", priority=1, headroom_score=0.8),
        _cand("a", priority=1, headroom_score=0.8),
        _cand("d", priority=1, headroom_score=0.95),
        _cand("e", priority=1, headroom_score=float("nan")),
    ]
    ranked = rank_candidates(candidates, strategy=" headroom ")
    assert [c.account_id for c in ranked] == ["d", "a", "b", "c", "e"]


def test_rank_strict_priority_strategy() -> None:
    candidates = [
        _cand("p2-high", priority=2, headroom_score=0.99),
        _cand("p1-low", priority=1, headroom_score=0.2),
        _cand("p1-high", priority=1, headroom_score=0.9),
        _cand("p0-mid", priority=0, headroom_score=0.5),
    ]
    ranked = rank_candidates(candidates, strategy="strict_priority")
    assert [c.account_id for c in ranked] == ["p0-mid", "p1-high", "p1-low", "p2-high"]


def test_rank_free_then_paid_strategy() -> None:
    candidates = [
        _cand("paid-p0", priority=0, is_free_tier=False, headroom_score=1.0),
        _cand("free-p2", priority=2, is_free_tier=True, headroom_score=0.9),
        _cand("free-p1-low", priority=1, is_free_tier=True, headroom_score=0.3),
        _cand("free-p1-high", priority=1, is_free_tier=True, headroom_score=0.8),
        _cand("paid-p1", priority=1, is_free_tier=False, headroom_score=0.5),
    ]
    ranked = rank_candidates(candidates, strategy="free_then_paid")
    assert [c.account_id for c in ranked] == [
        "free-p1-high",
        "free-p1-low",
        "free-p2",
        "paid-p0",
        "paid-p1",
    ]


def test_rank_cheapest_within_slo_strategy() -> None:
    candidates = [
        _cand("slow-cheap", estimated_cost_per_1m=0.05, ewma_ttft_ms=900.0, headroom_score=0.9),
        _cand("slower-free", estimated_cost_per_1m=0.0, ewma_ttft_ms=1200.0, headroom_score=1.0),
        _cand("inf-ttft", estimated_cost_per_1m=0.0, ewma_ttft_ms=float("inf"), headroom_score=1.0),
        _cand("fast-pricey", estimated_cost_per_1m=2.5, ewma_ttft_ms=150.0, headroom_score=0.5),
        _cand("cold-cheap", estimated_cost_per_1m=0.2, ewma_ttft_ms=None, headroom_score=0.6),
        _cand("exact-slo-low", estimated_cost_per_1m=0.2, ewma_ttft_ms=500.0, headroom_score=0.4),
        _cand("unknown-cost", estimated_cost_per_1m=None, ewma_ttft_ms=100.0, headroom_score=0.8),
        _cand("nan-cost", estimated_cost_per_1m=float("nan"), ewma_ttft_ms=100.0, headroom_score=0.9),
    ]
    ranked = rank_candidates(candidates, strategy="cheapest_within_slo", max_ttft_ms=500.0)
    assert [c.account_id for c in ranked] == [
        "cold-cheap",
        "exact-slo-low",
        "fast-pricey",
        "nan-cost",
        "unknown-cost",
        "slow-cheap",
        "slower-free",
        "inf-ttft",
    ]


def test_rank_cheapest_without_slo_cap() -> None:
    candidates = [
        _cand("expensive", estimated_cost_per_1m=3.0, ewma_ttft_ms=50.0),
        _cand("cheap-slow", estimated_cost_per_1m=0.1, ewma_ttft_ms=5000.0),
        _cand("no-cost", estimated_cost_per_1m=None, ewma_ttft_ms=10.0),
    ]
    ranked = rank_candidates(candidates, strategy="cheapest_within_slo", max_ttft_ms=None)
    assert [c.account_id for c in ranked] == ["cheap-slow", "expensive", "no-cost"]


def test_rank_lowest_ewma_ttft_strategy() -> None:
    candidates = [
        _cand("cold-p2", priority=2, ewma_ttft_ms=None, headroom_score=0.9),
        _cand("cold-p1-b", priority=1, ewma_ttft_ms=None, headroom_score=0.9),
        _cand("cold-p1-a", priority=1, ewma_ttft_ms=None, headroom_score=0.9),
        _cand("cold-low", priority=1, ewma_ttft_ms=None, headroom_score=0.1),
        _cand("warm-slow", priority=1, ewma_ttft_ms=320.0, headroom_score=1.0),
        _cand("warm-fast-b", priority=1, ewma_ttft_ms=110.0, headroom_score=0.5),
        _cand("warm-fast-a", priority=1, ewma_ttft_ms=110.0, headroom_score=0.5),
    ]
    ranked = rank_candidates(candidates, strategy="lowest_ewma_ttft")
    assert [c.account_id for c in ranked] == [
        "warm-fast-a",
        "warm-fast-b",
        "warm-slow",
        "cold-p1-a",
        "cold-p1-b",
        "cold-p2",
        "cold-low",
    ]


def test_affinity_rendezvous_formula_determinism_and_stability() -> None:
    pool = [
        _cand(f"acct-{i}", provider="prov", model="m1", headroom_score=1.0 - i * 0.05)
        for i in range(6)
    ]
    key = "sess:0123456789abcdef01234567"
    expected_winner = _expected_hrw_winner(key, pool)

    ranked_forward = rank_candidates(pool, strategy="headroom", affinity_key=key)
    ranked_reversed = rank_candidates(list(reversed(pool)), strategy="headroom", affinity_key=key)
    assert ranked_forward == ranked_reversed
    assert ranked_forward[0] == expected_winner

    # Fallback entries stay in headroom order.
    expected_tail = [c for c in rank_candidates(pool, strategy="headroom") if c != expected_winner]
    assert ranked_forward[1:] == expected_tail

    # Removing a non-winning candidate keeps the exact same pinned winner.
    other = next(c for c in pool if c != expected_winner)
    smaller_pool = [c for c in pool if c != other]
    ranked_smaller = rank_candidates(smaller_pool, strategy="headroom", affinity_key=key)
    assert ranked_smaller[0] == expected_winner

    # Empty or whitespace affinity_key is ignored.
    base = rank_candidates(pool, strategy="headroom")
    assert rank_candidates(pool, strategy="headroom", affinity_key="   ") == base


def test_affinity_preserves_free_then_paid_and_strict_priority_tiers() -> None:
    free_paid_pool = [
        _cand("free-1", is_free_tier=True, priority=1, headroom_score=0.5),
        _cand("free-2", is_free_tier=True, priority=2, headroom_score=0.9),
        _cand("paid-1", is_free_tier=False, priority=0, headroom_score=1.0),
        _cand("paid-2", is_free_tier=False, priority=1, headroom_score=1.0),
    ]
    free_only = [c for c in free_paid_pool if c.is_free_tier]
    seen_free_winners: set[str] = set()
    for i in range(60):
        key = f"sess:free-check-{i}"
        ranked = rank_candidates(free_paid_pool, strategy="free_then_paid", affinity_key=key)
        assert ranked[0].is_free_tier is True
        assert ranked[0] == _expected_hrw_winner(key, free_only)
        seen_free_winners.add(ranked[0].account_id)
    assert seen_free_winners == {"free-1", "free-2"}

    priority_pool = [
        _cand("p1-a", priority=1, headroom_score=0.2),
        _cand("p1-b", priority=1, headroom_score=0.8),
        _cand("p2-a", priority=2, headroom_score=1.0),
    ]
    top_priority = [c for c in priority_pool if c.priority == 1]
    for i in range(40):
        key = f"sess:prio-check-{i}"
        ranked = rank_candidates(priority_pool, strategy="strict_priority", affinity_key=key)
        assert ranked[0].priority == 1
        assert ranked[0] == _expected_hrw_winner(key, top_priority)

    slo_pool = [
        _cand("fast-1", estimated_cost_per_1m=1.0, ewma_ttft_ms=100.0),
        _cand("fast-2", estimated_cost_per_1m=2.0, ewma_ttft_ms=150.0),
        _cand("slow-cheap", estimated_cost_per_1m=0.01, ewma_ttft_ms=900.0),
    ]
    within_slo = [c for c in slo_pool if (c.ewma_ttft_ms or 0.0) <= 300.0]
    for i in range(40):
        key = f"sess:slo-check-{i}"
        ranked = rank_candidates(
            slo_pool,
            strategy="cheapest_within_slo",
            max_ttft_ms=300.0,
            affinity_key=key,
        )
        assert ranked[0] in within_slo
        assert ranked[0] == _expected_hrw_winner(key, within_slo)


def test_affinity_handles_duplicate_candidates() -> None:
    dup = _cand("a", headroom_score=0.5)
    other = _cand("b", headroom_score=0.8)
    ranked = rank_candidates([dup, other, dup], strategy="headroom", affinity_key="sess:dup")
    assert len(ranked) == 3
    assert ranked.count(dup) == 2
    assert ranked.count(other) == 1


def test_compute_affinity_key_session_priority_and_privacy() -> None:
    raw_session = "super-secret-tenant-session-9911"
    payload = {
        "messages": [
            {"role": "system", "content": "You are helpful."},
            {"role": "user", "content": "hello"},
        ]
    }
    key_a = compute_affinity_key(payload, session_id=raw_session)
    key_b = compute_affinity_key({"messages": []}, session_id=f"  {raw_session}  ")
    assert key_a is not None
    assert key_a == key_b
    assert key_a.startswith("sess:")
    assert len(key_a) == len("sess:") + 24
    assert raw_session not in key_a
    expected = hashlib.sha256(raw_session.encode("utf-8")).hexdigest()[:24]
    assert key_a == f"sess:{expected}"


def test_compute_affinity_key_prefix_determinism_and_none() -> None:
    assert compute_affinity_key({}) is None
    assert compute_affinity_key({"messages": [{"role": "user", "content": "hi"}]}) is None
    assert compute_affinity_key({"messages": [{"role": "user", "content": "hi"}], "tools": []}) is None
    assert (
        compute_affinity_key(
            {"messages": [{"role": "user", "content": "hi"}]},
            session_id="   ",
        )
        is None
    )

    payload_turn_1 = {
        "messages": [
            {"role": "system", "content": "Rules"},
            {"role": "developer", "content": "Format"},
            {"role": "user", "content": "Turn 1"},
        ],
        "tools": [
            {
                "type": "function",
                "function": {"name": "search", "parameters": {"b": 2, "a": 1}},
            }
        ],
    }
    payload_turn_2 = {
        "messages": [
            {"role": "system", "content": "Rules"},
            {"role": "developer", "content": "Format"},
            {"role": "user", "content": "Turn 1"},
            {"role": "assistant", "content": "Reply"},
            {"role": "system", "content": "Late mid-conversation note"},
            {"role": "user", "content": "Turn 2"},
        ],
        "tools": [
            {
                "function": {"parameters": {"a": 1, "b": 2}, "name": "search"},
                "type": "function",
            }
        ],
    }
    key_1 = compute_affinity_key(payload_turn_1)
    key_2 = compute_affinity_key(payload_turn_2)
    assert key_1 is not None
    assert key_1 == key_2
    assert key_1.startswith("pfx:")
    assert len(key_1) == len("pfx:") + 24

    tools_only_key = compute_affinity_key(
        {"tools": [{"type": "function", "function": {"name": "ping"}}]}
    )
    assert tools_only_key is not None
    assert tools_only_key.startswith("pfx:")


def test_loop_detector_validation() -> None:
    with pytest.raises(ValueError, match="max_repeats"):
        SessionLoopDetector(max_repeats=0)
    with pytest.raises(ValueError, match="max_repeats"):
        SessionLoopDetector(max_repeats=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="window_seconds"):
        SessionLoopDetector(window_seconds=-0.1)
    with pytest.raises(ValueError, match="window_seconds"):
        SessionLoopDetector(window_seconds=float("inf"))
    with pytest.raises(ValueError, match="max_sessions"):
        SessionLoopDetector(max_sessions=-1)


def test_loop_detector_fingerprint_canonical_and_privacy() -> None:
    secret_text = "private-prompt-payload-xyz-789"
    fp_msg_1 = SessionLoopDetector.compute_turn_fingerprint(
        {"messages": [{"role": "user", "content": secret_text, "meta": {"b": 2, "a": 1}}]}
    )
    fp_msg_2 = SessionLoopDetector.compute_turn_fingerprint(
        {"messages": [{"meta": {"a": 1, "b": 2}, "content": secret_text, "role": "user"}]}
    )
    assert len(fp_msg_1) == 64
    assert fp_msg_1 == fp_msg_2
    assert secret_text not in fp_msg_1

    fp_tool_1 = SessionLoopDetector.compute_turn_fingerprint(
        {
            "messages": [
                {
                    "role": "assistant",
                    "tool_calls": [
                        {
                            "id": "call_1",
                            "type": "function",
                            "function": {"name": "read_file", "arguments": '{"b":2,"a":1}'},
                        }
                    ],
                }
            ]
        }
    )
    fp_tool_2 = SessionLoopDetector.compute_turn_fingerprint(
        {
            "messages": [
                {
                    "role": "assistant",
                    "tool_calls": [
                        {
                            "id": "call_999",
                            "type": "function",
                            "function": {"name": "read_file", "arguments": '{"a": 1, "b": 2}'},
                        }
                    ],
                }
            ]
        }
    )
    assert fp_tool_1 == fp_tool_2

    fp_legacy = SessionLoopDetector.compute_turn_fingerprint(
        {
            "messages": [
                {
                    "role": "assistant",
                    "function_call": {"name": "read_file", "arguments": '{"a":1,"b":2}'},
                }
            ]
        }
    )
    assert fp_legacy == fp_tool_1

    fp_flat_tool = SessionLoopDetector.compute_turn_fingerprint(
        {
            "messages": [
                {"role": "assistant", "tool_calls": [{"name": "read_file", "input": {"b": 2, "a": 1}}]}
            ]
        }
    )
    assert fp_flat_tool == fp_tool_1
    assert SessionLoopDetector.compute_turn_fingerprint({}) != fp_tool_1

    detector = SessionLoopDetector()
    detector.check_and_record("sess:1", fp_msg_1)
    assert secret_text not in repr(detector._sessions)


def test_loop_detector_threshold_and_window_expiry() -> None:
    clock = _FakeClock()
    detector = SessionLoopDetector(max_repeats=4, window_seconds=60.0, clock=clock)
    fp = SessionLoopDetector.compute_turn_fingerprint(
        {"messages": [{"role": "user", "content": "repeat me"}]}
    )

    assert detector.check_and_record("s1", fp) == (False, 1)
    clock.advance(20.0)
    assert detector.check_and_record("s1", fp) == (False, 2)
    clock.advance(20.0)
    assert detector.check_and_record("s1", fp) == (False, 3)
    clock.advance(19.0)
    assert detector.check_and_record("s1", fp) == (True, 4)

    # One more second expires the initial entry at t=100.0 (now=160.0).
    clock.advance(1.0)
    assert detector.check_and_record("s1", fp) == (True, 4)

    # Advance past the full window: all prior entries expire.
    clock.advance(60.0)
    assert detector.check_and_record("s1", fp) == (False, 1)

    # Different session is isolated.
    assert detector.check_and_record("s2", fp) == (False, 1)


def test_loop_detector_lru_eviction_and_zero_capacity() -> None:
    clock = _FakeClock()
    detector = SessionLoopDetector(max_repeats=2, window_seconds=60.0, max_sessions=2, clock=clock)

    assert detector.check_and_record("a", "fp1") == (False, 1)
    assert detector.check_and_record("b", "fp1") == (False, 1)
    # Refresh "a" so "b" becomes least recently used.
    assert detector.check_and_record("a", "fp1") == (True, 2)
    # Inserting "c" evicts "b", not "a".
    assert detector.check_and_record("c", "fp1") == (False, 1)
    assert detector.check_and_record("b", "fp1") == (False, 1)

    zero_detector = SessionLoopDetector(max_repeats=2, max_sessions=0, clock=clock)
    assert zero_detector.check_and_record("x", "fp1") == (False, 1)
    assert zero_detector.check_and_record("x", "fp1") == (False, 1)


def test_loop_detector_thread_safety() -> None:
    detector = SessionLoopDetector(max_repeats=10, window_seconds=60.0, max_sessions=16)
    barrier = threading.Barrier(8)

    def worker(worker_id: int) -> list[tuple[bool, int]]:
        barrier.wait()
        results: list[tuple[bool, int]] = []
        for step in range(25):
            results.append(detector.check_and_record("shared", "same-fp"))
            results.append(detector.check_and_record(f"s-{worker_id}-{step}", "unique-fp"))
        return results

    with ThreadPoolExecutor(max_workers=8) as pool:
        all_results = list(pool.map(worker, range(8)))

    shared_counts = sorted(
        count
        for worker_results in all_results
        for idx, (_, count) in enumerate(worker_results)
        if idx % 2 == 0
    )
    assert shared_counts == list(range(1, 201))


def test_classify_request_complexity_boundaries() -> None:
    simple_msg = [{"role": "user", "content": "hi"}]
    assert classify_request_complexity({"messages": simple_msg}, estimated_tokens=0) == "simple"
    assert classify_request_complexity({"messages": simple_msg}, estimated_tokens=400) == "simple"
    assert classify_request_complexity({"messages": simple_msg}, estimated_tokens=401) == "standard"
    assert classify_request_complexity({"messages": simple_msg}, estimated_tokens=7999) == "standard"
    assert classify_request_complexity({"messages": simple_msg}, estimated_tokens=8000) == "complex"

    # Message count boundaries.
    assert classify_request_complexity({"messages": simple_msg * 2}, estimated_tokens=100) == "simple"
    assert classify_request_complexity({"messages": simple_msg * 3}, estimated_tokens=100) == "standard"
    assert classify_request_complexity({"messages": simple_msg * 11}, estimated_tokens=100) == "standard"
    assert classify_request_complexity({"messages": simple_msg * 12}, estimated_tokens=100) == "complex"

    # Tools count boundaries.
    tool = {"type": "function", "function": {"name": "t"}}
    assert classify_request_complexity({"messages": simple_msg, "tools": []}, estimated_tokens=100) == "simple"
    assert classify_request_complexity({"messages": simple_msg, "tools": [tool]}, estimated_tokens=100) == "standard"
    assert classify_request_complexity({"messages": simple_msg, "tools": [tool] * 3}, estimated_tokens=100) == "standard"
    assert classify_request_complexity({"messages": simple_msg, "tools": [tool] * 4}, estimated_tokens=100) == "complex"

    # Reasoning effort handling.
    for effort in ("high", "xhigh", "medium", "HIGH"):
        assert (
            classify_request_complexity(
                {"messages": simple_msg, "reasoning_effort": effort},
                estimated_tokens=50,
            )
            == "complex"
        )
    assert (
        classify_request_complexity(
            {"messages": simple_msg, "reasoning": {"effort": "high"}},
            estimated_tokens=50,
        )
        == "complex"
    )
    assert (
        classify_request_complexity(
            {"messages": simple_msg, "reasoning_effort": "low"},
            estimated_tokens=50,
        )
        == "standard"
    )
    assert (
        classify_request_complexity(
            {"messages": simple_msg, "reasoning_effort": "none"},
            estimated_tokens=50,
        )
        == "simple"
    )


def test_classify_request_complexity_json_schema_and_images() -> None:
    simple_msg = [{"role": "user", "content": "extract"}]

    # json_object is allowed for simple.
    assert (
        classify_request_complexity(
            {"messages": simple_msg, "response_format": {"type": "json_object"}},
            estimated_tokens=50,
        )
        == "simple"
    )

    # Flat json_schema is standard.
    flat_schema = {
        "type": "json_schema",
        "json_schema": {
            "name": "flat",
            "schema": {
                "type": "object",
                "properties": {"answer": {"type": "string"}},
            },
        },
    }
    assert (
        classify_request_complexity(
            {"messages": simple_msg, "response_format": flat_schema},
            estimated_tokens=50,
        )
        == "standard"
    )

    # Nested object properties is complex.
    nested_schema = {
        "type": "json_schema",
        "json_schema": {
            "name": "nested",
            "schema": {
                "type": "object",
                "properties": {
                    "person": {
                        "type": "object",
                        "properties": {"name": {"type": "string"}},
                    }
                },
            },
        },
    }
    assert (
        classify_request_complexity(
            {"messages": simple_msg, "response_format": nested_schema},
            estimated_tokens=50,
        )
        == "complex"
    )

    # Array items with nested properties is complex.
    array_nested_schema = {
        "type": "json_schema",
        "json_schema": {
            "name": "list",
            "schema": {
                "type": "object",
                "properties": {
                    "rows": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {"id": {"type": "integer"}},
                        },
                    }
                },
            },
        },
    }
    assert (
        classify_request_complexity(
            {"messages": simple_msg, "response_format": array_nested_schema},
            estimated_tokens=50,
        )
        == "complex"
    )

    # $defs with object properties is complex.
    defs_schema = {
        "type": "json_schema",
        "json_schema": {
            "name": "defs",
            "schema": {
                "type": "object",
                "properties": {"item": {"$ref": "#/$defs/Item"}},
                "$defs": {
                    "Item": {
                        "type": "object",
                        "properties": {"id": {"type": "string"}},
                    }
                },
            },
        },
    }
    assert (
        classify_request_complexity(
            {"messages": simple_msg, "response_format": defs_schema},
            estimated_tokens=50,
        )
        == "complex"
    )

    # Image blocks disqualify simple.
    image_msg = [
        {
            "role": "user",
            "content": [
                {"type": "text", "text": "describe"},
                {"type": "image_url", "image_url": {"url": "https://example.com/a.png"}},
            ],
        }
    ]
    assert classify_request_complexity({"messages": image_msg}, estimated_tokens=50) == "standard"

    inline_image_msg = [
        {
            "role": "user",
            "content": [{"inlineData": {"mimeType": "image/png", "data": "AAAA"}}],
        }
    ]
    assert (
        classify_request_complexity({"messages": inline_image_msg}, estimated_tokens=50)
        == "standard"
    )

    inline_text_msg = [
        {
            "role": "user",
            "content": [{"inline_data": {"mime_type": "text/plain", "data": "AAAA"}}],
        }
    ]
    assert (
        classify_request_complexity({"messages": inline_text_msg}, estimated_tokens=50)
        == "simple"
    )


def test_routing_policy_uses_only_top_level_stdlib_imports() -> None:
    module_path = pathlib.Path(__file__).resolve().parent.parent / "minusgateway" / "routing_policy.py"
    source = module_path.read_text(encoding="utf-8")
    tree = ast.parse(source)

    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            assert node in tree.body, "Inline imports are not allowed."
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[0] in sys.stdlib_module_names
        if isinstance(node, ast.ImportFrom) and node.module is not None:
            assert node.module.split(".")[0] in sys.stdlib_module_names
