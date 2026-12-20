"""Tests for trace replay recorder, declarative guardrails, and SQLite process lock."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from minusgateway.db_lock import SqliteLockContentionError, SqliteProcessLock
from minusgateway.guardrails import (
    MAX_BLOCKED_REGEXES,
    MAX_REGEX_LENGTH,
    DeclarativeGuardrails,
    GuardrailPolicy,
)
from minusgateway.trace_replay import TraceReplayRecorder


def test_trace_replay_redacts_before_ring_and_jsonl(tmp_path: Path) -> None:
    jsonl_path = tmp_path / "replay" / "traces.jsonl"
    custom_secret = "super-secret-token-value-987654"
    aws_key = "AKIA" + "0123456789ABCDEF"
    email = "alice.operator@example.com"

    recorder = TraceReplayRecorder(
        max_entries=10,
        success_sample_rate=1.0,
        error_sample_rate=1.0,
        seed=7,
        jsonl_path=jsonl_path,
        known_secrets=(custom_secret,),
    )

    recorded = recorder.record_sample(
        request_id="req-1",
        endpoint="/v1/chat/completions",
        model="gpt-test",
        provider="openai",
        request_payload={
            "messages": [
                {
                    "role": "user",
                    "content": f"Contact {email} using {aws_key} and {custom_secret}",
                }
            ],
            f"key-{email}": custom_secret,
        },
        response_payload={
            "text": f"Echo {email} / {aws_key} / {custom_secret}",
        },
        outcome="success",
        status_code=200,
        latency_ms=42.5,
        cost_usd=0.0012,
        session_id=f"sess-{custom_secret}",
        run_id="run-1",
        trace_id="trace-1",
    )
    assert recorded is True

    samples = recorder.list_samples(limit=5)
    assert len(samples) == 1
    ring_blob = json.dumps(samples[0])
    for sensitive in (email, aws_key, custom_secret):
        assert sensitive not in ring_blob
    assert "[REDACTED_EMAIL]" in ring_blob
    assert "[REDACTED_SECRET]" in ring_blob
    assert "[REDACTED:CONFIG_KEY]" in ring_blob

    raw_jsonl = jsonl_path.read_text(encoding="utf-8").strip()
    assert raw_jsonl
    for sensitive in (email, aws_key, custom_secret):
        assert sensitive not in raw_jsonl
    persisted = json.loads(raw_jsonl)
    assert persisted["request_id"] == "req-1"
    assert persisted["status_code"] == 200


def test_trace_replay_sampling_rates_with_seed() -> None:
    rec_a = TraceReplayRecorder(
        max_entries=64,
        success_sample_rate=0.25,
        error_sample_rate=1.0,
        seed=12345,
    )
    rec_b = TraceReplayRecorder(
        max_entries=64,
        success_sample_rate=0.25,
        error_sample_rate=1.0,
        seed=12345,
    )

    decisions_a = [rec_a.should_sample(outcome="success") for _ in range(100)]
    decisions_b = [rec_b.should_sample(outcome="success") for _ in range(100)]
    assert decisions_a == decisions_b
    assert any(decisions_a)
    assert not all(decisions_a)

    for outcome in ("error", "failover", "timeout"):
        assert rec_a.should_sample(outcome=outcome) is True

    rec_zero = TraceReplayRecorder(success_sample_rate=0.0, error_sample_rate=1.0, seed=1)
    assert rec_zero.should_sample(outcome="success") is False
    assert (
        rec_zero.record_sample(
            request_id="drop-me",
            endpoint="/v1/chat/completions",
            model="m",
            provider="p",
            request_payload={"messages": []},
            response_payload={},
            outcome="success",
            status_code=200,
            latency_ms=1.0,
        )
        is False
    )
    assert rec_zero.list_samples() == []
    assert rec_zero.should_sample(outcome="error") is True


def test_trace_replay_ring_bound_and_export_eval_fixtures() -> None:
    recorder = TraceReplayRecorder(
        max_entries=2,
        success_sample_rate=1.0,
        error_sample_rate=1.0,
        seed=1,
    )
    for idx in range(3):
        recorder.record_sample(
            request_id=f"req-{idx}",
            endpoint="/v1/chat/completions",
            model="model-x",
            provider="prov-y",
            request_payload={"messages": [{"role": "user", "content": f"hello {idx}"}]},
            response_payload={"choices": [{"message": {"content": "ok"}}]},
            outcome="success",
            status_code=200,
            latency_ms=10.0 + idx,
            cost_usd=0.01 * idx,
            session_id="s-1",
            run_id="r-1",
            trace_id="t-1",
        )

    fixtures = recorder.export_eval_fixtures()
    assert len(fixtures) == 2
    assert [f["id"] for f in fixtures] == ["req-1", "req-2"]
    expected_keys = {
        "id",
        "model",
        "provider",
        "input_messages",
        "expected_status",
        "observed_outcome",
        "latency_ms",
        "cost_usd",
        "metadata",
    }
    for fixture in fixtures:
        assert set(fixture.keys()) == expected_keys
        assert fixture["model"] == "model-x"
        assert fixture["provider"] == "prov-y"
        assert fixture["input_messages"]
        assert fixture["expected_status"] == 200
        assert fixture["observed_outcome"] == "success"
        assert fixture["metadata"]["session_id"] == "s-1"


def test_guardrails_invalid_regex_and_caps() -> None:
    with pytest.raises(ValueError, match="Invalid blocked regex"):
        DeclarativeGuardrails(GuardrailPolicy(blocked_regexes=("[unclosed",)))

    with pytest.raises(ValueError, match="exceeds limit"):
        DeclarativeGuardrails(
            GuardrailPolicy(blocked_regexes=tuple("a" for _ in range(MAX_BLOCKED_REGEXES + 1)))
        )

    with pytest.raises(ValueError, match="exceeds limit"):
        DeclarativeGuardrails(
            GuardrailPolicy(blocked_regexes=("a" * (MAX_REGEX_LENGTH + 1),))
        )


def test_guardrails_request_checks() -> None:
    guard = DeclarativeGuardrails(
        GuardrailPolicy(
            blocked_regexes=(r"DROP\s+TABLE",),
            max_input_chars=20,
            max_output_tokens=100,
        )
    )
    violations = guard.check_request(
        {
            "messages": [
                {"role": "user", "content": "Please execute DROP TABLE users now"}
            ],
            "max_tokens": 250,
        }
    )
    rules = {v.rule for v in violations}
    assert rules == {"max_input_chars", "blocked_regex", "max_output_tokens"}
    assert all(v.target == "request" for v in violations)

    ok_violations = guard.check_request(
        {
            "messages": [{"role": "user", "content": "hello world"}],
            "max_tokens": 50,
        }
    )
    assert ok_violations == []


def test_guardrails_response_regex_length_and_json_rules() -> None:
    guard = DeclarativeGuardrails(
        GuardrailPolicy(
            blocked_regexes=(r"forbidden-phrase",),
            max_output_chars=120,
            required_json_keys=("status", "answer"),
            forbidden_json_keys=("secret",),
            require_valid_json=True,
        )
    )

    valid = guard.check_response_text('{"status": "ok", "answer": 42}')
    assert valid == []

    bad_keys = guard.check_response_text('{"status": "ok", "secret": "oops"}')
    assert {v.rule for v in bad_keys} == {"required_json_keys", "forbidden_json_keys"}
    assert all(v.target == "response" for v in bad_keys)

    bad_json = guard.check_response_text("not-json forbidden-phrase " + ("x" * 130))
    assert {v.rule for v in bad_json} == {
        "max_output_chars",
        "blocked_regex",
        "require_valid_json",
    }

    non_object = guard.check_response_text('["a", "b"]')
    assert [v.rule for v in non_object] == ["require_valid_json"]

    array_ok = DeclarativeGuardrails(GuardrailPolicy(require_valid_json=True))
    assert array_ok.check_response_text("[1, 2, 3]") == []


def test_sqlite_process_lock_acquire_contention_and_release(tmp_path: Path) -> None:
    db_path = str(tmp_path / "nested" / "ledger.sqlite3")
    lock1 = SqliteProcessLock(db_path)
    lock2 = SqliteProcessLock(db_path)

    assert lock1.acquire() is True
    assert lock1.acquired is True
    assert lock1.lock_path is not None
    assert lock1.lock_path.exists()

    # Second concurrent lock on same path must fail immediately without blocking.
    assert lock2.acquire() is False
    assert lock2.acquired is False
    assert lock2._fd is None

    with pytest.raises(SqliteLockContentionError):
        with SqliteProcessLock(db_path):
            raise AssertionError("Should not enter while lock1 is held.")

    lock1.release()
    assert lock1.acquired is False
    assert lock1._fd is None
    # On Windows, byte-0 msvcrt locks block external reads until released.
    assert lock1.lock_path.read_text(encoding="ascii").strip() == str(os.getpid())

    # Releasing twice is safe and re-acquisition succeeds cleanly.
    lock1.release()
    with lock2 as held:
        assert held.acquired is True
    assert lock2.acquired is False
    assert lock2._fd is None


@pytest.mark.parametrize(
    "memory_path",
    [
        ":memory:",
        "file::memory:?cache=shared",
        "FILE::MEMORY:",
    ],
)
def test_sqlite_process_lock_skips_memory_paths(memory_path: str) -> None:
    lock_a = SqliteProcessLock(memory_path)
    lock_b = SqliteProcessLock(memory_path)

    assert lock_a.lock_path is None
    with lock_a as held_a:
        assert held_a.acquired is True
        assert lock_b.acquire() is True
        assert lock_b.acquired is True
        lock_b.release()
    assert lock_a.acquired is False
