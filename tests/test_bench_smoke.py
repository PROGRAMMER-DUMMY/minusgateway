"""Smoke tests for the local minusgateway benchmark harness."""

from __future__ import annotations

import ast
import json
import math
import tempfile
from pathlib import Path

from bench.run_benchmarks import (
    format_markdown_table,
    resolve_config,
    run_benchmarks,
)
from bench.run_benchmarks import main as bench_main


def _assert_no_inline_imports_or_dashes(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    assert "\u2014" not in text
    assert "\u2013" not in text
    if path.suffix == ".py":
        tree = ast.parse(text, filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                for child in ast.walk(node):
                    assert not isinstance(child, (ast.Import, ast.ImportFrom)), (
                        f"Inline import found inside {node.name} in {path}"
                    )


def _assert_nonneg_finite(value: object, label: str) -> None:
    assert isinstance(value, (int, float)) and not isinstance(value, bool), label
    fval = float(value)
    assert math.isfinite(fval) and fval >= 0.0, f"{label}={value!r}"


def _assert_summary_stats(stats: dict[str, object], prefix: str) -> None:
    for key in ("min_ms", "p50_ms", "p95_ms", "p99_ms", "max_ms", "mean_ms"):
        _assert_nonneg_finite(stats[key], f"{prefix}.{key}")
    assert isinstance(stats["n"], int) and stats["n"] > 0


async def test_benchmark_runner_quick_mode_mock_receipt_and_invariants(tmp_path: Path) -> None:
    cfg = resolve_config(
        quick=True,
        mode="mock",
        iterations=5,
        concurrency=4,
        sse_streams=4,
        seed=123,
    )
    receipt = await run_benchmarks(cfg)

    for section in (
        "metadata",
        "non_stream_latency",
        "streaming_ttft",
        "concurrent_sse",
        "ledger_rps",
        "failover_recovery",
    ):
        assert section in receipt

    meta = receipt["metadata"]
    assert meta["mode"] == "mock"
    assert meta["quick"] is True
    assert meta["seed"] == 123
    assert meta["python_version"]
    assert meta["os"]
    assert meta["timestamp_utc"]

    ns = receipt["non_stream_latency"]
    assert ns["errors"] == 0
    _assert_summary_stats(ns["baseline_ms"], "non_stream.baseline_ms")
    _assert_summary_stats(ns["gateway_ms"], "non_stream.gateway_ms")
    for key in ("p50_ms", "p95_ms", "p99_ms", "mean_ms"):
        val = ns["overhead_delta_ms"][key]
        assert isinstance(val, (int, float)) and math.isfinite(float(val))

    st = receipt["streaming_ttft"]
    assert st["errors"] == 0
    assert st["usage_chunks_verified"] == 5
    _assert_summary_stats(st["ttft_ms"], "streaming_ttft.ttft_ms")
    _assert_summary_stats(st["total_ms"], "streaming_ttft.total_ms")

    cs = receipt["concurrent_sse"]
    assert cs["errors"] == 0
    assert cs["streams_completed"] == 4
    assert cs["usage_chunks_verified"] == 4
    assert cs["active_requests_after"] == 0
    assert cs["leaked_in_flight_leases"] == 0
    _assert_nonneg_finite(cs["elapsed_seconds"], "concurrent_sse.elapsed_seconds")
    _assert_nonneg_finite(cs["streams_per_second"], "concurrent_sse.streams_per_second")
    _assert_nonneg_finite(cs["chunks_per_second"], "concurrent_sse.chunks_per_second")

    lr = receipt["ledger_rps"]
    assert lr["errors"] == 0
    assert lr["wal_mode"] == "wal"
    assert lr["leaked_in_flight_leases"] == 0
    assert lr["ops_completed"] == cfg.ledger_ops
    _assert_nonneg_finite(lr["elapsed_seconds"], "ledger_rps.elapsed_seconds")
    _assert_nonneg_finite(lr["rps"], "ledger_rps.rps")
    _assert_summary_stats(lr["op_latency_ms"], "ledger_rps.op_latency_ms")

    fr = receipt["failover_recovery"]
    assert fr["errors"] == 0
    assert fr["first_account"] == "bench-secondary"
    assert fr["second_account"] == "bench-secondary"
    assert fr["first_attempts"] == 2
    assert fr["second_attempts"] == 1
    assert fr["primary_calls_after_first"] == 1
    assert fr["primary_calls_after_second"] == 1
    assert fr["primary_circuit_state"] == "OPEN"
    assert fr["primary_skipped_when_open"] is True
    assert fr["leaked_in_flight_leases"] == 0
    _assert_nonneg_finite(fr["first_failover_ms"], "failover_recovery.first_failover_ms")
    _assert_nonneg_finite(fr["post_open_ms"], "failover_recovery.post_open_ms")

    encoded = json.dumps(receipt, allow_nan=False)
    decoded = json.loads(encoded)
    assert decoded["schema_version"] == 1

    table = format_markdown_table(receipt)
    assert "Non-stream gateway ASGI" in table
    assert "QuotaLedger WAL RPS" in table
    assert "Failover recovery (503)" in table


def test_benchmark_cli_writes_json_receipt_and_cleans_temp_db(tmp_path: Path) -> None:
    tmp_root = Path(tempfile.gettempdir())
    before_dirs = {p.name for p in tmp_root.glob("minusgateway_bench_*")}

    out_file = tmp_path / "receipt.json"
    exit_code = bench_main(
        [
            "--quick",
            "--iterations",
            "3",
            "--concurrency",
            "2",
            "--sse-streams",
            "2",
            "--output-json",
            str(out_file),
        ]
    )
    assert exit_code == 0
    assert out_file.is_file()
    written = json.loads(out_file.read_text(encoding="utf-8"))
    assert written["non_stream_latency"]["errors"] == 0
    assert written["ledger_rps"]["wal_mode"] == "wal"

    after_dirs = {p.name for p in tmp_root.glob("minusgateway_bench_*")}
    assert after_dirs - before_dirs == set()


async def test_benchmark_runner_loopback_mode_ephemeral_port() -> None:
    cfg = resolve_config(
        quick=True,
        mode="loopback",
        iterations=3,
        concurrency=2,
        sse_streams=2,
        seed=7,
    )
    receipt = await run_benchmarks(cfg)
    assert receipt["metadata"]["mode"] == "loopback"
    assert receipt["non_stream_latency"]["errors"] == 0
    assert receipt["streaming_ttft"]["errors"] == 0
    assert receipt["concurrent_sse"]["errors"] == 0
    assert receipt["concurrent_sse"]["leaked_in_flight_leases"] == 0
    assert receipt["ledger_rps"]["errors"] == 0
    assert receipt["ledger_rps"]["wal_mode"] == "wal"
    assert receipt["failover_recovery"]["errors"] == 0
    assert receipt["failover_recovery"]["primary_skipped_when_open"] is True
    json.dumps(receipt, allow_nan=False)


def test_bench_files_style_and_temp_cleanup() -> None:
    for path in (
        Path("bench/run_benchmarks.py"),
        Path("bench/README.md"),
        Path(__file__),
    ):
        _assert_no_inline_imports_or_dashes(path)
