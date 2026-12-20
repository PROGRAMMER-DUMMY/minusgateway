# minusgateway Local Benchmarks

Reproducible, zero-cost local benchmark harness for `minusgateway`. No paid APIs are called, `.env` and `data/` are untouched, and live server ports `8000` and `8090` are never bound.

## Usage

Run fast smoke counts (default `--mode mock`):

```bash
python bench/run_benchmarks.py --quick
```

Write a machine-readable JSON receipt to disk:

```bash
python bench/run_benchmarks.py --quick --output-json bench/receipt_quick.json
```

Run larger in-process counts with explicit parameters:

```bash
python bench/run_benchmarks.py --iterations 100 --concurrency 20 --sse-streams 32 --seed 42
```

Run against an ephemeral port-0 `ThreadingHTTPServer` bound strictly to `127.0.0.1` (with `allow_local_providers=True` and `allowed_local_cidrs=("127.0.0.1/32",)` through `SSRFPinnedTransport`):

```bash
python bench/run_benchmarks.py --quick --mode loopback
```

Run the automated smoke test:

```bash
python -m pytest tests/test_bench_smoke.py -v
```

## What Is Measured

1. **Non-stream latency and overhead delta**: compares direct upstream baseline requests (`MockTransport` or local loopback HTTP) against full `minusgateway` ASGI chat completion handling (`RequestIDMiddleware`, `MaxBodySizeMiddleware`, auth, `QuotaLedger` SQLite WAL acquire+commit, routing, and JSON response), reporting `p50`/`p95`/`p99`/`mean` in ms and `gateway - baseline` delta.
2. **Streaming TTFT**: invokes the FastAPI ASGI callable directly (bypassing `httpx.ASGITransport` response buffering) so first-token timing reflects chunk-by-chunk arrival through `SSEDoneSplitter` and injected trailing usage chunk verification before `data: [DONE]`.
3. **Concurrent SSE throughput**: runs overlapping SSE streams with a deterministic inter-chunk delay (`0.002s`), reporting streams/s, chunks/s, error count, `active_requests_after`, and `leaked_in_flight_leases` from `QuotaLedger.snapshot()`.
4. **QuotaLedger WAL RPS**: exercises concurrent `acquire_next_lease` + `commit_success` operations against a temporary file-backed SQLite database, verifying `PRAGMA journal_mode == "wal"` and zero leaked `in_flight` leases.
5. **Failover recovery (503)**: configures `strict_priority` with primary returning `503` and secondary returning `200`, measures first failover request latency, verifies the primary circuit breaker transitions to `OPEN`, and confirms the subsequent request skips the primary (`x-gateway-attempts: 1`, unchanged primary call count).

## Methodology Notes

- All results are generated fresh at runtime by `bench/run_benchmarks.py`. This README intentionally contains no hardcoded benchmark numbers.
- Mock and local loopback modes measure local framework, SSE parsing, SQLite WAL, and failover control-plane overhead only. They do **not** represent live WAN latency, TLS handshake time, or remote LLM token generation speed.
- Warmup iterations execute before timed non-stream and streaming loops to exclude one-time model catalog discovery from steady-state percentiles.
- Every run records Python version, OS, UTC timestamp, short Git commit SHA (when available), RNG seed, and resolved parameters in the JSON receipt.
