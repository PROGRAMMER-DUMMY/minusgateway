"""Reproducible local performance benchmark runner for minusgateway.

Measures (zero paid API calls, ephemeral local mock or loopback upstream only):
  a) Direct upstream baseline vs minusgateway ASGI non-stream chat latency (p50/p95/p99 ms)
     and computed overhead delta (ms).
  b) Streaming TTFT (p50/p95/p99 ms) through the real minusgateway ASGI SSE pipeline
     (including SSEDoneSplitter and injected final usage chunk), avoiding ASGITransport buffering.
  c) Concurrent SSE streams throughput, error count, and leaked in_flight lease verification.
  d) SQLite WAL QuotaLedger acquire+commit RPS ceiling under concurrent async tasks.
  e) Failover recovery time (ms): primary returns 503, secondary returns 200, and verification
     that the subsequent request skips the OPEN circuit breaker.
"""

from __future__ import annotations

import argparse
import asyncio
from collections.abc import AsyncIterator, Sequence
from dataclasses import dataclass
import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
from pathlib import Path
import platform
import random
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any

import httpx

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from minusgateway.app import create_app
from minusgateway.config import build_model_limits, build_provider_defaults
from minusgateway.models import (
    AccountSlot,
    GatewayConfig,
    LangfuseSettings,
    ModelQuotaSpec,
    ServerSettings,
)
from minusgateway.quota_ledger import QuotaLedger

BENCH_MODEL = "nvidia/bench-model"
BENCH_API_KEY = "mgw-bench-key-local"
BENCH_UPSTREAM_KEY = "nvapi-bench-upstream-0001"
BENCH_SECONDARY_KEY = "nvapi-bench-secondary-0002"
SSE_STREAM_CHUNK_DELAY_SECONDS = 0.002


@dataclass(slots=True, frozen=True)
class BenchmarkConfig:
    """Validated runtime parameters for a benchmark run."""

    mode: str = "mock"
    quick: bool = False
    iterations: int = 100
    concurrency: int = 20
    sse_streams: int = 32
    ledger_ops: int = 400
    warmup_iterations: int = 5
    seed: int = 42
    output_json: str | None = None


class _MockSSEStream(httpx.AsyncByteStream):
    """Async SSE byte stream emitting a role chunk, content deltas, and [DONE]."""

    def __init__(
        self,
        *,
        token_label: str,
        delay_between_chunks: float = 0.0,
        chunk_count: int = 3,
    ) -> None:
        self._token_label = token_label
        self._delay_between_chunks = delay_between_chunks
        self._chunk_count = max(1, chunk_count)

    async def __aiter__(self) -> AsyncIterator[bytes]:
        role_chunk = {
            "id": f"chatcmpl-{self._token_label}",
            "object": "chat.completion.chunk",
            "created": 1700000000,
            "model": BENCH_MODEL,
            "choices": [{"index": 0, "delta": {"role": "assistant"}}],
        }
        yield f"data: {json.dumps(role_chunk)}\n\n".encode("utf-8")

        for idx in range(self._chunk_count):
            if self._delay_between_chunks > 0.0:
                await asyncio.sleep(self._delay_between_chunks)
            is_last = idx == self._chunk_count - 1
            delta_chunk: dict[str, Any] = {
                "id": f"chatcmpl-{self._token_label}",
                "object": "chat.completion.chunk",
                "created": 1700000000,
                "model": BENCH_MODEL,
                "choices": [
                    {
                        "index": 0,
                        "delta": {"content": f"{self._token_label}-{idx} "},
                        "finish_reason": "stop" if is_last else None,
                    }
                ],
            }
            if is_last:
                delta_chunk["usage"] = {
                    "prompt_tokens": 12,
                    "completion_tokens": self._chunk_count * 2,
                    "total_tokens": 12 + self._chunk_count * 2,
                }
            yield f"data: {json.dumps(delta_chunk)}\n\n".encode("utf-8")

        yield b"data: [DONE]\n\n"


def _build_sse_chunks_sync(token_label: str, chunk_count: int = 3) -> list[bytes]:
    """Build deterministic SSE frames for the loopback ThreadingHTTPServer."""
    frames: list[bytes] = []
    role_chunk = {
        "id": f"chatcmpl-{token_label}",
        "object": "chat.completion.chunk",
        "created": 1700000000,
        "model": BENCH_MODEL,
        "choices": [{"index": 0, "delta": {"role": "assistant"}}],
    }
    frames.append(f"data: {json.dumps(role_chunk)}\n\n".encode("utf-8"))
    for idx in range(max(1, chunk_count)):
        is_last = idx == chunk_count - 1
        delta_chunk: dict[str, Any] = {
            "id": f"chatcmpl-{token_label}",
            "object": "chat.completion.chunk",
            "created": 1700000000,
            "model": BENCH_MODEL,
            "choices": [
                {
                    "index": 0,
                    "delta": {"content": f"{token_label}-{idx} "},
                    "finish_reason": "stop" if is_last else None,
                }
            ],
        }
        if is_last:
            delta_chunk["usage"] = {
                "prompt_tokens": 12,
                "completion_tokens": chunk_count * 2,
                "total_tokens": 12 + chunk_count * 2,
            }
        frames.append(f"data: {json.dumps(delta_chunk)}\n\n".encode("utf-8"))
    frames.append(b"data: [DONE]\n\n")
    return frames


class _LoopbackUpstreamState:
    """Thread-safe counters and mode flags for the ephemeral loopback HTTP upstream."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.primary_calls = 0
        self.secondary_calls = 0

    def record_primary(self) -> int:
        with self.lock:
            self.primary_calls += 1
            return self.primary_calls

    def record_secondary(self) -> int:
        with self.lock:
            self.secondary_calls += 1
            return self.secondary_calls

    def snapshot_counts(self) -> tuple[int, int]:
        with self.lock:
            return self.primary_calls, self.secondary_calls


class _LoopbackUpstreamServer:
    """Context-managed ephemeral port-0 ThreadingHTTPServer bound strictly to 127.0.0.1."""

    def __init__(self, *, stream_chunk_delay: float = 0.0) -> None:
        self.state = _LoopbackUpstreamState()
        self.stream_chunk_delay = stream_chunk_delay
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port = 0

    def __enter__(self) -> _LoopbackUpstreamServer:
        state = self.state
        delay = self.stream_chunk_delay

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _send_json(self, status_code: int, payload: dict[str, Any]) -> None:
                encoded = json.dumps(payload).encode("utf-8")
                self.send_response(status_code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)
                self.wfile.flush()

            def do_GET(self) -> None:
                if self.path.endswith("/models"):
                    self._send_json(
                        200,
                        {
                            "object": "list",
                            "data": [
                                {
                                    "id": BENCH_MODEL,
                                    "object": "model",
                                    "owned_by": "nvidia",
                                }
                            ],
                        },
                    )
                    return
                self._send_json(404, {"error": {"message": "not found"}})

            def do_POST(self) -> None:
                length_raw = self.headers.get("Content-Length", "0")
                try:
                    content_length = max(0, int(length_raw))
                except ValueError:
                    content_length = 0
                raw_body = self.rfile.read(content_length) if content_length > 0 else b"{}"
                try:
                    body = json.loads(raw_body.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    self._send_json(400, {"error": {"message": "invalid json"}})
                    return

                if self.path.startswith("/primary/"):
                    state.record_primary()
                    self._send_json(
                        503,
                        {"error": {"message": "primary synthetic 503"}},
                    )
                    return

                if self.path.startswith("/secondary/"):
                    state.record_secondary()

                if bool(body.get("stream")):
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Cache-Control", "no-cache")
                    self.end_headers()
                    frames = _build_sse_chunks_sync("loop", chunk_count=3)
                    for idx, frame in enumerate(frames):
                        if idx > 0 and idx < len(frames) - 1 and delay > 0.0:
                            time.sleep(delay)
                        self.wfile.write(frame)
                        self.wfile.flush()
                    return

                self._send_json(
                    200,
                    {
                        "id": "chatcmpl-bench-loop",
                        "object": "chat.completion",
                        "created": 1700000000,
                        "model": body.get("model", BENCH_MODEL),
                        "choices": [
                            {
                                "index": 0,
                                "message": {"role": "assistant", "content": "ok"},
                                "finish_reason": "stop",
                            }
                        ],
                        "usage": {
                            "prompt_tokens": 10,
                            "completion_tokens": 2,
                            "total_tokens": 12,
                        },
                    },
                )

        server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        server.daemon_threads = True
        self._server = server
        self.port = int(server.server_address[1])
        self._thread = threading.Thread(target=server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5.0)
        self._server = None
        self._thread = None


def _percentile(values: list[float], pct: float) -> float:
    """Compute linear-interpolated percentile over a non-empty list of finite floats."""
    if not values:
        raise ValueError("Cannot compute percentile of an empty list.")
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    rank = (len(ordered) - 1) * (pct / 100.0)
    low = math.floor(rank)
    high = math.ceil(rank)
    if low == high:
        return ordered[low]
    weight = rank - low
    return ordered[low] + (ordered[high] - ordered[low]) * weight


def _summarize_ms(values: list[float]) -> dict[str, Any]:
    """Return rounded distribution summary in milliseconds."""
    if not values:
        raise ValueError("Cannot summarize empty latency samples.")
    for val in values:
        if not math.isfinite(val) or val < 0.0:
            raise ValueError(f"Invalid latency sample: {val!r}")
    total = sum(values)
    return {
        "n": len(values),
        "min_ms": round(min(values), 4),
        "p50_ms": round(_percentile(values, 50.0), 4),
        "p95_ms": round(_percentile(values, 95.0), 4),
        "p99_ms": round(_percentile(values, 99.0), 4),
        "max_ms": round(max(values), 4),
        "mean_ms": round(total / len(values), 4),
    }


def _git_commit_short() -> str | None:
    """Return short HEAD SHA if git is available inside the repository, else None."""
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=str(_REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    sha = proc.stdout.strip()
    return sha or None


def _build_bench_config(
    *,
    sqlite_path: str,
    accounts: list[AccountSlot],
    allow_local_providers: bool = False,
    allowed_local_cidrs: tuple[str, ...] = (),
    routing_strategy: str = "headroom",
) -> GatewayConfig:
    """Build an isolated GatewayConfig without reading .env or gateway.yaml."""
    generous_limit = ModelQuotaSpec(
        rpm=100_000,
        tpm=100_000_000,
        rpd=1_000_000,
        context_window=131072,
    )
    model_limits = build_model_limits()
    model_limits[BENCH_MODEL] = generous_limit
    provider_defaults = build_provider_defaults()
    provider_defaults["nvidia"] = generous_limit

    return GatewayConfig(
        server=ServerSettings(
            host="127.0.0.1",
            port=0,
            sqlite_path=sqlite_path,
            allow_local_providers=allow_local_providers,
            allowed_local_cidrs=allowed_local_cidrs,
            routing_strategy=routing_strategy,
            metrics_enabled=True,
            response_cache_enabled=False,
            dlp_enabled=False,
        ),
        client_keys={BENCH_API_KEY},
        accounts=accounts,
        provider_defaults=provider_defaults,
        model_limits=model_limits,
        provider_model_limits={("nvidia", BENCH_MODEL): generous_limit},
        langfuse=LangfuseSettings(enabled=False),
    )


def _sum_in_flight(snapshot: dict[str, Any]) -> int:
    """Sum in_flight lease counts across every account and model in a ledger snapshot."""
    total = 0
    for acc in snapshot.get("accounts", ()):
        for model_view in acc.get("models", {}).values():
            total += int(model_view.get("in_flight", 0))
    return total


def _make_prompt_payload(rng: random.Random, *, stream: bool, idx: int) -> dict[str, Any]:
    """Generate a deterministic small chat completion payload using the run RNG seed."""
    pad_len = rng.randint(8, 24)
    return {
        "model": BENCH_MODEL,
        "stream": stream,
        "messages": [
            {
                "role": "user",
                "content": f"bench-{idx}-" + ("x" * pad_len),
            }
        ],
    }


def _make_mock_handler(*, stream_chunk_delay: float = 0.0) -> Any:
    """Return an httpx.MockTransport handler serving /models and chat completions."""

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if request.method == "GET" and url.endswith("/models"):
            return httpx.Response(
                200,
                json={
                    "object": "list",
                    "data": [
                        {
                            "id": BENCH_MODEL,
                            "object": "model",
                            "owned_by": "nvidia",
                        }
                    ],
                },
            )
        body = json.loads(request.content.decode("utf-8"))
        if bool(body.get("stream")):
            return httpx.Response(
                200,
                headers={"content-type": "text/event-stream"},
                stream=_MockSSEStream(
                    token_label="tok",
                    delay_between_chunks=stream_chunk_delay,
                    chunk_count=3,
                ),
            )
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-bench-mock",
                "object": "chat.completion",
                "created": 1700000000,
                "model": body.get("model", BENCH_MODEL),
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": "ok"},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {
                    "prompt_tokens": 10,
                    "completion_tokens": 2,
                    "total_tokens": 12,
                },
            },
        )

    return handler


def _inspect_sse_event_line(raw_line: bytes) -> tuple[bool, bool, bool]:
    """Return (has_content_delta, has_injected_usage_chunk, is_done) for one SSE data line."""
    line = raw_line.strip()
    if not line.startswith(b"data:"):
        return False, False, False
    payload_bytes = line[5:].strip()
    if payload_bytes == b"[DONE]":
        return False, False, True
    try:
        parsed = json.loads(payload_bytes.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        return False, False, False
    if not isinstance(parsed, dict):
        return False, False, False

    has_content = False
    choices = parsed.get("choices")
    if isinstance(choices, list):
        for choice in choices:
            if not isinstance(choice, dict):
                continue
            delta = choice.get("delta")
            if isinstance(delta, dict):
                content = delta.get("content")
                if isinstance(content, str) and content != "":
                    has_content = True
                    break

    usage = parsed.get("usage")
    has_injected_usage = (
        isinstance(choices, list)
        and len(choices) == 0
        and isinstance(usage, dict)
        and "cost" in usage
    )
    return has_content, has_injected_usage, False


async def _call_asgi_sse(
    app: Any,
    *,
    path: str,
    headers: dict[str, str],
    body_bytes: bytes,
) -> dict[str, Any]:
    """Invoke an ASGI app directly to observe unbuffered chunk-by-chunk SSE arrival times."""
    raw_headers = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in headers.items()]
    raw_headers.append((b"content-length", str(len(body_bytes)).encode("latin-1")))
    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "headers": raw_headers,
        "server": ("gateway.local", 80),
        "client": ("127.0.0.1", 0),
        "root_path": "",
    }

    sent_body = False
    response_complete = asyncio.Event()
    status_code: int | None = None
    first_content_ms: float | None = None
    chunk_count = 0
    line_buf = bytearray()
    saw_done = False
    saw_usage_before_done = False
    t_start = time.perf_counter()

    async def receive() -> dict[str, Any]:
        nonlocal sent_body
        if not sent_body:
            sent_body = True
            return {"type": "http.request", "body": body_bytes, "more_body": False}
        await response_complete.wait()
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        nonlocal status_code, first_content_ms, chunk_count, saw_done, saw_usage_before_done
        msg_type = message["type"]
        if msg_type == "http.response.start":
            status_code = int(message["status"])
            return
        if msg_type != "http.response.body":
            return
        chunk = message.get("body", b"")
        if chunk:
            chunk_count += 1
            now_ms = (time.perf_counter() - t_start) * 1000.0
            line_buf.extend(chunk)
            while True:
                lf = line_buf.find(b"\n")
                if lf == -1:
                    break
                raw_line = bytes(line_buf[:lf])
                del line_buf[: lf + 1]
                has_content, has_usage, is_done = _inspect_sse_event_line(raw_line)
                if has_content and first_content_ms is None:
                    first_content_ms = now_ms
                if has_usage and not saw_done:
                    saw_usage_before_done = True
                if is_done:
                    saw_done = True
        if not message.get("more_body", False):
            response_complete.set()

    await app(scope, receive, send)
    total_ms = (time.perf_counter() - t_start) * 1000.0
    if line_buf:
        has_content, has_usage, is_done = _inspect_sse_event_line(bytes(line_buf))
        if has_content and first_content_ms is None:
            first_content_ms = total_ms
        if has_usage and not saw_done:
            saw_usage_before_done = True
        if is_done:
            saw_done = True

    return {
        "status_code": status_code or 0,
        "ttft_ms": first_content_ms,
        "total_ms": total_ms,
        "chunk_count": chunk_count,
        "saw_done": saw_done,
        "saw_usage_before_done": saw_usage_before_done,
    }


async def _bench_non_stream_latency(
    *,
    app: Any,
    baseline_client: httpx.AsyncClient,
    baseline_url: str,
    iterations: int,
    warmup_iterations: int,
    rng: random.Random,
) -> dict[str, Any]:
    """Measure direct upstream baseline vs minusgateway ASGI non-stream latency."""
    headers = {"Authorization": f"Bearer {BENCH_API_KEY}"}
    upstream_headers = {"Authorization": f"Bearer {BENCH_UPSTREAM_KEY}"}
    baseline_samples: list[float] = []
    gateway_samples: list[float] = []
    errors = 0

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://gateway.local",
        trust_env=False,
    ) as gw_client:
        for i in range(warmup_iterations):
            payload = _make_prompt_payload(rng, stream=False, idx=i)
            r_base = await baseline_client.post(baseline_url, headers=upstream_headers, json=payload)
            r_gw = await gw_client.post("/v1/chat/completions", headers=headers, json=payload)
            if r_base.status_code != 200 or r_gw.status_code != 200:
                errors += 1

        for i in range(iterations):
            payload = _make_prompt_payload(rng, stream=False, idx=warmup_iterations + i)
            t0 = time.perf_counter()
            r_base = await baseline_client.post(baseline_url, headers=upstream_headers, json=payload)
            t1 = time.perf_counter()
            if r_base.status_code != 200:
                errors += 1
            else:
                baseline_samples.append((t1 - t0) * 1000.0)

            t2 = time.perf_counter()
            r_gw = await gw_client.post("/v1/chat/completions", headers=headers, json=payload)
            t3 = time.perf_counter()
            if r_gw.status_code != 200:
                errors += 1
            else:
                gateway_samples.append((t3 - t2) * 1000.0)

    baseline_stats = _summarize_ms(baseline_samples)
    gateway_stats = _summarize_ms(gateway_samples)
    return {
        "baseline_ms": baseline_stats,
        "gateway_ms": gateway_stats,
        "overhead_delta_ms": {
            "p50_ms": round(gateway_stats["p50_ms"] - baseline_stats["p50_ms"], 4),
            "p95_ms": round(gateway_stats["p95_ms"] - baseline_stats["p95_ms"], 4),
            "p99_ms": round(gateway_stats["p99_ms"] - baseline_stats["p99_ms"], 4),
            "mean_ms": round(gateway_stats["mean_ms"] - baseline_stats["mean_ms"], 4),
        },
        "errors": errors,
    }


async def _bench_streaming_ttft(
    *,
    app: Any,
    iterations: int,
    warmup_iterations: int,
    rng: random.Random,
) -> dict[str, Any]:
    """Measure unbuffered client-observed streaming TTFT through SSEDoneSplitter + usage chunk."""
    headers = {
        "Authorization": f"Bearer {BENCH_API_KEY}",
        "Content-Type": "application/json",
    }
    ttft_samples: list[float] = []
    total_samples: list[float] = []
    usage_chunks_verified = 0
    errors = 0

    for i in range(warmup_iterations):
        body = json.dumps(_make_prompt_payload(rng, stream=True, idx=i)).encode("utf-8")
        res = await _call_asgi_sse(app, path="/v1/chat/completions", headers=headers, body_bytes=body)
        if res["status_code"] != 200 or not res["saw_done"] or not res["saw_usage_before_done"]:
            errors += 1

    for i in range(iterations):
        body = json.dumps(
            _make_prompt_payload(rng, stream=True, idx=warmup_iterations + i)
        ).encode("utf-8")
        res = await _call_asgi_sse(app, path="/v1/chat/completions", headers=headers, body_bytes=body)
        if (
            res["status_code"] != 200
            or res["ttft_ms"] is None
            or not res["saw_done"]
            or not res["saw_usage_before_done"]
        ):
            errors += 1
            continue
        usage_chunks_verified += 1
        ttft_samples.append(float(res["ttft_ms"]))
        total_samples.append(float(res["total_ms"]))

    return {
        "ttft_ms": _summarize_ms(ttft_samples),
        "total_ms": _summarize_ms(total_samples),
        "usage_chunks_verified": usage_chunks_verified,
        "errors": errors,
    }


async def _bench_concurrent_sse(
    *,
    app: Any,
    config: GatewayConfig,
    sse_streams: int,
    concurrency: int,
    rng: random.Random,
) -> dict[str, Any]:
    """Run concurrent SSE streams and verify zero errors and zero leaked in_flight leases."""
    headers = {
        "Authorization": f"Bearer {BENCH_API_KEY}",
        "Content-Type": "application/json",
    }
    sem = asyncio.Semaphore(max(1, concurrency))
    payloads = [
        json.dumps(_make_prompt_payload(rng, stream=True, idx=i)).encode("utf-8")
        for i in range(sse_streams)
    ]

    async def _run_one(body: bytes) -> dict[str, Any]:
        async with sem:
            return await _call_asgi_sse(
                app,
                path="/v1/chat/completions",
                headers=headers,
                body_bytes=body,
            )

    t0 = time.perf_counter()
    results = await asyncio.gather(*(_run_one(p) for p in payloads), return_exceptions=True)
    elapsed = max(1e-9, time.perf_counter() - t0)

    errors = 0
    completed = 0
    usage_chunks_verified = 0
    total_chunks = 0
    for item in results:
        if isinstance(item, BaseException):
            errors += 1
            continue
        if (
            item["status_code"] != 200
            or item["ttft_ms"] is None
            or not item["saw_done"]
            or not item["saw_usage_before_done"]
        ):
            errors += 1
            continue
        completed += 1
        usage_chunks_verified += 1
        total_chunks += int(item["chunk_count"])

    snapshot = await app.state.runtime.ledger.snapshot(config)
    leaked_in_flight = _sum_in_flight(snapshot)
    active_after = int(app.state.runtime.active_requests)

    return {
        "streams_requested": sse_streams,
        "streams_completed": completed,
        "concurrency": min(concurrency, sse_streams) if sse_streams > 0 else concurrency,
        "elapsed_seconds": round(elapsed, 6),
        "streams_per_second": round(completed / elapsed, 4),
        "chunks_per_second": round(total_chunks / elapsed, 4),
        "usage_chunks_verified": usage_chunks_verified,
        "active_requests_after": active_after,
        "leaked_in_flight_leases": leaked_in_flight,
        "errors": errors,
    }


async def _bench_ledger_rps(
    *,
    ops: int,
    concurrency: int,
    sqlite_path: str,
) -> dict[str, Any]:
    """Measure SQLite WAL QuotaLedger acquire+commit RPS under concurrent async tasks."""
    account_count = max(4, min(32, concurrency))
    accounts = [
        AccountSlot(
            id=f"ledger-acc-{i}",
            provider="nvidia",
            base_url="https://bench.invalid/v1",
            api_key=f"nvapi-ledger-bench-{i:04d}",
            quota_group=f"ledger-group-{i}",
        )
        for i in range(account_count)
    ]
    cfg = _build_bench_config(sqlite_path=sqlite_path, accounts=accounts)
    targets = [("nvidia", BENCH_MODEL)]
    ledger = QuotaLedger(sqlite_path=sqlite_path)
    try:
        ro_conn = sqlite3.connect(sqlite_path)
        try:
            wal_mode = str(ro_conn.execute("PRAGMA journal_mode").fetchone()[0]).lower()
        finally:
            ro_conn.close()

        # Single warmup acquire+commit before timing.
        warm_lease = await ledger.acquire_next_lease(
            targets=targets,
            config=cfg,
            estimated_tokens=64,
        )
        if warm_lease is None:
            raise RuntimeError("Warmup ledger acquire returned None.")
        await ledger.commit_success(warm_lease, actual_tokens=64, latency_ms=1.0)

        sem = asyncio.Semaphore(max(1, concurrency))
        op_latencies: list[float] = []
        errors = 0
        completed = 0

        async def _run_op() -> float | None:
            async with sem:
                t_start = time.perf_counter()
                lease = await ledger.acquire_next_lease(
                    targets=targets,
                    config=cfg,
                    estimated_tokens=64,
                )
                if lease is None:
                    return None
                await ledger.commit_success(lease, actual_tokens=64, latency_ms=1.0)
                return (time.perf_counter() - t_start) * 1000.0

        t0 = time.perf_counter()
        results = await asyncio.gather(*(_run_op() for _ in range(ops)), return_exceptions=True)
        elapsed = max(1e-9, time.perf_counter() - t0)

        for item in results:
            if isinstance(item, BaseException) or item is None:
                errors += 1
                continue
            completed += 1
            op_latencies.append(float(item))

        snapshot = await ledger.snapshot(cfg)
        leaked_in_flight = _sum_in_flight(snapshot)

        return {
            "ops_requested": ops,
            "ops_completed": completed,
            "concurrency": min(concurrency, ops) if ops > 0 else concurrency,
            "elapsed_seconds": round(elapsed, 6),
            "rps": round(completed / elapsed, 4),
            "op_latency_ms": _summarize_ms(op_latencies),
            "wal_mode": wal_mode,
            "leaked_in_flight_leases": leaked_in_flight,
            "errors": errors,
        }
    finally:
        ledger.close()


async def _bench_failover_recovery(
    *,
    mode: str,
    sqlite_path: str,
) -> dict[str, Any]:
    """Measure failover latency when primary returns 503 and verify OPEN circuit is skipped."""
    loopback_server: _LoopbackUpstreamServer | None = None
    mock_counts = {"primary": 0, "secondary": 0}
    transport: httpx.AsyncBaseTransport | None = None

    if mode == "loopback":
        loopback_server = _LoopbackUpstreamServer(stream_chunk_delay=0.0)
        loopback_server.__enter__()
        primary_url = f"http://127.0.0.1:{loopback_server.port}/primary/v1"
        secondary_url = f"http://127.0.0.1:{loopback_server.port}/secondary/v1"
        allow_local = True
        allowed_cidrs = ("127.0.0.1/32",)
    else:
        primary_url = "https://primary.bench.local/v1"
        secondary_url = "https://secondary.bench.local/v1"
        allow_local = False
        allowed_cidrs = ()

        def _failover_handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if request.method == "GET" and url.endswith("/models"):
                return httpx.Response(
                    200,
                    json={
                        "object": "list",
                        "data": [
                            {
                                "id": BENCH_MODEL,
                                "object": "model",
                                "owned_by": "nvidia",
                            }
                        ],
                    },
                )
            if "primary.bench.local" in url:
                mock_counts["primary"] += 1
                return httpx.Response(503, json={"error": {"message": "primary synthetic 503"}})
            mock_counts["secondary"] += 1
            return httpx.Response(
                200,
                json={
                    "id": "chatcmpl-bench-failover",
                    "object": "chat.completion",
                    "created": 1700000000,
                    "model": BENCH_MODEL,
                    "choices": [
                        {
                            "index": 0,
                            "message": {"role": "assistant", "content": "ok-secondary"},
                            "finish_reason": "stop",
                        }
                    ],
                    "usage": {
                        "prompt_tokens": 8,
                        "completion_tokens": 2,
                        "total_tokens": 10,
                    },
                },
            )

        transport = httpx.MockTransport(_failover_handler)

    try:
        accounts = [
            AccountSlot(
                id="bench-primary",
                provider="nvidia",
                base_url=primary_url,
                api_key=BENCH_UPSTREAM_KEY,
                quota_group="bench-primary-group",
                priority=1,
            ),
            AccountSlot(
                id="bench-secondary",
                provider="nvidia",
                base_url=secondary_url,
                api_key=BENCH_SECONDARY_KEY,
                quota_group="bench-secondary-group",
                priority=2,
            ),
        ]
        cfg = _build_bench_config(
            sqlite_path=sqlite_path,
            accounts=accounts,
            allow_local_providers=allow_local,
            allowed_local_cidrs=allowed_cidrs,
            routing_strategy="strict_priority",
        )
        app = create_app(config=cfg, transport=transport)
        headers = {"Authorization": f"Bearer {BENCH_API_KEY}"}
        payload = {
            "model": BENCH_MODEL,
            "stream": False,
            "messages": [{"role": "user", "content": "failover-check"}],
        }

        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://gateway.local",
                trust_env=False,
            ) as client:
                # Warm model catalog before measuring failover request latency.
                await client.get("/v1/models", headers=headers)

                t0 = time.perf_counter()
                r1 = await client.post("/v1/chat/completions", headers=headers, json=payload)
                first_failover_ms = (time.perf_counter() - t0) * 1000.0

                if loopback_server is not None:
                    p1, _ = loopback_server.state.snapshot_counts()
                else:
                    p1 = mock_counts["primary"]

                snap_after_first = await app.state.runtime.ledger.snapshot(cfg)
                primary_cb_state = "UNKNOWN"
                for acc in snap_after_first.get("accounts", ()):
                    if acc.get("id") == "bench-primary":
                        model_view = acc.get("models", {}).get(BENCH_MODEL, {})
                        primary_cb_state = str(model_view.get("circuit_state", "UNKNOWN"))
                        break

                t1 = time.perf_counter()
                r2 = await client.post("/v1/chat/completions", headers=headers, json=payload)
                post_open_ms = (time.perf_counter() - t1) * 1000.0

                if loopback_server is not None:
                    p2, s2 = loopback_server.state.snapshot_counts()
                else:
                    p2 = mock_counts["primary"]
                    s2 = mock_counts["secondary"]

                snap_final = await app.state.runtime.ledger.snapshot(cfg)
                leaked_in_flight = _sum_in_flight(snap_final)

        first_attempts = int(r1.headers.get("x-gateway-attempts", "0"))
        second_attempts = int(r2.headers.get("x-gateway-attempts", "0"))
        first_account = r1.headers.get("x-gateway-account", "")
        second_account = r2.headers.get("x-gateway-account", "")
        primary_skipped = (p2 == p1) and (second_attempts == 1) and (primary_cb_state == "OPEN")

        errors = 0
        if (
            r1.status_code != 200
            or r2.status_code != 200
            or first_account != "bench-secondary"
            or second_account != "bench-secondary"
            or first_attempts != 2
            or not primary_skipped
        ):
            errors = 1

        return {
            "first_failover_ms": round(first_failover_ms, 4),
            "post_open_ms": round(post_open_ms, 4),
            "first_attempts": first_attempts,
            "second_attempts": second_attempts,
            "first_account": first_account,
            "second_account": second_account,
            "primary_calls_after_first": p1,
            "primary_calls_after_second": p2,
            "secondary_calls_after_second": s2,
            "primary_circuit_state": primary_cb_state,
            "primary_skipped_when_open": primary_skipped,
            "leaked_in_flight_leases": leaked_in_flight,
            "errors": errors,
        }
    finally:
        if loopback_server is not None:
            loopback_server.__exit__(None, None, None)


def resolve_config(
    *,
    quick: bool = False,
    mode: str = "mock",
    iterations: int | None = None,
    concurrency: int | None = None,
    sse_streams: int | None = None,
    seed: int = 42,
    output_json: str | None = None,
) -> BenchmarkConfig:
    """Resolve CLI options into a validated BenchmarkConfig."""
    if mode not in ("mock", "loopback"):
        raise ValueError(f"Unsupported mode {mode!r}; expected 'mock' or 'loopback'.")
    default_iterations = 20 if quick else 100
    default_concurrency = 8 if quick else 20
    default_sse_streams = 8 if quick else 32

    resolved_iterations = max(1, int(iterations if iterations is not None else default_iterations))
    resolved_concurrency = max(1, int(concurrency if concurrency is not None else default_concurrency))
    resolved_sse_streams = max(1, int(sse_streams if sse_streams is not None else default_sse_streams))
    resolved_ledger_ops = (
        max(resolved_concurrency * 4, resolved_iterations * 4)
        if quick
        else max(resolved_concurrency * 10, resolved_iterations * 4)
    )
    resolved_warmup = min(5, max(1, resolved_iterations // 10))

    return BenchmarkConfig(
        mode=mode,
        quick=quick,
        iterations=resolved_iterations,
        concurrency=resolved_concurrency,
        sse_streams=resolved_sse_streams,
        ledger_ops=resolved_ledger_ops,
        warmup_iterations=resolved_warmup,
        seed=int(seed),
        output_json=output_json,
    )


async def run_benchmarks(config: BenchmarkConfig) -> dict[str, Any]:
    """Execute all 5 local benchmark suites and return a JSON-serializable receipt."""
    rng = random.Random(config.seed)
    timestamp_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
    git_commit = _git_commit_short()

    with tempfile.TemporaryDirectory(prefix="minusgateway_bench_") as tmp_dir:
        tmp_path = Path(tmp_dir)
        gateway_db = str(tmp_path / "gateway_bench.db")
        sse_db = str(tmp_path / "sse_bench.db")
        ledger_db = str(tmp_path / "ledger_bench.db")
        failover_db = str(tmp_path / "failover_bench.db")

        if config.mode == "loopback":
            with _LoopbackUpstreamServer(stream_chunk_delay=0.0) as srv_fast:
                base_url = f"http://127.0.0.1:{srv_fast.port}/v1"
                accounts = [
                    AccountSlot(
                        id="bench-0",
                        provider="nvidia",
                        base_url=base_url,
                        api_key=BENCH_UPSTREAM_KEY,
                        quota_group="bench-group-0",
                    )
                ]
                gw_cfg = _build_bench_config(
                    sqlite_path=gateway_db,
                    accounts=accounts,
                    allow_local_providers=True,
                    allowed_local_cidrs=("127.0.0.1/32",),
                )
                app = create_app(config=gw_cfg, transport=None)
                async with app.router.lifespan_context(app):
                    async with httpx.AsyncClient(trust_env=False) as baseline_client:
                        non_stream = await _bench_non_stream_latency(
                            app=app,
                            baseline_client=baseline_client,
                            baseline_url=f"{base_url}/chat/completions",
                            iterations=config.iterations,
                            warmup_iterations=config.warmup_iterations,
                            rng=rng,
                        )
                    streaming_ttft = await _bench_streaming_ttft(
                        app=app,
                        iterations=config.iterations,
                        warmup_iterations=config.warmup_iterations,
                        rng=rng,
                    )

            with _LoopbackUpstreamServer(
                stream_chunk_delay=SSE_STREAM_CHUNK_DELAY_SECONDS
            ) as srv_sse:
                sse_base_url = f"http://127.0.0.1:{srv_sse.port}/v1"
                sse_accounts = [
                    AccountSlot(
                        id="bench-sse-0",
                        provider="nvidia",
                        base_url=sse_base_url,
                        api_key=BENCH_UPSTREAM_KEY,
                        quota_group="bench-sse-group-0",
                    )
                ]
                sse_cfg = _build_bench_config(
                    sqlite_path=sse_db,
                    accounts=sse_accounts,
                    allow_local_providers=True,
                    allowed_local_cidrs=("127.0.0.1/32",),
                )
                sse_app = create_app(config=sse_cfg, transport=None)
                async with sse_app.router.lifespan_context(sse_app):
                    concurrent_sse = await _bench_concurrent_sse(
                        app=sse_app,
                        config=sse_cfg,
                        sse_streams=config.sse_streams,
                        concurrency=config.concurrency,
                        rng=rng,
                    )
        else:
            accounts = [
                AccountSlot(
                    id="bench-0",
                    provider="nvidia",
                    base_url="https://bench.local/v1",
                    api_key=BENCH_UPSTREAM_KEY,
                    quota_group="bench-group-0",
                )
            ]
            gw_cfg = _build_bench_config(sqlite_path=gateway_db, accounts=accounts)
            fast_transport = httpx.MockTransport(_make_mock_handler(stream_chunk_delay=0.0))
            app = create_app(config=gw_cfg, transport=fast_transport)
            async with app.router.lifespan_context(app):
                async with httpx.AsyncClient(
                    transport=httpx.MockTransport(_make_mock_handler(stream_chunk_delay=0.0)),
                    trust_env=False,
                ) as baseline_client:
                    non_stream = await _bench_non_stream_latency(
                        app=app,
                        baseline_client=baseline_client,
                        baseline_url="https://bench.local/v1/chat/completions",
                        iterations=config.iterations,
                        warmup_iterations=config.warmup_iterations,
                        rng=rng,
                    )
                streaming_ttft = await _bench_streaming_ttft(
                    app=app,
                    iterations=config.iterations,
                    warmup_iterations=config.warmup_iterations,
                    rng=rng,
                )

            sse_cfg = _build_bench_config(sqlite_path=sse_db, accounts=accounts)
            sse_transport = httpx.MockTransport(
                _make_mock_handler(stream_chunk_delay=SSE_STREAM_CHUNK_DELAY_SECONDS)
            )
            sse_app = create_app(config=sse_cfg, transport=sse_transport)
            async with sse_app.router.lifespan_context(sse_app):
                concurrent_sse = await _bench_concurrent_sse(
                    app=sse_app,
                    config=sse_cfg,
                    sse_streams=config.sse_streams,
                    concurrency=config.concurrency,
                    rng=rng,
                )

        ledger_rps = await _bench_ledger_rps(
            ops=config.ledger_ops,
            concurrency=config.concurrency,
            sqlite_path=ledger_db,
        )
        failover_recovery = await _bench_failover_recovery(
            mode=config.mode,
            sqlite_path=failover_db,
        )

    receipt: dict[str, Any] = {
        "schema_version": 1,
        "metadata": {
            "timestamp_utc": timestamp_utc,
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "os": f"{platform.system()} {platform.release()}",
            "git_commit": git_commit,
            "mode": config.mode,
            "quick": config.quick,
            "seed": config.seed,
            "parameters": {
                "iterations": config.iterations,
                "concurrency": config.concurrency,
                "sse_streams": config.sse_streams,
                "ledger_ops": config.ledger_ops,
                "warmup_iterations": config.warmup_iterations,
                "mode": config.mode,
                "quick": config.quick,
                "seed": config.seed,
            },
            "note": (
                "Local synthetic upstream (mock or loopback). "
                "Does not measure live WAN provider latency."
            ),
        },
        "non_stream_latency": non_stream,
        "streaming_ttft": streaming_ttft,
        "concurrent_sse": concurrent_sse,
        "ledger_rps": ledger_rps,
        "failover_recovery": failover_recovery,
    }
    # Fail immediately if any metric produced NaN or Infinity.
    json.dumps(receipt, allow_nan=False)
    return receipt


def format_markdown_table(receipt: dict[str, Any]) -> str:
    """Format a measured benchmark receipt into a concise Markdown summary table."""
    meta = receipt["metadata"]
    ns = receipt["non_stream_latency"]
    st = receipt["streaming_ttft"]
    cs = receipt["concurrent_sse"]
    lr = receipt["ledger_rps"]
    fr = receipt["failover_recovery"]

    lines = [
        "### minusgateway Local Benchmark Summary",
        "",
        (
            f"- Mode: `{meta['mode']}` | Quick: `{meta['quick']}` | "
            f"Seed: `{meta['seed']}` | Commit: `{meta['git_commit'] or 'unknown'}`"
        ),
        (
            f"- Python: `{meta['python_version']}` | OS: `{meta['os']}` | "
            f"UTC: `{meta['timestamp_utc']}`"
        ),
        f"- Caveat: {meta['note']}",
        "",
        "| Benchmark | Key Metric | p50 | p95 | p99 | Errors | Notes |",
        "| --- | --- | ---: | ---: | ---: | ---: | --- |",
        (
            f"| Non-stream baseline | n={ns['baseline_ms']['n']} | "
            f"{ns['baseline_ms']['p50_ms']:.3f} ms | "
            f"{ns['baseline_ms']['p95_ms']:.3f} ms | "
            f"{ns['baseline_ms']['p99_ms']:.3f} ms | "
            f"{ns['errors']} | direct {meta['mode']} upstream |"
        ),
        (
            f"| Non-stream gateway ASGI | n={ns['gateway_ms']['n']} | "
            f"{ns['gateway_ms']['p50_ms']:.3f} ms | "
            f"{ns['gateway_ms']['p95_ms']:.3f} ms | "
            f"{ns['gateway_ms']['p99_ms']:.3f} ms | "
            f"{ns['errors']} | full ASGI + WAL stack |"
        ),
        (
            f"| Non-stream overhead delta | gw - baseline | "
            f"{ns['overhead_delta_ms']['p50_ms']:.3f} ms | "
            f"{ns['overhead_delta_ms']['p95_ms']:.3f} ms | "
            f"{ns['overhead_delta_ms']['p99_ms']:.3f} ms | "
            f"{ns['errors']} | derived difference |"
        ),
        (
            f"| Streaming TTFT | n={st['ttft_ms']['n']} | "
            f"{st['ttft_ms']['p50_ms']:.3f} ms | "
            f"{st['ttft_ms']['p95_ms']:.3f} ms | "
            f"{st['ttft_ms']['p99_ms']:.3f} ms | "
            f"{st['errors']} | usage chunks={st['usage_chunks_verified']} |"
        ),
        (
            f"| Concurrent SSE | {cs['streams_per_second']:.2f} streams/s | "
            f"n/a | n/a | n/a | "
            f"{cs['errors']} | {cs['streams_completed']}/{cs['streams_requested']} done, "
            f"conc={cs['concurrency']}, leaked={cs['leaked_in_flight_leases']} |"
        ),
        (
            f"| QuotaLedger WAL RPS | {lr['rps']:.2f} ops/s | "
            f"{lr['op_latency_ms']['p50_ms']:.3f} ms | "
            f"{lr['op_latency_ms']['p95_ms']:.3f} ms | "
            f"{lr['op_latency_ms']['p99_ms']:.3f} ms | "
            f"{lr['errors']} | wal={lr['wal_mode']}, ops={lr['ops_completed']}, "
            f"leaked={lr['leaked_in_flight_leases']} |"
        ),
        (
            f"| Failover recovery (503) | 1st={fr['first_failover_ms']:.3f} ms | "
            f"2nd={fr['post_open_ms']:.3f} ms | n/a | n/a | "
            f"{fr['errors']} | cb={fr['primary_circuit_state']}, "
            f"skipped={fr['primary_skipped_when_open']}, leaked={fr['leaked_in_flight_leases']} |"
        ),
    ]
    return "\n".join(lines)


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Parse benchmark CLI flags."""
    parser = argparse.ArgumentParser(
        description="Run local synthetic benchmarks for minusgateway."
    )
    parser.add_argument(
        "--quick",
        action="store_true",
        help="Use smaller smoke-sized counts suitable for CI and local dev checks.",
    )
    parser.add_argument(
        "--mode",
        choices=("mock", "loopback"),
        default="mock",
        help="Upstream mode: in-process MockTransport (default) or ephemeral port-0 HTTP loopback.",
    )
    parser.add_argument(
        "--iterations",
        type=int,
        default=None,
        help="Iterations for non-stream latency and streaming TTFT measurements.",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=None,
        help="Max concurrent async tasks for concurrent SSE and QuotaLedger RPS benchmarks.",
    )
    parser.add_argument(
        "--sse-streams",
        type=int,
        default=None,
        help="Total SSE streams to execute in the concurrent SSE benchmark.",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="RNG seed for deterministic synthetic request payloads.",
    )
    parser.add_argument(
        "--output-json",
        type=str,
        default=None,
        help="Optional path to write the JSON benchmark receipt.",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint: run benchmarks, print Markdown table and JSON receipt, save optional JSON."""
    args = parse_args(argv)
    config = resolve_config(
        quick=args.quick,
        mode=args.mode,
        iterations=args.iterations,
        concurrency=args.concurrency,
        sse_streams=args.sse_streams,
        seed=args.seed,
        output_json=args.output_json,
    )
    receipt = asyncio.run(run_benchmarks(config))
    serialized = json.dumps(receipt, indent=2, allow_nan=False)
    print(format_markdown_table(receipt))
    print("")
    print("## JSON Receipt")
    print(serialized)
    if config.output_json:
        out_path = Path(config.output_json)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(serialized + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
