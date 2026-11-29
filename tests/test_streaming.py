"""Unit and integration tests for shielded streaming, SSE parsing, partial catalog refresh, and isolated Langfuse."""

from __future__ import annotations

import asyncio
import base64
import datetime
import json
import struct
import time
from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest
from fastapi import HTTPException
from opentelemetry import trace as otel_trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from starlette.requests import Request

import minusgateway.quota_ledger as quota_ledger_mod
import minusgateway.router as router_mod
from minusgateway.catalog import ModelCatalog
from minusgateway.config import build_model_limits, build_provider_defaults
from minusgateway.events import MAX_FAILOVER_REASON_LABELS, MAX_METRIC_MODEL_SAMPLES, GatewayEventBus, GatewayMetrics
from minusgateway.models import (
    AccountSlot,
    GatewayConfig,
    LangfuseSettings,
    ServerSettings,
)
from minusgateway.quota_ledger import QuotaLedger, estimate_request_tokens
from minusgateway.router import (
    MAX_CAPTURED_OUTPUT_CHARS,
    MAX_SSE_LINE_BYTES,
    RETRYABLE_STATUS_CODES,
    STREAM_OPTIONS_CACHE_MAXLEN,
    GatewayRouter,
    SafeStreamingResponse,
    _SSEState,
    _extract_usage_details,
    _extract_usage_tokens,
    _safe_nonneg_int,
)
from minusgateway.security import ClientPrincipal
from minusgateway.telemetry import TelemetryRecorder


def _make_accounts(*providers: str) -> list[AccountSlot]:
    urls = {
        "gemini": "https://gemini.mock/v1beta/openai/",
        "nvidia": "https://nvidia.mock/v1",
        "opencode": "https://opencode.mock/inference/v1",
    }
    keys = {
        "gemini": "AIzaStreamSecret0001",
        "nvidia": "nvapi-stream-secret-0001",
        "opencode": "oc_sk_stream_secret_0001",
    }
    slots: list[AccountSlot] = []
    for prov in providers:
        slots.append(
            AccountSlot(
                id=f"{prov}-0",
                provider=prov,
                base_url=urls.get(prov, f"https://{prov}.mock/v1"),
                api_key=keys.get(prov, f"sk-{prov}-secret-0001"),
                quota_group=f"{prov}-proj-0",
            )
        )
    return slots


def _make_config(
    accounts: list[AccountSlot],
    *,
    stream_total_timeout_seconds: float = 600.0,
    langfuse: LangfuseSettings | None = None,
) -> GatewayConfig:
    return GatewayConfig(
        server=ServerSettings(
            sqlite_path=":memory:",
            stream_total_timeout_seconds=stream_total_timeout_seconds,
        ),
        client_keys={"mgw-stream-client-key"},
        accounts=accounts,
        provider_defaults=build_provider_defaults(),
        model_limits=build_model_limits(),
        langfuse=langfuse or LangfuseSettings(enabled=False),
    )


def _make_request(http_version: str = "1.1", *, disconnected: bool = False) -> Request:
    async def receive() -> dict[str, Any]:
        if disconnected:
            return {"type": "http.disconnect"}
        return {"type": "http.request", "body": b"", "more_body": False}

    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": http_version,
        "method": "POST",
        "path": "/v1/chat/completions",
        "headers": [],
    }
    return Request(scope, receive)


def _make_router(
    accounts: list[AccountSlot],
    handler: Any,
    *,
    stream_total_timeout_seconds: float = 600.0,
    langfuse: LangfuseSettings | None = None,
    telemetry: TelemetryRecorder | None = None,
) -> tuple[GatewayRouter, QuotaLedger, GatewayEventBus, GatewayMetrics, httpx.AsyncClient]:
    cfg = _make_config(
        accounts,
        stream_total_timeout_seconds=stream_total_timeout_seconds,
        langfuse=langfuse,
    )
    ledger = QuotaLedger(sqlite_path=":memory:")
    bus = GatewayEventBus()
    metrics = GatewayMetrics()
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    catalog = ModelCatalog()
    rec = telemetry or TelemetryRecorder(cfg.langfuse, metrics=metrics)
    router = GatewayRouter(
        config=cfg,
        catalog=catalog,
        ledger=ledger,
        http_client=client,
        telemetry=rec,
        event_bus=bus,
        metrics=metrics,
    )
    return router, ledger, bus, metrics, client


class _ChunkedAsyncStream(httpx.AsyncByteStream):
    def __init__(
        self,
        chunks: list[bytes],
        *,
        on_close_flag: dict[str, bool] | None = None,
        delay_before_first: float = 0.0,
        delay_between_chunks: float = 0.0,
        raise_on_chunk: BaseException | None = None,
    ) -> None:
        self._chunks = chunks
        self._on_close_flag = on_close_flag
        self._delay_before_first = delay_before_first
        self._delay_between_chunks = delay_between_chunks
        self._raise_on_chunk = raise_on_chunk

    async def __aiter__(self) -> AsyncIterator[bytes]:
        if self._delay_before_first > 0:
            await asyncio.sleep(self._delay_before_first)
        for idx, chunk in enumerate(self._chunks):
            if idx > 0 and self._delay_between_chunks > 0:
                await asyncio.sleep(self._delay_between_chunks)
            yield chunk
        if self._raise_on_chunk is not None:
            raise self._raise_on_chunk

    async def aclose(self) -> None:
        if self._on_close_flag is not None:
            self._on_close_flag["closed"] = True


async def _drive_asgi_stream(
    response: SafeStreamingResponse,
    *,
    http_version: str = "1.1",
    disconnect_after_chunks: int | None = None,
    disconnect_immediately: bool = False,
    cancel_task_after_send: bool = False,
) -> tuple[list[dict[str, Any]], bool]:
    sent: list[dict[str, Any]] = []
    disconnect_event = asyncio.Event()
    send_started = asyncio.Event()
    body_chunks_sent = 0
    was_cancelled = False

    if disconnect_immediately:
        disconnect_event.set()

    async def receive() -> dict[str, Any]:
        await disconnect_event.wait()
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        nonlocal body_chunks_sent
        sent.append(message)
        if message["type"] == "http.response.start" and cancel_task_after_send:
            send_started.set()
            await asyncio.sleep(5.0)
        if message["type"] == "http.response.body" and message.get("body"):
            body_chunks_sent += 1
            if disconnect_after_chunks is not None and body_chunks_sent >= disconnect_after_chunks:
                disconnect_event.set()
                await asyncio.sleep(0.05)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": http_version,
        "method": "POST",
        "path": "/v1/chat/completions",
        "headers": [],
    }
    task = asyncio.create_task(response(scope, receive, send))
    if cancel_task_after_send:
        await send_started.wait()
        task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        was_cancelled = True
    return sent, was_cancelled


async def test_safe_streaming_response_disconnect_before_first_chunk_releases_lease() -> None:
    stream_state = {"closed": False}

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith("/models"):
            return httpx.Response(200, json={"data": [{"id": "nvidia/nemotron-3.5-lightning-30b-a3b"}]})
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            stream=_ChunkedAsyncStream(
                [b'data: {"choices":[{"delta":{"content":"hello"}}]}\n\n', b"data: [DONE]\n\n"],
                on_close_flag=stream_state,
                delay_before_first=5.0,
            ),
        )

    router, ledger, bus, metrics, client = _make_router(_make_accounts("nvidia"), handler)
    try:
        resp = await router.handle_chat_completions(
            {
                "model": "nvidia/nemotron-3.5-lightning-30b-a3b",
                "stream": True,
                "messages": [{"role": "user", "content": "hi"}],
            },
            request=_make_request(),
        )
        assert isinstance(resp, SafeStreamingResponse)

        # Case 1: ASGI http.disconnect arrives before the first chunk yields.
        _, was_cancelled = await _drive_asgi_stream(resp, disconnect_immediately=True)
        assert was_cancelled is False
        assert stream_state["closed"] is True

        snap = await ledger.snapshot(router._config)
        model_view = snap["accounts"][0]["models"]["nvidia/nemotron-3.5-lightning-30b-a3b"]
        assert model_view["in_flight"] == 0
        assert model_view["rpd_used"] == 0
        assert metrics.active_streams_gauge.labels(provider="nvidia")._value.get() == 0.0
        event_types = [e["event_type"] for e in bus.recent(limit=20)]
        assert "request.failed" in event_types
        assert "request.completed" not in event_types

        # Case 2: Task cancelled directly while send(http.response.start) is suspended (body_iterator unstarted).
        stream_state["closed"] = False
        resp2 = await router.handle_chat_completions(
            {
                "model": "nvidia/nemotron-3.5-lightning-30b-a3b",
                "stream": True,
                "messages": [{"role": "user", "content": "hi again"}],
            },
            request=_make_request(),
        )
        assert isinstance(resp2, SafeStreamingResponse)
        _, was_cancelled2 = await _drive_asgi_stream(resp2, cancel_task_after_send=True)
        assert was_cancelled2 is True
        assert stream_state["closed"] is True

        snap2 = await ledger.snapshot(router._config)
        model_view2 = snap2["accounts"][0]["models"]["nvidia/nemotron-3.5-lightning-30b-a3b"]
        assert model_view2["in_flight"] == 0
        assert model_view2["rpd_used"] == 0
    finally:
        await client.aclose()
        ledger.close()


async def test_safe_streaming_response_disconnect_mid_stream_releases_lease() -> None:
    stream_state = {"closed": False}

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith("/models"):
            return httpx.Response(200, json={"data": [{"id": "nvidia/nemotron-3.5-lightning-30b-a3b"}]})
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            stream=_ChunkedAsyncStream(
                [
                    b'data: {"choices":[{"delta":{"content":"chunk-1"}}]}\n\n',
                    b'data: {"choices":[{"delta":{"content":"chunk-2"}}]}\n\n',
                    b"data: [DONE]\n\n",
                ],
                on_close_flag=stream_state,
                delay_between_chunks=1.0,
            ),
        )

    router, ledger, bus, metrics, client = _make_router(_make_accounts("nvidia"), handler)
    try:
        resp = await router.handle_chat_completions(
            {
                "model": "nvidia/nemotron-3.5-lightning-30b-a3b",
                "stream": True,
                "messages": [{"role": "user", "content": "mid disconnect"}],
            },
            request=_make_request(),
        )
        assert isinstance(resp, SafeStreamingResponse)

        sent, _ = await _drive_asgi_stream(resp, disconnect_after_chunks=1)
        assert any(m.get("body", b"").startswith(b"data:") for m in sent)
        assert stream_state["closed"] is True

        snap = await ledger.snapshot(router._config)
        model_view = snap["accounts"][0]["models"]["nvidia/nemotron-3.5-lightning-30b-a3b"]
        assert model_view["in_flight"] == 0
        assert model_view["rpd_used"] == 0
        assert metrics.active_streams_gauge.labels(provider="nvidia")._value.get() == 0.0
        assert bus.recent(limit=5)[-1]["event_type"] == "request.failed"
    finally:
        await client.aclose()
        ledger.close()


async def test_non_streaming_cancelled_error_and_invalid_200_json_release_lease() -> None:
    def slow_post_handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith("/models"):
            return httpx.Response(200, json={"data": [{"id": "nvidia/nemotron-3.5-lightning-30b-a3b"}]})
        return httpx.Response(200, content=b"not-valid-json{{{")

    router, ledger, bus, _, client = _make_router(_make_accounts("nvidia"), slow_post_handler)
    try:
        await router._catalog.ensure_fresh(router._config.accounts, client)

        # 1) Invalid HTTP 200 JSON must not leak lease and must return 502.
        with pytest.raises(HTTPException) as exc_info:
            await router.handle_chat_completions(
                {
                    "model": "nvidia/nemotron-3.5-lightning-30b-a3b",
                    "messages": [{"role": "user", "content": "invalid json test"}],
                }
            )
        assert exc_info.value.status_code == 502
        snap1 = await ledger.snapshot(router._config)
        mv1 = snap1["accounts"][0]["models"]["nvidia/nemotron-3.5-lightning-30b-a3b"]
        assert mv1["in_flight"] == 0
        assert mv1["rpd_used"] == 0
        assert any(e["event_type"] == "failover.triggered" for e in bus.recent(limit=20))

        # Reset breaker by using a fresh ledger/router for CancelledError shielding checks.
    finally:
        await client.aclose()
        ledger.close()

    # 2) CancelledError during non-streaming client.post AND pre-headers client.send/aread.
    entered_post = asyncio.Event()
    entered_send = asyncio.Event()
    preheader_closed = {"closed": False}

    class _SlowClient(httpx.AsyncClient):
        async def post(self, *args: Any, **kwargs: Any) -> httpx.Response:
            entered_post.set()
            await asyncio.sleep(5.0)
            raise AssertionError("unreachable")

        async def send(self, request: httpx.Request, **kwargs: Any) -> httpx.Response:
            if kwargs.get("stream"):
                entered_send.set()
                await asyncio.sleep(5.0)
            return await super().send(request, **kwargs)

    cfg = _make_config(_make_accounts("nvidia"))
    ledger2 = QuotaLedger(sqlite_path=":memory:")
    client2 = _SlowClient(
        transport=httpx.MockTransport(
            lambda req: httpx.Response(200, json={"data": [{"id": "nvidia/nemotron-3.5-lightning-30b-a3b"}]})
        )
    )
    catalog2 = ModelCatalog()
    await catalog2.ensure_fresh(cfg.accounts, client2)
    router2 = GatewayRouter(
        config=cfg,
        catalog=catalog2,
        ledger=ledger2,
        http_client=client2,
        telemetry=TelemetryRecorder(cfg.langfuse),
    )
    try:
        t_non_stream = asyncio.create_task(
            router2.handle_chat_completions(
                {
                    "model": "nvidia/nemotron-3.5-lightning-30b-a3b",
                    "messages": [{"role": "user", "content": "cancel post"}],
                }
            )
        )
        await entered_post.wait()
        t_non_stream.cancel()
        with pytest.raises(asyncio.CancelledError):
            await t_non_stream

        snap_post = await ledger2.snapshot(cfg)
        assert snap_post["accounts"][0]["models"]["nvidia/nemotron-3.5-lightning-30b-a3b"]["in_flight"] == 0

        t_pre_header = asyncio.create_task(
            router2.handle_chat_completions(
                {
                    "model": "nvidia/nemotron-3.5-lightning-30b-a3b",
                    "stream": True,
                    "messages": [{"role": "user", "content": "cancel send"}],
                }
            )
        )
        await entered_send.wait()
        t_pre_header.cancel()
        with pytest.raises(asyncio.CancelledError):
            await t_pre_header

        snap_send = await ledger2.snapshot(cfg)
        assert snap_send["accounts"][0]["models"]["nvidia/nemotron-3.5-lightning-30b-a3b"]["in_flight"] == 0

        # Also test CancelledError during upstream_resp.aread() on non-200 streaming handshake.
        entered_aread = asyncio.Event()

        class _SlowAreadStream(httpx.AsyncByteStream):
            async def __aiter__(self) -> AsyncIterator[bytes]:
                entered_aread.set()
                await asyncio.sleep(5.0)
                yield b"err"

            async def aclose(self) -> None:
                preheader_closed["closed"] = True

        client3 = httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda req: httpx.Response(500, stream=_SlowAreadStream())
                if str(req.url).endswith("/chat/completions")
                else httpx.Response(200, json={"data": [{"id": "nvidia/nemotron-3.5-lightning-30b-a3b"}]})
            )
        )
        router3 = GatewayRouter(
            config=cfg,
            catalog=catalog2,
            ledger=ledger2,
            http_client=client3,
            telemetry=TelemetryRecorder(cfg.langfuse),
        )
        t_aread = asyncio.create_task(
            router3.handle_chat_completions(
                {
                    "model": "nvidia/nemotron-3.5-lightning-30b-a3b",
                    "stream": True,
                    "messages": [{"role": "user", "content": "cancel aread"}],
                }
            )
        )
        await entered_aread.wait()
        t_aread.cancel()
        with pytest.raises(asyncio.CancelledError):
            await t_aread
        await client3.aclose()
        assert preheader_closed["closed"] is True
        snap_aread = await ledger2.snapshot(cfg)
        assert snap_aread["accounts"][0]["models"]["nvidia/nemotron-3.5-lightning-30b-a3b"]["in_flight"] == 0
    finally:
        await client2.aclose()
        ledger2.close()


@pytest.mark.parametrize(
    "sse_body",
    [
        b'data: {"choices":[{"delta":{"content":"part"}}]}\n\ndata: {"error":{"message":"upstream overloaded","code":503}}\n\n',
        b'data: {"choices":[{"delta":{"content":"part"},"finish_reason":"error"}]}\n\n',
        b'event: error\ndata: {"message":"stream aborted mid-flight"}\n\n',
    ],
)
async def test_mid_stream_error_does_not_commit_rpd_or_success(sse_body: bytes) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith("/models"):
            return httpx.Response(200, json={"data": [{"id": "nvidia/nemotron-3.5-lightning-30b-a3b"}]})
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=sse_body)

    router, ledger, bus, _, client = _make_router(_make_accounts("nvidia"), handler)
    try:
        resp = await router.handle_chat_completions(
            {
                "model": "nvidia/nemotron-3.5-lightning-30b-a3b",
                "stream": True,
                "messages": [{"role": "user", "content": "error stream"}],
            },
            request=_make_request(),
        )
        assert isinstance(resp, SafeStreamingResponse)
        await _drive_asgi_stream(resp)

        snap = await ledger.snapshot(router._config)
        mv = snap["accounts"][0]["models"]["nvidia/nemotron-3.5-lightning-30b-a3b"]
        assert mv["in_flight"] == 0
        assert mv["rpd_used"] == 0
        assert mv["circuit_state"] == "OPEN"
        event_types = [e["event_type"] for e in bus.recent(limit=20)]
        assert "request.failed" in event_types
        assert "request.completed" not in event_types
    finally:
        await client.aclose()
        ledger.close()


async def test_422_and_400_stream_options_strip_retry_and_ttl_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    seen_bodies: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith("/models"):
            return httpx.Response(200, json={"data": [{"id": "nvidia/nemotron-3.5-lightning-30b-a3b"}]})
        body = json.loads(request.content.decode("utf-8"))
        seen_bodies.append(body)
        if "stream_options" in body:
            return httpx.Response(
                422,
                json={"error": {"message": "Extra inputs are not permitted: stream_options (extra_forbidden)"}},
            )
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            content=b'data: {"choices":[{"delta":{"content":"ok"}}]}\n\ndata: [DONE]\n\n',
        )

    router, ledger, _, _, client = _make_router(_make_accounts("nvidia"), handler)
    try:
        # First request: hits 422 once, strips stream_options, retries same lease and succeeds.
        resp1 = await router.handle_chat_completions(
            {
                "model": "nvidia/nemotron-3.5-lightning-30b-a3b",
                "stream": True,
                "messages": [{"role": "user", "content": "first"}],
            }
        )
        assert isinstance(resp1, SafeStreamingResponse)
        await _drive_asgi_stream(resp1)
        assert len(seen_bodies) == 2
        assert "stream_options" in seen_bodies[0]
        assert "stream_options" not in seen_bodies[1]

        # Second request: negative cache skips stream_options immediately (no 422 roundtrip).
        resp2 = await router.handle_chat_completions(
            {
                "model": "nvidia/nemotron-3.5-lightning-30b-a3b",
                "stream": True,
                "messages": [{"role": "user", "content": "second"}],
            }
        )
        assert isinstance(resp2, SafeStreamingResponse)
        await _drive_asgi_stream(resp2)
        assert len(seen_bodies) == 3
        assert "stream_options" not in seen_bodies[2]

        # 400 with "unknown field" / "include_usage" also strips stream_options and caches.
        seen_400_bodies: list[dict[str, Any]] = []

        def handler_400(request: httpx.Request) -> httpx.Response:
            if str(request.url).endswith("/models"):
                return httpx.Response(200, json={"data": [{"id": "moonshotai/kimi-k3.1-pro"}]})
            body = json.loads(request.content.decode("utf-8"))
            seen_400_bodies.append(body)
            if "stream_options" in body:
                return httpx.Response(400, json={"error": {"message": "Unknown field: include_usage"}})
            return httpx.Response(
                200,
                headers={"content-type": "text/event-stream"},
                content=b'data: {"choices":[{"delta":{"tool_calls":[{"id":"call_1","type":"function"}]}}]}\n\ndata: [DONE]\n\n',
            )

        router_400, ledger_400, _, _, client_400 = _make_router(_make_accounts("nvidia"), handler_400)
        try:
            resp_400 = await router_400.handle_chat_completions(
                {
                    "model": "moonshotai/kimi-k3.1-pro",
                    "stream": True,
                    "messages": [{"role": "user", "content": "400 stream_options"}],
                }
            )
            assert isinstance(resp_400, SafeStreamingResponse)
            await _drive_asgi_stream(resp_400)
            assert len(seen_400_bodies) == 2
            assert "stream_options" in seen_400_bodies[0]
            assert "stream_options" not in seen_400_bodies[1]
        finally:
            await client_400.aclose()
            ledger_400.close()

        # Bounded cache size check (maxlen=2048).
        for idx in range(STREAM_OPTIONS_CACHE_MAXLEN + 25):
            router._mark_stream_options_unsupported("nvidia", f"model-{idx}")
        assert len(router._stream_options_unsupported) == STREAM_OPTIONS_CACHE_MAXLEN

        # Verify TTL expiry evicts stale cache entry.
        fake_now = [1000.0]
        monkeypatch.setattr("minusgateway.router.time.monotonic", lambda: fake_now[0])
        router._mark_stream_options_unsupported("nvidia", "ttl-model")
        assert router._supports_stream_options_cached("nvidia", "ttl-model") is False
        fake_now[0] = 5000.0
        assert router._supports_stream_options_cached("nvidia", "ttl-model") is True
    finally:
        await client.aclose()
        ledger.close()


async def test_whatwg_utf8_split_multibyte_crlf_cr_eof_flush_and_ttft() -> None:
    # Includes UTF-8 BOM, split 4-byte UTF-8 char (\U0001f680), split \r\n, standalone \r,
    # role-only delta before meaningful reasoning_content token, and EOF without trailing newline.
    rocket_bytes = "\U0001f680".encode("utf-8")
    assert len(rocket_bytes) == 4
    chunks = [
        b"\xef\xbb\xbfdata: {\"choices\":[{\"delta\":{\"role\":\"assistant\"}}]}\r",
        b"\ndata: {\"choices\":[{\"delta\":{\"content\":\"\"}}]}\r",
        b'data: {"choices":[{"delta":{"reasoning_content":"think"}}]}\r\n'
        + b'data: {"choices":[{"delta":{"content":"go '
        + rocket_bytes[:2],
        rocket_bytes[2:]
        + b'"}}]}\n\n'
        + b'data: {"choices":[{"delta":{"content":"!"}}],"usage":{"prompt_tokens":5,"completion_tokens":3,"total_tokens":8}}',
    ]

    recorded: list[dict[str, Any]] = []

    class _CaptureTelemetry(TelemetryRecorder):
        def record_generation(self, **kwargs: Any) -> None:
            recorded.append(kwargs)

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith("/models"):
            return httpx.Response(200, json={"data": [{"id": "nvidia/nemotron-3.5-lightning-30b-a3b"}]})
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            stream=_ChunkedAsyncStream(chunks, delay_between_chunks=0.01),
        )

    cfg = _make_config(
        _make_accounts("nvidia"),
        langfuse=LangfuseSettings(enabled=True, public_key="pk-lf-utf8", secret_key="sk-lf-utf8", capture_content=True),
    )
    cap_telemetry = _CaptureTelemetry(cfg.langfuse)
    router, ledger, _, _, client = _make_router(_make_accounts("nvidia"), handler, telemetry=cap_telemetry)
    try:
        resp = await router.handle_chat_completions(
            {
                "model": "nvidia/nemotron-3.5-lightning-30b-a3b",
                "stream": True,
                "messages": [{"role": "user", "content": "utf8"}],
            },
            request=_make_request(),
        )
        assert isinstance(resp, SafeStreamingResponse)
        await _drive_asgi_stream(resp)

        snap = await ledger.snapshot(router._config)
        mv = snap["accounts"][0]["models"]["nvidia/nemotron-3.5-lightning-30b-a3b"]
        assert mv["rpd_used"] == 1
        assert mv["daily_tokens_used"] == 8

        assert len(recorded) == 1
        assert recorded[0]["prompt_tokens"] == 5
        assert recorded[0]["completion_tokens"] == 3
        assert recorded[0]["total_tokens"] == 8
        assert recorded[0]["ttft_ms"] is not None and recorded[0]["ttft_ms"] > 0
        assert recorded[0]["output_payload"] == f"go \U0001f680!"

        # Line > 1 MiB without newline must abort stream cleanly as error without committing.
        oversized_chunks = [b"data: " + (b"x" * (MAX_SSE_LINE_BYTES + 16))]

        def big_handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"content-type": "text/event-stream"},
                stream=_ChunkedAsyncStream(oversized_chunks),
            )

        router2, ledger2, _, _, client2 = _make_router(_make_accounts("nvidia"), big_handler)
        try:
            resp2 = await router2.handle_chat_completions(
                {
                    "model": "nvidia/nemotron-3.5-lightning-30b-a3b",
                    "stream": True,
                    "messages": [{"role": "user", "content": "big line"}],
                }
            )
            assert isinstance(resp2, SafeStreamingResponse)
            await _drive_asgi_stream(resp2)
            snap2 = await ledger2.snapshot(router2._config)
            assert snap2["accounts"][0]["models"]["nvidia/nemotron-3.5-lightning-30b-a3b"]["rpd_used"] == 0
            assert snap2["accounts"][0]["models"]["nvidia/nemotron-3.5-lightning-30b-a3b"]["in_flight"] == 0
        finally:
            await client2.aclose()
            ledger2.close()
    finally:
        await client.aclose()
        ledger.close()


async def test_keepalive_loop_http2_headers_and_stream_total_timeout() -> None:
    def keepalive_handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith("/models"):
            return httpx.Response(200, json={"data": [{"id": "nvidia/nemotron-3.5-lightning-30b-a3b"}]})
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            stream=_ChunkedAsyncStream(
                [b'data: {"choices":[{"delta":{"content":"done"}}]}\n\n', b"data: [DONE]\n\n"],
                delay_before_first=0.08,
            ),
        )

    router, ledger, _, _, client = _make_router(_make_accounts("nvidia"), keepalive_handler)
    router._stream_keepalive_seconds = 0.02
    try:
        # HTTP/2 omits Connection: keep-alive and includes Cache-Control + X-Accel-Buffering.
        resp_h2 = await router.handle_chat_completions(
            {
                "model": "nvidia/nemotron-3.5-lightning-30b-a3b",
                "stream": True,
                "messages": [{"role": "user", "content": "h2"}],
            },
            request=_make_request(http_version="2"),
        )
        assert isinstance(resp_h2, SafeStreamingResponse)
        lower_headers_h2 = {k.lower(): v for k, v in resp_h2.headers.items()}
        assert lower_headers_h2["cache-control"] == "no-cache, no-transform"
        assert lower_headers_h2["x-accel-buffering"] == "no"
        assert "connection" not in lower_headers_h2

        sent, _ = await _drive_asgi_stream(resp_h2, http_version="2")
        bodies = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
        assert b": keepalive\n\n" in bodies
        assert b'"done"' in bodies

        # HTTP/1.1 keeps Connection: keep-alive.
        resp_h1 = await router.handle_chat_completions(
            {
                "model": "nvidia/nemotron-3.5-lightning-30b-a3b",
                "stream": True,
                "messages": [{"role": "user", "content": "h1"}],
            },
            request=_make_request(http_version="1.1"),
        )
        lower_headers_h1 = {k.lower(): v for k, v in resp_h1.headers.items()}
        assert lower_headers_h1.get("connection") == "keep-alive"
        await _drive_asgi_stream(resp_h1, http_version="1.1")

        snap = await ledger.snapshot(router._config)
        assert snap["accounts"][0]["models"]["nvidia/nemotron-3.5-lightning-30b-a3b"]["rpd_used"] == 2
    finally:
        await client.aclose()
        ledger.close()

    # Total stream timeout aborts stalled upstream and marks failure without committing RPD.
    def stalled_handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith("/models"):
            return httpx.Response(200, json={"data": [{"id": "nvidia/nemotron-3.5-lightning-30b-a3b"}]})
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            stream=_ChunkedAsyncStream([b"data: [DONE]\n\n"], delay_before_first=2.0),
        )

    router_to, ledger_to, _, _, client_to = _make_router(
        _make_accounts("nvidia"),
        stalled_handler,
        stream_total_timeout_seconds=0.05,
    )
    router_to._stream_keepalive_seconds = 0.02
    try:
        resp_to = await router_to.handle_chat_completions(
            {
                "model": "nvidia/nemotron-3.5-lightning-30b-a3b",
                "stream": True,
                "messages": [{"role": "user", "content": "timeout"}],
            },
            request=_make_request(),
        )
        sent_to, _ = await _drive_asgi_stream(resp_to)
        bodies_to = b"".join(m.get("body", b"") for m in sent_to if m["type"] == "http.response.body")
        assert b"stream_timeout" in bodies_to
        snap_to = await ledger_to.snapshot(router_to._config)
        mv_to = snap_to["accounts"][0]["models"]["nvidia/nemotron-3.5-lightning-30b-a3b"]
        assert mv_to["rpd_used"] == 0
        assert mv_to["in_flight"] == 0
        assert mv_to["circuit_state"] == "OPEN"
    finally:
        await client_to.aclose()
        ledger_to.close()


async def test_302_redirect_treated_as_502_secret_scrubbing_and_401_account_wide() -> None:
    def redirect_handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith("/models"):
            return httpx.Response(200, json={"data": [{"id": "nvidia/nemotron-3.5-lightning-30b-a3b"}]})
        return httpx.Response(302, headers={"Location": "https://evil.redirect.local/leak"})

    router, ledger, _, _, client = _make_router(_make_accounts("nvidia"), redirect_handler)
    try:
        with pytest.raises(HTTPException) as exc_info:
            await router.handle_chat_completions(
                {
                    "model": "nvidia/nemotron-3.5-lightning-30b-a3b",
                    "messages": [{"role": "user", "content": "redirect"}],
                }
            )
        assert exc_info.value.status_code == 502
        snap = await ledger.snapshot(router._config)
        mv = snap["accounts"][0]["models"]["nvidia/nemotron-3.5-lightning-30b-a3b"]
        assert mv["in_flight"] == 0
        assert mv["circuit_state"] == "OPEN"
    finally:
        await client.aclose()
        ledger.close()

    # Non-retryable 400 error JSON whitelisting + secret scrubbing + HTTPError scrubbing + embeddings include_output=False.
    def scrub_handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith("/models"):
            return httpx.Response(200, json={"data": [{"id": "nvidia/nemotron-3.5-lightning-30b-a3b"}]})
        return httpx.Response(
            400,
            json={
                "error": {
                    "message": "Bad key nvapi-stream-secret-0001 at https://user:pw@secret.host/v1?key=AIzaBadKey9999",
                    "type": "invalid_request_error",
                    "code": "bad_param",
                    "param": "messages",
                    "internal_stack": "traceback secret",
                },
                "debug_headers": {"Authorization": "Bearer nvapi-stream-secret-0001"},
            },
        )

    router_s, ledger_s, _, _, client_s = _make_router(_make_accounts("nvidia"), scrub_handler)
    try:
        err_resp = await router_s.handle_chat_completions(
            {
                "model": "nvidia/nemotron-3.5-lightning-30b-a3b",
                "messages": [{"role": "user", "content": "bad"}],
            }
        )
        assert err_resp.status_code == 400
        body = json.loads(bytes(err_resp.body).decode("utf-8"))
        assert set(body.keys()) == {"error"}
        assert set(body["error"].keys()) == {"message", "type", "code", "param"}
        assert "nvapi-stream-secret-0001" not in body["error"]["message"]
        assert "user:pw" not in body["error"]["message"]
        assert "AIzaBadKey9999" not in body["error"]["message"]
    finally:
        await client_s.aclose()
        ledger_s.close()

    # 401 marks account_wide=True across all models on the same account; embeddings uses include_output=False.
    def auth_and_http_err_handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith("/models"):
            return httpx.Response(200, json={"data": [{"id": "nvidia/nemotron-3.5-lightning-30b-a3b"}]})
        if str(request.url).endswith("/embeddings"):
            raise httpx.ConnectError("Failed https://user:secret@nvidia.mock/v1 with nvapi-stream-secret-0001")
        return httpx.Response(401, json={"error": {"message": "invalid api key"}})

    router_a, ledger_a, _, _, client_a = _make_router(_make_accounts("nvidia"), auth_and_http_err_handler)
    try:
        with pytest.raises(HTTPException) as exc_401:
            await router_a.handle_chat_completions(
                {
                    "model": "nvidia/nemotron-3.5-lightning-30b-a3b",
                    "messages": [{"role": "user", "content": "401"}],
                }
            )
        assert exc_401.value.status_code == 503
        next_lease = await ledger_a.acquire_next_lease(
            targets=[("nvidia", "moonshotai/kimi-k3.1-pro")],
            config=router_a._config,
            estimated_tokens=10,
        )
        assert next_lease is None

        # Embeddings should use include_output=False on a fresh router.
        def emb_err_handler(request: httpx.Request) -> httpx.Response:
            if str(request.url).endswith("/models"):
                return httpx.Response(200, json={"data": [{"id": "models/gemini-embedding-2"}]})
            raise httpx.ConnectError("connect fail with AIzaStreamSecret0001")

        router_e, ledger_e, _, _, client_e = _make_router(_make_accounts("gemini"), emb_err_handler)
        try:
            with pytest.raises(HTTPException) as exc_emb:
                await router_e.handle_embeddings({"model": "models/gemini-embedding-2", "input": "hello"})
            detail_msg = exc_emb.value.detail["error"]["message"]
            assert "AIzaStreamSecret0001" not in detail_msg
        finally:
            await client_e.aclose()
            ledger_e.close()
    finally:
        await client_a.aclose()
        ledger_a.close()


async def test_catalog_partial_refresh_swr_backoff_and_get_model() -> None:
    accounts = _make_accounts("gemini", "nvidia")
    fail_nvidia = False
    call_counts = {"gemini": 0, "nvidia": 0}

    async def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "gemini.mock" in url:
            call_counts["gemini"] += 1
            return httpx.Response(200, json={"data": [{"id": "models/gemini-2.5-flash", "owned_by": "google"}]})
        if "nvidia.mock" in url:
            call_counts["nvidia"] += 1
            if fail_nvidia:
                await asyncio.sleep(0.5)
                return httpx.Response(200, json={"data": []})
            return httpx.Response(
                200,
                json={"data": [{"id": "nvidia/nemotron-3.5-lightning-30b-a3b", "owned_by": "nvidia"}]},
            )
        return httpx.Response(404)

    catalog = ModelCatalog(ttl_seconds=0.05, fetch_timeout_seconds=0.08)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        # Initial fetch populates both providers.
        await catalog.ensure_fresh(accounts, client)
        assert catalog.get_model("gemini-2.5-flash", accounts) is not None
        assert catalog.get_model("models/gemini-2.5-flash", accounts) is not None
        assert catalog.get_model("nvidia/nemotron-3.5-lightning-30b-a3b", accounts) is not None

        # Partial failure: NVIDIA times out, Gemini succeeds -> NVIDIA retains stale cached entries!
        fail_nvidia = True
        await asyncio.sleep(0.06)
        await catalog.ensure_fresh(accounts, client, force=True)
        assert catalog.get_model("models/gemini-2.5-flash", accounts) is not None
        assert catalog.get_model("nvidia/nemotron-3.5-lightning-30b-a3b", accounts) is not None

        # Stale-while-revalidate: returns immediately without stalling on lock, triggers background refresh.
        await asyncio.sleep(0.06)
        before_calls = call_counts["gemini"]
        models_map = await catalog.ensure_fresh(accounts, client)
        assert "models/gemini-2.5-flash" in models_map
        await asyncio.sleep(0.05)
        assert call_counts["gemini"] > before_calls
        await catalog.aclose()

        # Empty catalog short failure backoff prevents stampede.
        empty_catalog = ModelCatalog(ttl_seconds=300.0, fetch_timeout_seconds=0.05)
        down_calls = 0

        def down_handler(request: httpx.Request) -> httpx.Response:
            nonlocal down_calls
            down_calls += 1
            return httpx.Response(503)

        async with httpx.AsyncClient(transport=httpx.MockTransport(down_handler)) as down_client:
            await empty_catalog.ensure_fresh(accounts, down_client)
            first_down = down_calls
            await empty_catalog.ensure_fresh(accounts, down_client)
            assert down_calls == first_down
            await empty_catalog.ensure_fresh(accounts, down_client, force=True)
            assert down_calls > first_down

        # ACL filtering and tracked_pairs.
        acl_payload = catalog.list_openai_payload(
            accounts,
            fallback_models=[],
            allowed_models={"models/gemini-2.5-flash"},
        )
        assert [m["id"] for m in acl_payload["data"]] == ["models/gemini-2.5-flash"]
        pairs = catalog.tracked_pairs({"models/gemini-4-hydrogen": {}}, accounts)
        assert ("gemini", "models/gemini-2.5-flash") in pairs
        assert ("nvidia", "nvidia/nemotron-3.5-lightning-30b-a3b") in pairs
        assert ("gemini", "models/gemini-4-hydrogen") in pairs


async def test_telemetry_isolated_tp_scrubbing_timing_and_bounded_queue() -> None:
    global_before = otel_trace.get_tracer_provider()
    lf_http = httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(200, json={})))
    metrics = GatewayMetrics()

    # 1) capture_content=False, isolated TracerProvider, empty Context(), explicit start_ns/end_ns/ttft_wall, status_message scrub.
    rec_meta = TelemetryRecorder(
        LangfuseSettings(
            enabled=True,
            public_key="pk-lf-test-meta-1",
            secret_key="sk-lf-test-meta-1",
            base_url="https://langfuse.mock",
            capture_content=False,
        ),
        known_secrets=["custom-super-secret-token"],
        metrics=metrics,
        http_client=lf_http,
    )
    assert otel_trace.get_tracer_provider() is global_before
    assert rec_meta.tracer_provider is not None

    exp = InMemorySpanExporter()
    rec_meta.tracer_provider.add_span_processor(SimpleSpanProcessor(exp))
    await rec_meta.start()

    # Emit inside an ambient OTel span to verify Context() isolation (parent must remain None).
    external_tp = TracerProvider()
    external_tracer = external_tp.get_tracer("external-apm")
    start_ns = 1_700_000_000_000_000_000
    end_ns = 1_700_000_001_250_000_000
    ttft_wall = datetime.datetime.fromtimestamp(1_700_000_000.35, tz=datetime.timezone.utc)

    with external_tracer.start_as_current_span("fastapi-parent"):
        rec_meta.record_generation(
            name="chat.completions.stream",
            requested_model="gemini-2.5-flash",
            resolved_model="models/gemini-2.5-flash",
            provider="gemini",
            account_id="gemini-0",
            quota_group="gemini-proj-0",
            input_payload=[{"role": "user", "content": "secret user prompt"}],
            output_payload="secret assistant output",
            prompt_tokens=10,
            completion_tokens=20,
            total_tokens=30,
            latency_ms=1250.0,
            ttft_ms=350.0,
            attempts=1,
            stream=True,
            error="Upstream failed with custom-super-secret-token and AIzaSecretKey12345",
            start_ns=start_ns,
            end_ns=end_ns,
            ttft_wall=ttft_wall,
        )

    await rec_meta.aclose(timeout=2.0, final_exit=False)
    spans = exp.get_finished_spans()
    assert len(spans) == 1
    span = spans[0]
    assert span.parent is None
    assert span.start_time == start_ns
    assert span.end_time == end_ns
    attrs = dict(span.attributes or {})
    assert "langfuse.observation.input" not in attrs
    assert "langfuse.observation.output" not in attrs
    status_msg = str(attrs.get("langfuse.observation.status_message", ""))
    assert "custom-super-secret-token" not in status_msg
    assert "AIzaSecretKey12345" not in status_msg

    # 2) capture_content=True runs mask (scrub_structure with include_pii=True) and QueueFull drops fail-open.
    rec_cap = TelemetryRecorder(
        LangfuseSettings(
            enabled=True,
            public_key="pk-lf-test-cap-2",
            secret_key="sk-lf-test-cap-2",
            base_url="https://langfuse.mock",
            capture_content=True,
        ),
        known_secrets=["my-secret-value-999"],
        metrics=metrics,
        http_client=lf_http,
    )
    exp2 = InMemorySpanExporter()
    assert rec_cap.tracer_provider is not None
    rec_cap.tracer_provider.add_span_processor(SimpleSpanProcessor(exp2))

    rec_cap.record_generation(
        name="chat.completions",
        requested_model="models/gemini-2.5-flash",
        resolved_model="models/gemini-2.5-flash",
        provider="gemini",
        account_id="gemini-0",
        quota_group="gemini-proj-0",
        input_payload={"text": "Contact alice@example.com with my-secret-value-999"},
        output_payload={"reply": "ok"},
        prompt_tokens=5,
        completion_tokens=2,
        total_tokens=7,
        latency_ms=100.0,
        ttft_ms=None,
        attempts=1,
        stream=False,
        error=None,
    )
    # Synchronous flush_and_shutdown alias drains cleanly without killing singleton.
    rec_cap.flush_and_shutdown()
    cap_spans = exp2.get_finished_spans()
    assert len(cap_spans) == 1
    cap_input = str(dict(cap_spans[0].attributes or {}).get("langfuse.observation.input", ""))
    assert "alice@example.com" not in cap_input
    assert "my-secret-value-999" not in cap_input

    # Fill bounded queue (1024) without worker running -> 1025th item increments telemetry_dropped_counter.
    rec_full = TelemetryRecorder(
        LangfuseSettings(
            enabled=True,
            public_key="pk-lf-test-queue-3",
            secret_key="sk-lf-test-queue-3",
            base_url="https://langfuse.mock",
            capture_content=False,
        ),
        metrics=metrics,
        http_client=lf_http,
    )
    for idx in range(1030):
        rec_full.record_generation(
            name="chat.completions",
            requested_model="m",
            resolved_model="m",
            provider="gemini",
            account_id="gemini-0",
            quota_group="g0",
            input_payload=None,
            output_payload=None,
            prompt_tokens=1,
            completion_tokens=1,
            total_tokens=2,
            latency_ms=1.0,
            ttft_ms=None,
            attempts=1,
            stream=False,
            error=None,
        )
    dropped = metrics.telemetry_dropped_counter.labels(reason="queue_full")._value.get()
    assert dropped == 6.0

    # Clear queue before final exit so test finishes instantaneously without exporting 1024 spans.
    while not rec_full._queue.empty():
        rec_full._queue.get_nowait()
        rec_full._queue.task_done()

    # Verify flush() / flush_and_shutdown() only calls client.flush(), while final_exit=True calls client.shutdown().
    calls_spy: list[str] = []

    class _SpyClient:
        def flush(self) -> None:
            calls_spy.append("flush")

        def shutdown(self) -> None:
            calls_spy.append("shutdown")

    rec_spy = TelemetryRecorder(LangfuseSettings(enabled=False))
    rec_spy._client = _SpyClient()  # type: ignore[assignment]
    rec_spy.flush_and_shutdown()
    await rec_spy.aclose(timeout=1.0, final_exit=False)
    await rec_spy.aclose(timeout=1.0, final_exit=True)
    assert calls_spy == ["flush", "flush", "shutdown"]

    await rec_full.aclose(timeout=1.0, final_exit=True)
    await rec_cap.aclose(timeout=1.0, final_exit=True)
    await rec_meta.aclose(timeout=1.0, final_exit=True)
    lf_http.close()


class _FakeClockStream(httpx.AsyncByteStream):
    def __init__(self, chunks: list[bytes], *, on_before_chunk: Any) -> None:
        self._chunks = chunks
        self._on_before_chunk = on_before_chunk

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for idx, chunk in enumerate(self._chunks):
            await self._on_before_chunk(idx)
            yield chunk

    async def aclose(self) -> None:
        return


async def test_long_stream_heartbeats_past_lease_ttl_without_reaping(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    orig_time = time.time
    clock = [1000.0]
    monkeypatch.setattr(quota_ledger_mod.time, "time", lambda: clock[0])

    chunks = [
        b'data: {"choices":[{"delta":{"content":"part1"}}]}\n\n',
        b'data: {"choices":[{"delta":{"content":"part2"}}]}\n\n',
        b'data: {"choices":[{"delta":{"content":"part3"}}]}\n\n',
        b'data: {"choices":[{"delta":{"content":"part4"}}]}\n\n',
        b'data: {"choices":[{"delta":{"content":"part5"}}],"usage":{"prompt_tokens":10,"completion_tokens":32,"total_tokens":42}}\n\n',
        b"data: [DONE]\n\n",
    ]
    mid_snapshot: dict[str, Any] = {}

    async def _advance_clock(idx: int) -> None:
        if idx > 0:
            clock[0] += 50.0
        if idx == 4:
            mid_snapshot["snap"] = await ledger.snapshot(router._config)

    def long_handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith("/models"):
            return httpx.Response(200, json={"data": [{"id": "nvidia/nemotron-3.5-lightning-30b-a3b"}]})
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            stream=_FakeClockStream(chunks, on_before_chunk=_advance_clock),
        )

    router, ledger, bus, _, client = _make_router(_make_accounts("nvidia"), long_handler)
    hb_calls = {"count": 0}
    orig_hb = ledger.heartbeat_lease

    async def _wrapped_hb(lease: Any, **kwargs: Any) -> bool:
        hb_calls["count"] += 1
        if hb_calls["count"] == 1:
            raise RuntimeError("transient sqlite blip")
        return await orig_hb(lease, **kwargs)

    monkeypatch.setattr(ledger, "heartbeat_lease", _wrapped_hb)

    try:
        resp = await router.handle_chat_completions(
            {
                "model": "nvidia/nemotron-3.5-lightning-30b-a3b",
                "stream": True,
                "messages": [{"role": "user", "content": "long stream"}],
            },
            request=_make_request(),
        )
        assert isinstance(resp, SafeStreamingResponse)
        sent, _ = await _drive_asgi_stream(resp)
        bodies = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
        assert b"part5" in bodies

        # Total elapsed fake wall time is 250s (>120s TTL), yet lease stayed alive across snapshots.
        assert hb_calls["count"] >= 3
        mid_mv = mid_snapshot["snap"]["accounts"][0]["models"]["nvidia/nemotron-3.5-lightning-30b-a3b"]
        assert mid_mv["in_flight"] == 1
        assert not any(e["event_type"] == "lease_expired_reaped" for e in bus.recent(limit=50))

        end_snap = await ledger.snapshot(router._config)
        end_mv = end_snap["accounts"][0]["models"]["nvidia/nemotron-3.5-lightning-30b-a3b"]
        assert end_mv["in_flight"] == 0
        assert end_mv["rpd_used"] == 1
        assert end_mv["daily_tokens_used"] == 42
    finally:
        await client.aclose()
        ledger.close()

    # Also verify keepalive tick path keeps a short-TTL lease alive past TTL during quiet upstream wait.
    monkeypatch.setattr(quota_ledger_mod.time, "time", orig_time)

    def quiet_handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith("/models"):
            return httpx.Response(200, json={"data": [{"id": "nvidia/nemotron-3.5-lightning-30b-a3b"}]})
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            stream=_ChunkedAsyncStream(
                [b'data: {"choices":[{"delta":{"content":"ok"}}]}\n\n', b"data: [DONE]\n\n"],
                delay_before_first=0.22,
            ),
        )

    cfg_short = _make_config(_make_accounts("nvidia"))
    ledger_short = QuotaLedger(sqlite_path=":memory:", lease_ttl_seconds=0.12)
    bus_short = GatewayEventBus()
    metrics_short = GatewayMetrics()
    client_short = httpx.AsyncClient(transport=httpx.MockTransport(quiet_handler))
    router_short = GatewayRouter(
        config=cfg_short,
        catalog=ModelCatalog(),
        ledger=ledger_short,
        http_client=client_short,
        telemetry=TelemetryRecorder(cfg_short.langfuse, metrics=metrics_short),
        event_bus=bus_short,
        metrics=metrics_short,
    )
    router_short._stream_keepalive_seconds = 0.03
    try:
        resp_q = await router_short.handle_chat_completions(
            {
                "model": "nvidia/nemotron-3.5-lightning-30b-a3b",
                "stream": True,
                "messages": [{"role": "user", "content": "quiet wait"}],
            },
            request=_make_request(),
        )
        sent_q, _ = await _drive_asgi_stream(resp_q)
        bodies_q = b"".join(m.get("body", b"") for m in sent_q if m["type"] == "http.response.body")
        assert b": keepalive\n\n" in bodies_q
        assert b'"ok"' in bodies_q
        assert not any(e["event_type"] == "lease_expired_reaped" for e in bus_short.recent(limit=50))
        snap_q = await ledger_short.snapshot(cfg_short)
        assert snap_q["accounts"][0]["models"]["nvidia/nemotron-3.5-lightning-30b-a3b"]["rpd_used"] == 1
    finally:
        await client_short.aclose()
        ledger_short.close()


async def test_concurrent_budget_burst_exhaustion_settlement_and_disconnect_billing() -> None:
    mode: dict[str, Any] = {"type": "ok_slow", "chunks": []}

    async def async_handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith("/models"):
            return httpx.Response(200, json={"data": [{"id": "nvidia/nemotron-3.5-lightning-30b-a3b"}]})
        cur = mode["type"]
        if cur == "ok_slow":
            await asyncio.sleep(0.05)
            return httpx.Response(
                200,
                json={
                    "id": "chatcmpl-burst",
                    "object": "chat.completion",
                    "model": "nvidia/nemotron-3.5-lightning-30b-a3b",
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 16, "completion_tokens": 9, "total_tokens": 25},
                },
            )
        if cur == "fail_503":
            return httpx.Response(503, json={"error": {"message": "overloaded"}})
        if cur == "fail_400":
            return httpx.Response(400, json={"error": {"message": "bad request"}})
        if cur == "stream_disconnect":
            return httpx.Response(
                200,
                headers={"content-type": "text/event-stream"},
                stream=_ChunkedAsyncStream(mode["chunks"], delay_between_chunks=0.12),
            )
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            stream=_ChunkedAsyncStream(mode["chunks"]),
        )

    accounts = [
        AccountSlot(
            id=f"nvidia-{i}",
            provider="nvidia",
            base_url="https://nvidia.mock/v1",
            api_key=f"nvapi-burst-secret-000{i}",
            quota_group=f"nvidia-proj-{i}",
        )
        for i in range(2)
    ]
    cfg = _make_config(accounts)
    ledger = QuotaLedger(sqlite_path=":memory:")
    bus = GatewayEventBus()
    metrics = GatewayMetrics()
    client = httpx.AsyncClient(transport=httpx.MockTransport(async_handler))
    captured_outputs: list[Any] = []
    rec = TelemetryRecorder(cfg.langfuse, metrics=metrics)
    orig_record_gen = rec.record_generation

    def _spy_record_gen(**kwargs: Any) -> None:
        captured_outputs.append(kwargs.get("output_payload"))
        orig_record_gen(**kwargs)

    rec.record_generation = _spy_record_gen  # type: ignore[method-assign]
    router = GatewayRouter(
        config=cfg,
        catalog=ModelCatalog(),
        ledger=ledger,
        http_client=client,
        telemetry=rec,
        event_bus=bus,
        metrics=metrics,
    )

    try:
        # 1) N-way concurrent burst against max_tokens_budget=50 with est=25 admits 2 and blocks 6 before upstream.
        tok_burst = await ledger.create_api_token(
            name="burst-50",
            role="inference",
            lifetime_kind="short",
            ttl_seconds=300,
            max_tokens_budget=50,
        )
        p_burst = ClientPrincipal(
            key_id=tok_burst["token_id"],
            role="inference",
            max_tokens_budget=50,
        )
        burst_payload = {
            "model": "nvidia/nemotron-3.5-lightning-30b-a3b",
            "messages": [{"role": "user", "content": "hi"}],
            "max_tokens": 9,
        }
        assert estimate_request_tokens(burst_payload) == 25

        results = await asyncio.gather(
            *(router.handle_chat_completions(burst_payload, principal=p_burst) for _ in range(8)),
            return_exceptions=True,
        )
        successes = [r for r in results if not isinstance(r, BaseException)]
        rejected = [r for r in results if isinstance(r, HTTPException)]
        assert len(successes) == 2
        assert len(rejected) == 6
        assert all(exc.status_code == 429 for exc in rejected)
        assert all(exc.detail["error"]["code"] == "token_budget_exceeded" for exc in rejected)

        tokens_map = {t["token_id"]: t for t in await ledger.list_api_tokens()}
        assert tokens_map[p_burst.key_id]["tokens_used_total"] == 50
        assert tokens_map[p_burst.key_id]["tokens_reserved_total"] == 0

        # 2) Failed attempts_made >= 1 (503 exhaustion) and non-retryable 400 release reservation cleanly.
        tok_fail = await ledger.create_api_token(
            name="fail-100",
            role="inference",
            lifetime_kind="short",
            ttl_seconds=300,
            max_tokens_budget=100,
        )
        p_fail = ClientPrincipal(key_id=tok_fail["token_id"], role="inference", max_tokens_budget=100)

        mode["type"] = "fail_503"
        with pytest.raises(HTTPException) as exc_503:
            await router.handle_chat_completions(burst_payload, principal=p_fail)
        assert exc_503.value.status_code == 503

        tokens_map = {t["token_id"]: t for t in await ledger.list_api_tokens()}
        assert tokens_map[p_fail.key_id]["tokens_reserved_total"] == 0
        assert tokens_map[p_fail.key_id]["tokens_used_total"] == 0

        # Reset breakers for clean 400 test on the same budget token.
        await ledger.reset_circuit_breakers()
        mode["type"] = "fail_400"
        resp_400 = await router.handle_chat_completions(burst_payload, principal=p_fail)
        assert resp_400.status_code == 400

        tokens_map = {t["token_id"]: t for t in await ledger.list_api_tokens()}
        assert tokens_map[p_fail.key_id]["tokens_reserved_total"] == 0
        assert tokens_map[p_fail.key_id]["tokens_used_total"] == 0

        # 3) Mid-stream disconnect before trailing usage bills full output_chars // 4 while capping telemetry <= 4000.
        tok_stream = await ledger.create_api_token(
            name="stream-5000",
            role="inference",
            lifetime_kind="short",
            ttl_seconds=300,
            max_tokens_budget=5000,
        )
        p_stream = ClientPrincipal(key_id=tok_stream["token_id"], role="inference", max_tokens_budget=5000)

        await ledger.reset_circuit_breakers()
        piece = "x" * 1200
        disconnect_chunks = [
            f'data: {{"choices":[{{"delta":{{"content":"{piece}"}}}}]}}\n\n'.encode("utf-8")
            for _ in range(5)
        ] + [b"data: [DONE]\n\n"]
        mode["type"] = "stream_disconnect"
        mode["chunks"] = disconnect_chunks

        stream_payload = {
            "model": "nvidia/nemotron-3.5-lightning-30b-a3b",
            "stream": True,
            "messages": [{"role": "user", "content": "long output"}],
            "max_tokens": 2000,
        }
        prompt_est = estimate_request_tokens(stream_payload, include_output=False)
        resp_disc = await router.handle_chat_completions(
            stream_payload,
            request=_make_request(),
            principal=p_stream,
        )
        assert isinstance(resp_disc, SafeStreamingResponse)
        await _drive_asgi_stream(resp_disc, disconnect_after_chunks=5)

        expected_disconnect_tokens = max(1, prompt_est + (6000 // 4))
        tokens_map = {t["token_id"]: t for t in await ledger.list_api_tokens()}
        assert tokens_map[p_stream.key_id]["tokens_reserved_total"] == 0
        assert tokens_map[p_stream.key_id]["tokens_used_total"] == expected_disconnect_tokens
        assert isinstance(captured_outputs[-1], str)
        assert len(captured_outputs[-1]) == MAX_CAPTURED_OUTPUT_CHARS

        # 4) Clean stream EOF omitting usage bills prompt_est + output_chars // 4 cleanly.
        mode["type"] = "stream_clean_no_usage"
        mode["chunks"] = [
            b'data: {"choices":[{"delta":{"content":"hello world!"}}]}\n\n',
            b"data: [DONE]\n\n",
        ]
        clean_payload = {
            "model": "nvidia/nemotron-3.5-lightning-30b-a3b",
            "stream": True,
            "messages": [{"role": "user", "content": "short"}],
        }
        clean_prompt_est = estimate_request_tokens(clean_payload, include_output=False)
        resp_clean = await router.handle_chat_completions(
            clean_payload,
            request=_make_request(),
            principal=p_stream,
        )
        assert isinstance(resp_clean, SafeStreamingResponse)
        await _drive_asgi_stream(resp_clean)

        expected_clean_tokens = max(1, clean_prompt_est + (12 // 4))
        tokens_map = {t["token_id"]: t for t in await ledger.list_api_tokens()}
        assert tokens_map[p_stream.key_id]["tokens_reserved_total"] == 0
        assert tokens_map[p_stream.key_id]["tokens_used_total"] == (
            expected_disconnect_tokens + expected_clean_tokens
        )

        # 5) Unrestricted MinusFlow token (max_tokens_budget=None) succeeds concurrently with zero reservations.
        tok_mf = await ledger.create_api_token(
            name="minusflow-unrestricted",
            role="inference",
            lifetime_kind="long",
            ttl_seconds=None,
        )
        p_mf = ClientPrincipal(key_id=tok_mf["token_id"], role="inference")
        mode["type"] = "ok_slow"
        mf_results = await asyncio.gather(
            *(router.handle_chat_completions(burst_payload, principal=p_mf) for _ in range(4))
        )
        assert all(res.status_code == 200 for res in mf_results)
        res_rows = ledger._executor.submit(
            lambda: ledger._conn.execute("SELECT COUNT(*) FROM client_token_reservations").fetchone()[0]
        ).result()
        assert int(res_rows) == 0
    finally:
        await client.aclose()
        ledger.close()


async def test_heavy_multimodal_payload_offloads_token_estimation_to_thread(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    to_thread_calls: list[Any] = []
    orig_to_thread = asyncio.to_thread

    async def _spy_to_thread(fn: Any, /, *args: Any, **kwargs: Any) -> Any:
        to_thread_calls.append(fn)
        return await orig_to_thread(fn, *args, **kwargs)

    monkeypatch.setattr(router_mod.asyncio, "to_thread", _spy_to_thread)

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith("/models"):
            return httpx.Response(
                200,
                json={
                    "data": [
                        {"id": "nvidia/nemotron-3.5-lightning-30b-a3b"},
                        {"id": "models/gemini-embedding-2"},
                    ]
                },
            )
        if str(request.url).endswith("/embeddings"):
            return httpx.Response(
                200,
                json={
                    "object": "list",
                    "data": [{"object": "embedding", "index": 0, "embedding": [0.1, 0.2]}],
                    "usage": {"prompt_tokens": 12, "total_tokens": 12},
                },
            )
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-vision",
                "object": "chat.completion",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "vision ok"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 100, "completion_tokens": 5, "total_tokens": 105},
            },
        )

    router, ledger, _, _, client = _make_router(_make_accounts("nvidia", "gemini"), handler)
    try:
        # 1) Light text request runs synchronously without to_thread overhead.
        light_resp = await router.handle_chat_completions(
            {
                "model": "nvidia/nemotron-3.5-lightning-30b-a3b",
                "messages": [{"role": "user", "content": "hello"}],
            }
        )
        assert light_resp.status_code == 200
        assert to_thread_calls == []

        # 2) Heavy base64 PNG image_url payload offloads estimate_request_tokens to asyncio.to_thread.
        ihdr = struct.pack(">IIBBBBB", 512, 512, 8, 2, 0, 0, 0)
        png_bytes = b"\x89PNG\r\n\x1a\n" + struct.pack(">I", len(ihdr)) + b"IHDR" + ihdr + b"\x00\x00\x00\x00"
        png_b64 = base64.b64encode(png_bytes).decode("ascii")
        heavy_resp = await router.handle_chat_completions(
            {
                "model": "nvidia/nemotron-3.5-lightning-30b-a3b",
                "messages": [
                    {
                        "role": "user",
                        "content": [
                            {"type": "text", "text": "describe"},
                            {"type": "image_url", "image_url": {"url": f"data:image/png;base64,{png_b64}"}},
                        ],
                    }
                ],
            }
        )
        assert heavy_resp.status_code == 200
        assert to_thread_calls == [estimate_request_tokens]

        # 3) Large embeddings payload also offloads via to_thread.
        emb_resp = await router.handle_embeddings(
            {
                "model": "models/gemini-embedding-2",
                "input": "x" * 10000,
            }
        )
        assert emb_resp.status_code == 200
        assert to_thread_calls == [estimate_request_tokens, estimate_request_tokens]
    finally:
        await client.aclose()
        ledger.close()


async def test_sse_single_line_fast_path_handles_unseparated_and_multiline_frames(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    loads_calls = 0
    orig_loads = json.loads

    def _counting_loads(s: str, *args: Any, **kwargs: Any) -> Any:
        nonlocal loads_calls
        loads_calls += 1
        return orig_loads(s, *args, **kwargs)

    monkeypatch.setattr(router_mod.json, "loads", _counting_loads)

    # 1) Unseparated single-line SSE frames must parse each frame with exactly ONE json.loads call.
    state = _SSEState(t_start=time.perf_counter())
    unseparated = (
        b'data: {"choices":[{"delta":{"content":"hello "}}]}\n'
        b'data: {"choices":[{"delta":{"content":"world"}}],"usage":{"prompt_tokens":4,"completion_tokens":2,"total_tokens":6}}\n'
        b"data: [DONE]\n"
    )
    state.feed_chunk(unseparated)
    state.finish_eof()
    assert state.saw_done is True
    assert "".join(state.output_chunks) == "hello world"
    assert state.total_tokens == 6
    assert loads_calls == 2

    # 2) Multiline JSON frame must skip premature json.loads on incomplete opening line and parse once on flush.
    loads_calls = 0
    multi_state = _SSEState(t_start=time.perf_counter())
    multi_stream = (
        b'data: {"choices":[\n'
        b'data: {"delta":{"content":"multi"}}]}\n\n'
        b"data: [DONE]\n\n"
    )
    multi_state.feed_chunk(multi_stream)
    multi_state.finish_eof()
    assert multi_state.saw_done is True
    assert "".join(multi_state.output_chunks) == "multi"
    assert loads_calls == 1


def test_gateway_metrics_bounds_model_samples_and_failover_reasons() -> None:
    metrics = GatewayMetrics()

    # Record more than MAX_METRIC_MODEL_SAMPLES distinct models -> bounded with LRU eviction.
    total_models = MAX_METRIC_MODEL_SAMPLES + 50
    for idx in range(total_models):
        metrics.record_request(
            endpoint="chat.completions",
            provider="nvidia",
            model=f"model-{idx}",
            known_model=True,
            stream=True,
            outcome="success",
            duration_ms=10.0 + idx,
            ttft_ms=5.0 + idx,
            prompt_tokens=1,
            completion_tokens=1,
        )

    assert len(metrics._latency_samples) == MAX_METRIC_MODEL_SAMPLES
    assert len(metrics._ttft_samples) == MAX_METRIC_MODEL_SAMPLES
    assert "model-0" not in metrics._latency_samples
    assert f"model-{total_models - 1}" in metrics._latency_samples
    assert metrics.model_latency_summary("model-0")["latency_samples"] == []
    assert metrics.model_latency_summary(f"model-{total_models - 1}")["latency_samples"]

    # Record > 64 distinct failover reasons + unsafe strings -> capped <= 64 and collapsed to 'other'.
    for idx in range(MAX_FAILOVER_REASON_LABELS + 20):
        metrics.record_failover(provider="nvidia", reason=f"reason_{idx}")
    metrics.record_failover(provider="nvidia", reason="unsafe raw error https://user:secret@host/v1")
    metrics.record_failover(provider="nvidia", reason="http_429")

    prom_bytes, _ = metrics.render_prometheus()
    prom_text = prom_bytes.decode("utf-8")
    assert "unsafe raw error" not in prom_text
    assert "user:secret" not in prom_text
    reason_values = set()
    for line in prom_text.splitlines():
        if line.startswith("minusgateway_failovers_total{"):
            marker = 'reason="'
            start = line.index(marker) + len(marker)
            end = line.index('"', start)
            reason_values.add(line[start:end])
    assert "other" in reason_values
    assert len(reason_values) <= MAX_FAILOVER_REASON_LABELS


async def test_http_529_failover_and_usage_details_split_sse() -> None:
    """Test real HTTP 529 failover, multi-provider usage/details extraction, split SSE accumulation, and response.failed."""
    # 1. Real GatewayRouter HTTP 529 failover across two keys (non-streaming and streaming).
    assert 529 in RETRYABLE_STATUS_CODES
    two_nvidia_accounts = [
        AccountSlot(
            id="nvidia-key-0",
            provider="nvidia",
            base_url="https://nvidia.mock/v1",
            api_key="nvapi-overloaded-0001",
            quota_group="nvidia-proj-0",
            priority=1,
        ),
        AccountSlot(
            id="nvidia-key-1",
            provider="nvidia",
            base_url="https://nvidia.mock/v1",
            api_key="nvapi-healthy-0002",
            quota_group="nvidia-proj-1",
            priority=2,
        ),
    ]
    seen_auths: list[str] = []

    def failover_529_handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith("/models"):
            return httpx.Response(200, json={"data": [{"id": "nvidia/nemotron-3.5-lightning-30b-a3b"}]})
        auth = request.headers.get("authorization", "")
        seen_auths.append(auth)
        if "nvapi-overloaded-0001" in auth:
            return httpx.Response(
                529,
                headers={"Retry-After": "12"},
                json={"error": {"message": "upstream overloaded 529"}},
            )
        req_body = json.loads(request.content.decode("utf-8"))
        if req_body.get("stream"):
            return httpx.Response(
                200,
                headers={"content-type": "text/event-stream"},
                stream=_ChunkedAsyncStream(
                    [
                        b'data: {"choices":[{"delta":{"content":"recovered"}}]}\n\n',
                        b'data: {"usage":{"prompt_tokens":6,"completion_tokens":4,"total_tokens":10}}\n\n',
                        b"data: [DONE]\n\n",
                    ]
                ),
            )
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-529-ok",
                "object": "chat.completion",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 7, "completion_tokens": 3, "total_tokens": 10},
            },
        )

    router_529, ledger_529, _, _, client_529 = _make_router(two_nvidia_accounts, failover_529_handler)
    try:
        non_stream_resp = await router_529.handle_chat_completions(
            {
                "model": "nvidia/nemotron-3.5-lightning-30b-a3b",
                "messages": [{"role": "user", "content": "529 failover"}],
            }
        )
        assert non_stream_resp.status_code == 200
        assert non_stream_resp.headers["x-gateway-account"] == "nvidia-key-1"
        assert non_stream_resp.headers["x-gateway-attempts"] == "2"

        snap_529 = await ledger_529.snapshot(router_529._config)
        slot0_mv = snap_529["accounts"][0]["models"]["nvidia/nemotron-3.5-lightning-30b-a3b"]
        slot1_mv = snap_529["accounts"][1]["models"]["nvidia/nemotron-3.5-lightning-30b-a3b"]
        assert slot0_mv["circuit_state"] == "OPEN"
        assert slot0_mv["cooldown_seconds"] >= 10.0
        assert slot1_mv["rpd_used"] == 1

        # Next streaming request goes directly to healthy key-1 while key-0 is cooling down from 529.
        stream_resp = await router_529.handle_chat_completions(
            {
                "model": "nvidia/nemotron-3.5-lightning-30b-a3b",
                "stream": True,
                "messages": [{"role": "user", "content": "529 stream"}],
            },
            request=_make_request(),
        )
        assert isinstance(stream_resp, SafeStreamingResponse)
        await _drive_asgi_stream(stream_resp)
        assert len(seen_auths) == 3
    finally:
        await client_529.aclose()
        ledger_529.close()

    # 2. _safe_nonneg_int handles None, bool, negative, NaN/Inf, malformed.
    assert _safe_nonneg_int(None) == 0
    assert _safe_nonneg_int(True) == 0
    assert _safe_nonneg_int(False) == 0
    assert _safe_nonneg_int(-5) == 0
    assert _safe_nonneg_int(float("nan")) == 0
    assert _safe_nonneg_int(float("inf")) == 0
    assert _safe_nonneg_int("abc") == 0
    assert _safe_nonneg_int(42) == 42
    assert _safe_nonneg_int("100") == 100
    assert _safe_nonneg_int(0) == 0

    # 3. _extract_usage_tokens across OpenAI Chat, Anthropic (with cache read/create), OpenAI Responses, and Gemini.
    assert _extract_usage_tokens({"usage": {"prompt_tokens": 10, "completion_tokens": 20, "total_tokens": 30}}) == (10, 20, 30)
    assert _extract_usage_tokens({"usage": {"input_tokens": 15, "output_tokens": 25}}) == (15, 25, 40)
    anthropic_cached_body = {
        "usage": {
            "input_tokens": 200,
            "output_tokens": 50,
            "cache_read_input_tokens": 80,
            "cache_creation_input_tokens": 120,
        }
    }
    assert _extract_usage_tokens(anthropic_cached_body) == (400, 50, 450)
    responses_completed_body = {
        "type": "response.completed",
        "response": {
            "usage": {
                "input_tokens": 90,
                "input_tokens_details": {"cached_tokens": 40},
                "output_tokens": 30,
                "output_tokens_details": {"reasoning_tokens": 12},
                "total_tokens": 120,
            }
        },
    }
    assert _extract_usage_tokens(responses_completed_body) == (90, 30, 120)
    gemini_body = {
        "usageMetadata": {
            "promptTokenCount": 50,
            "candidatesTokenCount": 100,
            "thoughtsTokenCount": 25,
            "cachedContentTokenCount": 20,
            "totalTokenCount": 175,
        }
    }
    assert _extract_usage_tokens(gemini_body) == (50, 100, 175)
    assert _extract_usage_tokens({"usage": "not_a_dict"}) == (0, 0, 0)
    assert _extract_usage_tokens({}) == (0, 0, 0)

    # 4. _extract_usage_details across OpenAI Chat, OpenAI Responses, Anthropic, and Gemini.
    assert _extract_usage_details(
        {
            "usage": {
                "prompt_tokens": 100,
                "completion_tokens": 50,
                "prompt_tokens_details": {"cached_tokens": 30},
                "completion_tokens_details": {"reasoning_tokens": 10},
            }
        }
    ) == (30, 0, 10)
    assert _extract_usage_details(anthropic_cached_body) == (80, 120, 0)
    assert _extract_usage_details(responses_completed_body) == (40, 0, 12)
    assert _extract_usage_details(gemini_body) == (20, 0, 25)
    assert _extract_usage_details({}) == (0, 0, 0)

    # 5. _SSEState: Anthropic message_start + message_delta non-destructive accumulation.
    anth_state = _SSEState(t_start=time.perf_counter())
    msg_start = json.dumps(
        {
            "type": "message_start",
            "message": {
                "usage": {
                    "input_tokens": 100,
                    "cache_read_input_tokens": 80,
                    "cache_creation_input_tokens": 20,
                    "output_tokens": 1,
                }
            },
        }
    )
    msg_delta = json.dumps(
        {
            "type": "message_delta",
            "usage": {"output_tokens": 50},
        }
    )
    anth_state.feed_chunk(f"event: message_start\ndata: {msg_start}\n\n".encode())
    assert anth_state.prompt_tokens == 200
    assert anth_state.completion_tokens == 1
    assert anth_state.total_tokens == 201
    anth_state.feed_chunk(f"event: message_delta\ndata: {msg_delta}\n\n".encode())
    assert anth_state.prompt_tokens == 200
    assert anth_state.completion_tokens == 50
    assert anth_state.total_tokens == 250
    assert anth_state.cached_tokens == 80
    assert anth_state.cache_creation_tokens == 20

    # 6. OpenAI Responses response.failed SSE handling (both valid error dict and null response).
    state2 = _SSEState(t_start=time.perf_counter())
    failed_event = json.dumps(
        {
            "type": "response.failed",
            "response": {
                "status_details": {
                    "error": {
                        "type": "server_error",
                        "message": "The model produced invalid content.",
                    }
                }
            },
        }
    )
    state2.feed_chunk(f"data: {failed_event}\n\n".encode())
    assert state2.stream_error is not None
    assert "invalid content" in state2.stream_error

    state3 = _SSEState(t_start=time.perf_counter())
    state3.feed_chunk(b'data: {"type":"response.failed","response":null}\n\n')
    assert state3.stream_error == "response.failed"

    state4 = _SSEState(t_start=time.perf_counter())
    state4.feed_chunk(
        b'data: {"type":"response.failed","response":{"error":{"code":503,"message":"overloaded response"}}}\n\n'
    )
    assert state4.stream_error == "overloaded response"
    assert state4.stream_error_status == 503
