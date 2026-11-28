"""Unit and integration tests for shielded streaming, SSE parsing, partial catalog refresh, and isolated Langfuse."""

from __future__ import annotations

import asyncio
import datetime
import json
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

from minusgateway.catalog import ModelCatalog
from minusgateway.config import build_model_limits, build_provider_defaults
from minusgateway.events import GatewayEventBus, GatewayMetrics
from minusgateway.models import (
    AccountSlot,
    GatewayConfig,
    LangfuseSettings,
    ServerSettings,
)
from minusgateway.quota_ledger import QuotaLedger
from minusgateway.router import (
    MAX_SSE_LINE_BYTES,
    STREAM_OPTIONS_CACHE_MAXLEN,
    GatewayRouter,
    SafeStreamingResponse,
)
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
