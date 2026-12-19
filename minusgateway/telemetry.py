"""Isolated, fail-open Langfuse v5 and OTLP GenAI telemetry recorder with bounded async queueing."""

from __future__ import annotations

import asyncio
import base64
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
import datetime
import logging
import math
import os
import time
from typing import Any

import httpx
import langfuse as langfuse_pkg
from langfuse import Langfuse, LangfuseGeneration
from opentelemetry import context as otel_context
from opentelemetry.exporter.http.transport._base import BaseHTTPResult, BaseHTTPTransport
from opentelemetry.exporter.otlp.proto.http import Compression
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from opentelemetry.trace import Span, Status, StatusCode, Tracer

from minusgateway.events import GatewayMetrics
from minusgateway.models import LangfuseSettings
from minusgateway.security import build_hardened_sync_client, scrub_secrets, scrub_structure

logger = logging.getLogger("minusgateway.telemetry")

LANGFUSE_TRACER_NAME = "langfuse-sdk"
GENAI_TRACER_NAME = "minusgateway.genai"
TELEMETRY_QUEUE_MAXSIZE = 1024


@dataclass(frozen=True, slots=True)
class _HttpxOTLPResult(BaseHTTPResult):
    """Outcome of a single OTLP HTTP export request routed through a hardened httpx.Client."""

    response: httpx.Response | None = field(default=None, hash=False, compare=False)

    def content(self) -> bytes:
        if self.response is None:
            return b""
        return self.response.content

    def text(self) -> str:
        if self.response is None:
            return ""
        return self.response.text

    def json(self) -> Any:
        if self.response is None:
            raise ValueError("No response available.")
        return self.response.json()

    def headers(self) -> Mapping[str, str]:
        if self.response is None:
            return {}
        return self.response.headers


class _HttpxOTLPTransport(BaseHTTPTransport):
    """OTLP HTTP transport adapter sending trace batches through a hardened httpx.Client."""

    def __init__(self, client: httpx.Client) -> None:
        self._client = client

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        timeout: float | None = None,
        data: bytes | None = None,
    ) -> BaseHTTPResult:
        try:
            request_kwargs: dict[str, Any] = {
                "headers": headers,
                "content": data,
            }
            if timeout is not None:
                request_kwargs["timeout"] = max(0.05, float(timeout))
            response = self._client.request(method, url, **request_kwargs)
        except Exception as exc:
            return _HttpxOTLPResult(error=exc)
        return _HttpxOTLPResult(
            status_code=response.status_code,
            reason=response.reason_phrase,
            response=response,
        )

    def close(self) -> None:
        # Underlying httpx.Client lifecycle is owned by TelemetryRecorder.flush(final_exit=True).
        return

    def is_connection_error(self, exception: Exception | None) -> bool:
        return isinstance(
            exception,
            (httpx.TimeoutException, httpx.NetworkError, httpx.ProxyError),
        )


def _build_langfuse_span_exporter(
    settings: LangfuseSettings,
    *,
    lf_version: str,
    http_client: httpx.Client,
) -> OTLPSpanExporter:
    base_url = settings.base_url.rstrip("/")
    export_path = os.environ.get("LANGFUSE_OTEL_TRACES_EXPORT_PATH", "").strip().lstrip("/")
    endpoint = f"{base_url}/{export_path}" if export_path else f"{base_url}/api/public/otel/v1/traces"
    basic_auth = base64.b64encode(
        f"{settings.public_key}:{settings.secret_key}".encode("utf-8")
    ).decode("ascii")
    headers = {
        "Authorization": f"Basic {basic_auth}",
        "x-langfuse-sdk-name": "python",
        "x-langfuse-sdk-version": lf_version,
        "x-langfuse-public-key": settings.public_key,
        "x-langfuse-ingestion-version": "4",
    }
    return OTLPSpanExporter(
        endpoint=endpoint,
        headers=headers,
        timeout=10.0,
        compression=Compression.Gzip,
        _transport=_HttpxOTLPTransport(http_client),
    )


def _build_generic_otlp_span_exporter(
    endpoint: str,
    *,
    http_client: httpx.Client,
) -> OTLPSpanExporter:
    return OTLPSpanExporter(
        endpoint=endpoint,
        timeout=10.0,
        compression=Compression.Gzip,
        _transport=_HttpxOTLPTransport(http_client),
    )


def _apply_genai_attributes(
    span: Span,
    *,
    operation_name: str,
    provider: str,
    requested_model: str,
    resolved_model: str,
    prompt_tokens: int,
    completion_tokens: int,
    total_tokens: int,
    cost_usd: float | None,
) -> None:
    span.set_attribute("gen_ai.operation.name", operation_name)
    span.set_attribute("gen_ai.system", provider)
    span.set_attribute("gen_ai.request.model", requested_model)
    span.set_attribute("gen_ai.response.model", resolved_model)
    span.set_attribute("gen_ai.usage.input_tokens", int(prompt_tokens))
    span.set_attribute("gen_ai.usage.output_tokens", int(completion_tokens))
    span.set_attribute("gen_ai.usage.total_tokens", int(total_tokens))
    if (
        cost_usd is not None
        and not isinstance(cost_usd, bool)
        and math.isfinite(cost_usd)
        and cost_usd >= 0
    ):
        span.set_attribute("gen_ai.usage.cost_usd", round(float(cost_usd), 8))


def _resolve_ttft_wall(
    *,
    start_ns: int,
    ttft_ms: float | None,
    ttft_wall: datetime.datetime | None,
) -> datetime.datetime | None:
    if ttft_wall is not None:
        return ttft_wall
    if ttft_ms is None or ttft_ms < 0:
        return None
    ttft_sec = (start_ns / 1_000_000_000.0) + (float(ttft_ms) / 1000.0)
    return datetime.datetime.fromtimestamp(ttft_sec, tz=datetime.timezone.utc)


class TelemetryRecorder:
    """Async fail-open telemetry logger backed by an isolated Langfuse/OTLP TracerProvider."""

    def __init__(
        self,
        settings: LangfuseSettings,
        *,
        known_secrets: Iterable[str] = (),
        metrics: GatewayMetrics | None = None,
        http_client: httpx.Client | None = None,
        allow_local: bool = False,
        gateway_port: int | None = None,
        allowed_cidrs: Iterable[str] = (),
        otlp_traces_endpoint: str = "",
    ) -> None:
        self._settings = settings
        self._known_secrets = tuple(
            secret
            for secret in dict.fromkeys([*known_secrets, settings.secret_key, settings.public_key])
            if secret
        )
        self._metrics = metrics
        self._otlp_traces_endpoint = otlp_traces_endpoint.strip()
        self._client: Langfuse | None = None
        self._otlp_exporter: OTLPSpanExporter | None = None
        self._tracer_provider: TracerProvider | None = None
        self._tracer: Tracer | None = None
        self._http_client: httpx.Client | None = None
        self._owns_http_client = False
        self._queue: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue(maxsize=TELEMETRY_QUEUE_MAXSIZE)
        self._worker_task: asyncio.Task[None] | None = None
        self._closed = False

        if settings.enabled or self._otlp_traces_endpoint:
            isolated_tp = TracerProvider()
            effective_tp = isolated_tp
            chosen_http = http_client or build_hardened_sync_client(
                httpx.Timeout(10.0),
                allow_local=allow_local,
                gateway_port=gateway_port,
                allowed_cidrs=tuple(allowed_cidrs),
            )
            self._owns_http_client = http_client is None
            self._http_client = chosen_http

            if settings.enabled:
                try:
                    lf_version = str(getattr(langfuse_pkg, "__version__", "5.0.0"))
                    span_exporter = _build_langfuse_span_exporter(
                        settings,
                        lf_version=lf_version,
                        http_client=chosen_http,
                    )
                    self._client = Langfuse(
                        public_key=settings.public_key,
                        secret_key=settings.secret_key,
                        base_url=settings.base_url,
                        tracer_provider=isolated_tp,
                        mask=self._mask_data,
                        httpx_client=chosen_http,
                        span_exporter=span_exporter,
                    )
                    resources = getattr(self._client, "_resources", None)
                    if resources is not None and isinstance(
                        getattr(resources, "tracer_provider", None), TracerProvider
                    ):
                        effective_tp = resources.tracer_provider

                    self._tracer = effective_tp.get_tracer(
                        LANGFUSE_TRACER_NAME,
                        lf_version,
                        attributes={"public_key": settings.public_key},
                    )
                except Exception as exc:
                    safe_exc = scrub_secrets(str(exc), known_secrets=self._known_secrets)
                    logger.warning("Langfuse initialization disabled due to error: %s", safe_exc)
                    self._client = None
                    self._tracer = None

            if self._otlp_traces_endpoint:
                try:
                    generic_exporter = _build_generic_otlp_span_exporter(
                        self._otlp_traces_endpoint,
                        http_client=chosen_http,
                    )
                    effective_tp.add_span_processor(BatchSpanProcessor(generic_exporter))
                    self._otlp_exporter = generic_exporter
                    if self._tracer is None:
                        self._tracer = effective_tp.get_tracer(GENAI_TRACER_NAME)
                except Exception as exc:
                    safe_exc = scrub_secrets(str(exc), known_secrets=self._known_secrets)
                    logger.warning("OTLP trace exporter disabled due to error: %s", safe_exc)
                    self._otlp_exporter = None

            if self._client is not None or self._otlp_exporter is not None:
                self._tracer_provider = effective_tp
            else:
                self._tracer_provider = None
                self._tracer = None
                if self._owns_http_client and self._http_client is not None:
                    self._http_client.close()
                self._http_client = None
                self._owns_http_client = False

    @property
    def enabled(self) -> bool:
        """Return True when the Langfuse client or generic OTLP exporter is active."""
        return self._client is not None or self._otlp_exporter is not None

    @property
    def tracer_provider(self) -> TracerProvider | None:
        """Return the isolated OpenTelemetry TracerProvider bound to this recorder."""
        return self._tracer_provider

    def _mask_data(self, data: Any = None, **_: Any) -> Any:
        return scrub_structure(data, known_secrets=self._known_secrets, include_pii=True)

    async def start(self) -> None:
        """Start the single bounded async telemetry worker task if enabled."""
        if not self.enabled or self._closed:
            return
        if self._worker_task is None or self._worker_task.done():
            self._worker_task = asyncio.create_task(self._worker_loop(), name="langfuse-telemetry-worker")

    async def _worker_loop(self) -> None:
        while True:
            item = await self._queue.get()
            try:
                if item is None:
                    return
                await asyncio.to_thread(self._emit_sync, **item)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                safe_exc = scrub_secrets(str(exc), known_secrets=self._known_secrets)
                logger.debug("Langfuse worker event failed (ignored): %s", safe_exc)
            finally:
                self._queue.task_done()

    def _emit_sync(
        self,
        *,
        name: str,
        requested_model: str,
        resolved_model: str,
        provider: str,
        account_id: str,
        quota_group: str,
        input_payload: Any,
        output_payload: Any,
        prompt_tokens: int,
        completion_tokens: int,
        total_tokens: int,
        latency_ms: float,
        ttft_ms: float | None,
        attempts: int,
        stream: bool,
        error: str | None,
        start_ns: int,
        end_ns: int,
        ttft_wall: datetime.datetime | None,
        request_id: str = "",
        key_fingerprint: str = "",
        cost_usd: float | None = None,
        operation_name: str = "chat",
    ) -> None:
        if not self.enabled or self._tracer is None:
            return
        try:
            capture = bool(self._settings.capture_content)
            effective_input = input_payload if capture else None
            effective_output = output_payload if capture else None
            scrubbed_status = (
                scrub_secrets(str(error)[:500], known_secrets=self._known_secrets)
                if error
                else None
            )

            metadata: dict[str, Any] = {
                "requested_model": requested_model,
                "provider": provider,
                "account_id": account_id,
                "quota_group": quota_group,
                "attempts": attempts,
                "stream": stream,
                "latency_ms": round(latency_ms, 2),
                "ttft_ms": round(ttft_ms, 2) if ttft_ms is not None else None,
            }
            if request_id:
                metadata["request_id"] = request_id
            if key_fingerprint:
                metadata["key_fingerprint"] = key_fingerprint

            otel_span = self._tracer.start_span(
                name=name,
                context=otel_context.Context(),
                start_time=start_ns,
            )
            _apply_genai_attributes(
                otel_span,
                operation_name=operation_name,
                provider=provider,
                requested_model=requested_model,
                resolved_model=resolved_model,
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                total_tokens=total_tokens,
                cost_usd=cost_usd,
            )
            if self._client is not None:
                obs = LangfuseGeneration(
                    otel_span=otel_span,
                    langfuse_client=self._client,
                    model=resolved_model,
                    input=effective_input,
                    output=effective_output,
                    metadata=metadata,
                    completion_start_time=ttft_wall,
                    usage_details={
                        "input": prompt_tokens,
                        "output": completion_tokens,
                        "total": total_tokens,
                    },
                    level="ERROR" if scrubbed_status else None,
                    status_message=scrubbed_status,
                )
                obs.end(end_time=end_ns)
            else:
                if scrubbed_status:
                    otel_span.set_status(Status(StatusCode.ERROR, scrubbed_status))
                otel_span.end(end_time=end_ns)
        except Exception as exc:
            safe_exc = scrub_secrets(str(exc), known_secrets=self._known_secrets)
            logger.debug("Telemetry trace emission failed (ignored): %s", safe_exc)

    def record_generation(
        self,
        *,
        name: str,
        requested_model: str,
        resolved_model: str,
        provider: str,
        account_id: str,
        quota_group: str,
        input_payload: Any,
        output_payload: Any,
        prompt_tokens: int,
        completion_tokens: int,
        total_tokens: int,
        latency_ms: float,
        ttft_ms: float | None,
        attempts: int,
        stream: bool,
        error: str | None,
        start_ns: int | None = None,
        end_ns: int | None = None,
        ttft_wall: datetime.datetime | None = None,
        request_id: str = "",
        key_fingerprint: str = "",
        cost_usd: float | None = None,
        operation_name: str = "chat",
    ) -> None:
        """Enqueue a generation span onto the bounded worker queue, dropping fail-open if full."""
        if not self.enabled or self._closed:
            return

        resolved_end_ns = end_ns if end_ns is not None else time.time_ns()
        if start_ns is not None:
            resolved_start_ns = min(start_ns, resolved_end_ns)
        else:
            duration_ns = max(0, int(round(max(0.0, float(latency_ms)) * 1_000_000.0)))
            resolved_start_ns = max(0, resolved_end_ns - duration_ns)

        resolved_ttft_wall = _resolve_ttft_wall(
            start_ns=resolved_start_ns,
            ttft_ms=ttft_ms,
            ttft_wall=ttft_wall,
        )

        event_kwargs: dict[str, Any] = {
            "name": name,
            "requested_model": requested_model,
            "resolved_model": resolved_model,
            "provider": provider,
            "account_id": account_id,
            "quota_group": quota_group,
            "input_payload": input_payload if self._settings.capture_content else None,
            "output_payload": output_payload if self._settings.capture_content else None,
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": total_tokens,
            "latency_ms": latency_ms,
            "ttft_ms": ttft_ms,
            "attempts": attempts,
            "stream": stream,
            "error": error,
            "start_ns": resolved_start_ns,
            "end_ns": resolved_end_ns,
            "ttft_wall": resolved_ttft_wall,
            "request_id": request_id,
            "key_fingerprint": key_fingerprint,
            "cost_usd": cost_usd,
            "operation_name": operation_name,
        }

        try:
            self._queue.put_nowait(event_kwargs)
        except asyncio.QueueFull:
            if self._metrics is not None:
                self._metrics.telemetry_dropped_counter.labels(reason="queue_full").inc()
            logger.debug("Telemetry queue full (maxsize=%d); dropping span fail-open", TELEMETRY_QUEUE_MAXSIZE)

    def _drain_queue_sync(self) -> None:
        while True:
            try:
                item = self._queue.get_nowait()
            except asyncio.QueueEmpty:
                break
            try:
                if item is not None:
                    self._emit_sync(**item)
            finally:
                self._queue.task_done()

    def flush(self, *, final_exit: bool = False) -> None:
        """Flush buffered spans; reserve shutdown() strictly for process final_exit=True."""
        if not self.enabled:
            return
        try:
            if self._worker_task is None or self._worker_task.done():
                self._drain_queue_sync()
            if final_exit:
                if self._client is not None:
                    self._client.shutdown()
            else:
                if self._client is not None:
                    self._client.flush()
                elif self._tracer_provider is not None:
                    self._tracer_provider.force_flush()
        except Exception as exc:
            safe_exc = scrub_secrets(str(exc), known_secrets=self._known_secrets)
            logger.debug("Telemetry flush failed (ignored): %s", safe_exc)
        finally:
            if final_exit:
                if self._tracer_provider is not None:
                    try:
                        self._tracer_provider.shutdown()
                    except Exception as exc:
                        safe_exc = scrub_secrets(str(exc), known_secrets=self._known_secrets)
                        logger.debug("TracerProvider shutdown failed (ignored): %s", safe_exc)
                if self._owns_http_client and self._http_client is not None:
                    try:
                        self._http_client.close()
                    except Exception:
                        pass
                    self._http_client = None

    def flush_and_shutdown(self) -> None:
        """Synchronous compatibility alias calling flush() without killing the singleton."""
        self.flush(final_exit=False)

    async def aclose(self, timeout: float = 5.0, *, final_exit: bool = False) -> None:
        """Drain bounded worker within timeout and flush (or shut down on final_exit=True)."""
        self._closed = True
        total_budget = max(0.05, float(timeout))
        deadline = time.monotonic() + total_budget
        worker = self._worker_task
        if worker is not None and not worker.done():
            wait_budget = max(0.05, deadline - time.monotonic())
            try:
                try:
                    self._queue.put_nowait(None)
                except asyncio.QueueFull:
                    await asyncio.wait_for(self._queue.put(None), timeout=min(0.5, wait_budget))
                await asyncio.wait_for(worker, timeout=max(0.05, deadline - time.monotonic()))
            except (TimeoutError, asyncio.CancelledError, Exception):
                if not worker.done():
                    worker.cancel()
                try:
                    await worker
                except (asyncio.CancelledError, Exception):
                    pass
        self._worker_task = None
        flush_budget = max(min(0.25, total_budget), deadline - time.monotonic())
        try:
            await asyncio.wait_for(
                asyncio.to_thread(self.flush, final_exit=final_exit),
                timeout=flush_budget,
            )
        except TimeoutError:
            logger.warning(
                "Telemetry flush timed out after %.2fs during shutdown; continuing.",
                flush_budget,
            )
