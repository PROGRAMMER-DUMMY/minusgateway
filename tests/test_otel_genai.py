"""Unit tests for isolated OTLP GenAI telemetry export and semantic attributes."""

from __future__ import annotations

import gzip
import threading
from typing import Any

import httpx
from opentelemetry import trace as otel_trace
from opentelemetry.sdk.trace.export import BatchSpanProcessor, SimpleSpanProcessor, SpanExportResult
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import StatusCode
import pytest

from minusgateway.models import LangfuseSettings
from minusgateway.security import SSRFBlockedError, SyncSSRFPinnedTransport
from minusgateway.telemetry import TelemetryRecorder


def _recording_client(captured: list[dict[str, Any]]) -> httpx.Client:
    lock = threading.Lock()

    def _handler(request: httpx.Request) -> httpx.Response:
        raw_body = request.content
        decoded_len = len(gzip.decompress(raw_body)) if request.headers.get("content-encoding") == "gzip" else len(raw_body)
        with lock:
            captured.append(
                {
                    "method": request.method,
                    "url": str(request.url),
                    "content_type": request.headers.get("content-type", ""),
                    "content_encoding": request.headers.get("content-encoding", ""),
                    "decoded_len": decoded_len,
                }
            )
        return httpx.Response(200, content=b"")

    return httpx.Client(
        transport=httpx.MockTransport(_handler),
        trust_env=False,
        follow_redirects=False,
    )


def test_telemetry_disabled_when_langfuse_and_otlp_endpoint_empty() -> None:
    global_before = otel_trace.get_tracer_provider()
    for endpoint in ("", "   "):
        rec = TelemetryRecorder(LangfuseSettings(enabled=False), otlp_traces_endpoint=endpoint)
        assert rec.enabled is False
        assert rec.tracer_provider is None
        rec.record_generation(
            name="chat.completions",
            requested_model="gpt-test",
            resolved_model="gpt-test",
            provider="openai",
            account_id="openai-0",
            quota_group="default",
            input_payload={"prompt": "ignored"},
            output_payload={"text": "ignored"},
            prompt_tokens=1,
            completion_tokens=2,
            total_tokens=3,
            latency_ms=5.0,
            ttft_ms=None,
            attempts=1,
            stream=False,
            error=None,
            cost_usd=0.001,
        )
        rec.flush(final_exit=True)
    assert otel_trace.get_tracer_provider() is global_before


async def test_standalone_otlp_endpoint_exports_genai_attributes_without_mutating_global_provider() -> None:
    global_before = otel_trace.get_tracer_provider()
    captured: list[dict[str, Any]] = []
    endpoint = "https://otel.mock/v1/traces"

    with _recording_client(captured) as mock_client:
        rec = TelemetryRecorder(
            LangfuseSettings(enabled=False, capture_content=False),
            known_secrets=("sk-test-secret-value-12345",),
            http_client=mock_client,
            otlp_traces_endpoint=endpoint,
        )
        assert rec.enabled is True
        assert rec._client is None
        assert rec._otlp_exporter is not None
        assert rec.tracer_provider is not None
        assert otel_trace.get_tracer_provider() is global_before

        mem_exp = InMemorySpanExporter()
        rec.tracer_provider.add_span_processor(SimpleSpanProcessor(mem_exp))

        await rec.start()
        rec.record_generation(
            name="embeddings.create",
            requested_model="text-embed-req",
            resolved_model="text-embed-res",
            provider="gemini",
            account_id="gemini-0",
            quota_group="g0",
            input_payload={"input": "secret-user-prompt-text"},
            output_payload={"embedding": "secret-model-output-text"},
            prompt_tokens=12,
            completion_tokens=4,
            total_tokens=16,
            latency_ms=25.0,
            ttft_ms=None,
            attempts=1,
            stream=False,
            error="upstream failure sk-test-secret-value-12345",
            cost_usd=0.00123456789,
            operation_name="embeddings",
        )
        await rec.aclose(timeout=2.0, final_exit=True)

        assert mock_client.is_closed is False
        assert otel_trace.get_tracer_provider() is global_before

        spans = mem_exp.get_finished_spans()
        assert len(spans) == 1
        span = spans[0]
        attrs = dict(span.attributes or {})
        assert attrs["gen_ai.operation.name"] == "embeddings"
        assert attrs["gen_ai.system"] == "gemini"
        assert attrs["gen_ai.request.model"] == "text-embed-req"
        assert attrs["gen_ai.response.model"] == "text-embed-res"
        assert attrs["gen_ai.usage.input_tokens"] == 12
        assert attrs["gen_ai.usage.output_tokens"] == 4
        assert attrs["gen_ai.usage.total_tokens"] == 16
        assert attrs["gen_ai.usage.cost_usd"] == 0.00123457
        assert span.status.status_code == StatusCode.ERROR
        assert "sk-test-secret-value-12345" not in (span.status.description or "")

        serialized_attrs = repr(attrs)
        assert "secret-user-prompt-text" not in serialized_attrs
        assert "secret-model-output-text" not in serialized_attrs

        assert len(captured) >= 1
        assert all(req["method"] == "POST" and req["url"] == endpoint for req in captured)
        assert captured[0]["content_type"] == "application/x-protobuf"
        assert captured[0]["content_encoding"] == "gzip"
        assert captured[0]["decoded_len"] > 0


@pytest.mark.parametrize(
    ("cost_usd", "expected_present", "expected_value"),
    [
        (None, False, None),
        (-0.01, False, None),
        (float("nan"), False, None),
        (float("inf"), False, None),
        (float("-inf"), False, None),
        (0.0, True, 0.0),
        (0.123456789, True, 0.12345679),
    ],
)
def test_genai_cost_usd_validation_and_default_operation_name(
    cost_usd: float | None,
    expected_present: bool,
    expected_value: float | None,
) -> None:
    captured: list[dict[str, Any]] = []
    with _recording_client(captured) as mock_client:
        rec = TelemetryRecorder(
            LangfuseSettings(enabled=False, capture_content=False),
            http_client=mock_client,
            otlp_traces_endpoint="https://otel.mock/v1/traces",
        )
        assert rec.tracer_provider is not None
        mem_exp = InMemorySpanExporter()
        rec.tracer_provider.add_span_processor(SimpleSpanProcessor(mem_exp))

        rec.record_generation(
            name="chat.completions",
            requested_model="req-m",
            resolved_model="res-m",
            provider="nvidia",
            account_id="nvidia-0",
            quota_group="default",
            input_payload=None,
            output_payload=None,
            prompt_tokens=10,
            completion_tokens=5,
            total_tokens=15,
            latency_ms=12.0,
            ttft_ms=3.0,
            attempts=1,
            stream=False,
            error=None,
            cost_usd=cost_usd,
        )
        rec.flush(final_exit=True)

        spans = mem_exp.get_finished_spans()
        assert len(spans) == 1
        attrs = dict(spans[0].attributes or {})
        assert attrs["gen_ai.operation.name"] == "chat"
        assert ("gen_ai.usage.cost_usd" in attrs) is expected_present
        if expected_present:
            assert attrs["gen_ai.usage.cost_usd"] == expected_value


def test_standalone_otlp_uses_hardened_ssrf_transport_and_closes_owned_client() -> None:
    global_before = otel_trace.get_tracer_provider()
    rec = TelemetryRecorder(
        LangfuseSettings(enabled=False, capture_content=False),
        otlp_traces_endpoint="http://169.254.169.254/v1/traces",
        allow_local=False,
        gateway_port=8000,
    )
    owned_client = rec._http_client
    try:
        assert rec.enabled is True
        assert owned_client is not None
        assert owned_client.trust_env is False
        assert owned_client.follow_redirects is False
        assert isinstance(owned_client._transport, SyncSSRFPinnedTransport)
        assert rec.tracer_provider is not None
        assert rec._otlp_exporter is not None
        assert otel_trace.get_tracer_provider() is global_before

        mem_exp = InMemorySpanExporter()
        rec.tracer_provider.add_span_processor(SimpleSpanProcessor(mem_exp))
        rec.record_generation(
            name="chat.completions",
            requested_model="m1",
            resolved_model="m2",
            provider="openai",
            account_id="openai-0",
            quota_group="default",
            input_payload=None,
            output_payload=None,
            prompt_tokens=3,
            completion_tokens=2,
            total_tokens=5,
            latency_ms=8.0,
            ttft_ms=None,
            attempts=1,
            stream=False,
            error=None,
            cost_usd=0.0005,
        )
        rec._drain_queue_sync()
        finished = mem_exp.get_finished_spans()
        assert len(finished) == 1

        otlp_transport = rec._otlp_exporter._client._transport  # type: ignore[attr-defined]
        direct_res = otlp_transport.request(
            "POST",
            "http://169.254.169.254/v1/traces",
            data=b"{}",
        )
        assert isinstance(direct_res.error, SSRFBlockedError)
        assert rec._otlp_exporter.export(finished) == SpanExportResult.FAILURE
    finally:
        rec.flush(final_exit=True)

    assert owned_client is not None
    assert owned_client.is_closed is True
    assert rec._http_client is None
    assert otel_trace.get_tracer_provider() is global_before


def test_combined_langfuse_and_otlp_share_isolated_provider_and_preserve_genai_attrs() -> None:
    global_before = otel_trace.get_tracer_provider()
    captured: list[dict[str, Any]] = []
    generic_endpoint = "https://otel.mock/v1/traces"

    with _recording_client(captured) as mock_client:
        rec = TelemetryRecorder(
            LangfuseSettings(
                enabled=True,
                public_key="pk-lf-combined-test",
                secret_key="sk-lf-combined-test",
                base_url="https://langfuse.mock",
                capture_content=False,
            ),
            http_client=mock_client,
            otlp_traces_endpoint=generic_endpoint,
        )
        assert rec.enabled is True
        assert rec._client is not None
        assert rec._otlp_exporter is not None
        assert rec.tracer_provider is not None
        assert otel_trace.get_tracer_provider() is global_before

        processors = rec.tracer_provider._active_span_processor._span_processors  # type: ignore[union-attr]
        assert len(processors) >= 2
        assert isinstance(processors[1], BatchSpanProcessor)
        assert processors[1].span_exporter is rec._otlp_exporter

        mem_exp = InMemorySpanExporter()
        rec.tracer_provider.add_span_processor(SimpleSpanProcessor(mem_exp))

        rec.record_generation(
            name="chat.completions",
            requested_model="requested-chat",
            resolved_model="resolved-chat",
            provider="openai",
            account_id="openai-0",
            quota_group="default",
            input_payload={"messages": [{"role": "user", "content": "private-prompt"}]},
            output_payload={"content": "private-output"},
            prompt_tokens=20,
            completion_tokens=10,
            total_tokens=30,
            latency_ms=42.0,
            ttft_ms=10.0,
            attempts=1,
            stream=False,
            error=None,
            cost_usd=0.0025,
            operation_name="chat",
        )
        rec.flush(final_exit=True)

        spans = mem_exp.get_finished_spans()
        assert len(spans) == 1
        attrs = dict(spans[0].attributes or {})
        assert attrs["gen_ai.operation.name"] == "chat"
        assert attrs["gen_ai.system"] == "openai"
        assert attrs["gen_ai.request.model"] == "requested-chat"
        assert attrs["gen_ai.response.model"] == "resolved-chat"
        assert attrs["gen_ai.usage.input_tokens"] == 20
        assert attrs["gen_ai.usage.output_tokens"] == 10
        assert attrs["gen_ai.usage.total_tokens"] == 30
        assert attrs["gen_ai.usage.cost_usd"] == 0.0025
        assert "langfuse.observation.usage_details" in attrs
        serialized = repr(attrs)
        assert "private-prompt" not in serialized
        assert "private-output" not in serialized

        seen_urls = {req["url"] for req in captured}
        assert "https://langfuse.mock/api/public/otel/v1/traces" in seen_urls
        assert generic_endpoint in seen_urls
        assert mock_client.is_closed is False
        assert otel_trace.get_tracer_provider() is global_before
