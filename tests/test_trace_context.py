"""Unit tests for W3C Trace Context parsing, correlation sanitization, and OTel integration."""

from __future__ import annotations

import gzip
import json
import threading
from typing import Any

import httpx
from opentelemetry import trace as otel_trace
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
import pytest

from minusgateway.models import LangfuseSettings
from minusgateway.telemetry import TelemetryRecorder
from minusgateway.trace_context import (
    TraceContext,
    build_otel_parent_context,
    extract_trace_context,
    format_traceparent,
    parse_baggage,
    parse_traceparent,
    parse_tracestate,
    sanitize_correlation_id,
)

VALID_TRACE_ID = "4bf92f3577b34da6a3ce929d0e0e4736"
VALID_SPAN_ID = "00f067aa0ba902b7"
VALID_TRACEPARENT = f"00-{VALID_TRACE_ID}-{VALID_SPAN_ID}-01"


def _recording_client(captured: list[dict[str, Any]]) -> httpx.Client:
    lock = threading.Lock()

    def _handler(request: httpx.Request) -> httpx.Response:
        raw_body = request.content
        decoded_len = (
            len(gzip.decompress(raw_body))
            if request.headers.get("content-encoding") == "gzip"
            else len(raw_body)
        )
        with lock:
            captured.append(
                {
                    "method": request.method,
                    "url": str(request.url),
                    "decoded_len": decoded_len,
                }
            )
        return httpx.Response(200, content=b"")

    return httpx.Client(
        transport=httpx.MockTransport(_handler),
        trust_env=False,
        follow_redirects=False,
    )


def test_parse_traceparent_valid_and_format_round_trip() -> None:
    parsed = parse_traceparent(VALID_TRACEPARENT)
    assert parsed == (VALID_TRACE_ID, VALID_SPAN_ID, 1)
    assert format_traceparent(*parsed) == VALID_TRACEPARENT

    parsed_zero_flags = parse_traceparent(f"00-{VALID_TRACE_ID}-{VALID_SPAN_ID}-00")
    assert parsed_zero_flags == (VALID_TRACE_ID, VALID_SPAN_ID, 0)
    assert format_traceparent(*parsed_zero_flags) == f"00-{VALID_TRACE_ID}-{VALID_SPAN_ID}-00"

    parsed_max_flags = parse_traceparent(f"  00-{VALID_TRACE_ID}-{VALID_SPAN_ID}-ff  ")
    assert parsed_max_flags == (VALID_TRACE_ID, VALID_SPAN_ID, 255)
    assert format_traceparent(*parsed_max_flags) == f"00-{VALID_TRACE_ID}-{VALID_SPAN_ID}-ff"


@pytest.mark.parametrize(
    "bad_header",
    [
        None,
        "",
        f"00-{'0' * 32}-{VALID_SPAN_ID}-01",
        f"00-{VALID_TRACE_ID}-{'0' * 16}-01",
        f"00-{'0' * 32}-{'0' * 16}-01",
        f"01-{VALID_TRACE_ID}-{VALID_SPAN_ID}-01",
        f"ff-{VALID_TRACE_ID}-{VALID_SPAN_ID}-01",
        f"0-{VALID_TRACE_ID}-{VALID_SPAN_ID}-01",
        f"00-{VALID_TRACE_ID.upper()}-{VALID_SPAN_ID}-01",
        f"00-{VALID_TRACE_ID}-{VALID_SPAN_ID.upper()}-01",
        f"00-{VALID_TRACE_ID}-{VALID_SPAN_ID}-0F",
        f"00-{VALID_TRACE_ID[:-1]}g-{VALID_SPAN_ID}-01",
        f"00-{VALID_TRACE_ID}-{VALID_SPAN_ID[:-1]}-01",
        f"00-{VALID_TRACE_ID}-{VALID_SPAN_ID}-01-extra",
        f"00-{VALID_TRACE_ID}-{VALID_SPAN_ID}-01\n",
        f"00-{VALID_TRACE_ID}-{VALID_SPAN_ID}-01\r\nX-Injected: 1",
        f"00-{VALID_TRACE_ID}-{VALID_SPAN_ID}-01\x00",
        f"\t00-{VALID_TRACE_ID}-{VALID_SPAN_ID}-01",
        f"00-{VALID_TRACE_ID}-{VALID_SPAN_ID}-01" + (" " * 100),
    ],
)
def test_parse_traceparent_rejects_invalid_inputs(bad_header: str | None) -> None:
    assert parse_traceparent(bad_header) is None


@pytest.mark.parametrize(
    ("trace_id", "span_id", "flags"),
    [
        ("0" * 32, VALID_SPAN_ID, 1),
        (VALID_TRACE_ID, "0" * 16, 1),
        (VALID_TRACE_ID.upper(), VALID_SPAN_ID, 1),
        (VALID_TRACE_ID, VALID_SPAN_ID.upper(), 1),
        (VALID_TRACE_ID, VALID_SPAN_ID, -1),
        (VALID_TRACE_ID, VALID_SPAN_ID, 256),
        (VALID_TRACE_ID, VALID_SPAN_ID, True),
    ],
)
def test_format_traceparent_rejects_invalid_components(
    trace_id: str,
    span_id: str,
    flags: int,
) -> None:
    with pytest.raises(ValueError):
        format_traceparent(trace_id, span_id, flags)


def test_parse_tracestate_strips_control_chars_and_bounds_length() -> None:
    assert parse_tracestate(None) == ""
    assert parse_tracestate("") == ""
    raw = "rojo=00f067aa0ba902b7\r\nX-Evil:1,congo=t61rcWkgMzE\x00\x7f"
    cleaned = parse_tracestate(raw)
    assert "\r" not in cleaned
    assert "\n" not in cleaned
    assert "\x00" not in cleaned
    assert "\x7f" not in cleaned
    assert cleaned.startswith("rojo=00f067aa0ba902b7")

    long_raw = "vendor=" + ("a" * 1000)
    bounded = parse_tracestate(long_raw, max_len=512)
    assert len(bounded) == 512


def test_parse_baggage_bounds_entries_values_and_rejects_control_chars() -> None:
    assert parse_baggage(None) == {}
    assert parse_baggage("") == {}

    raw = (
        "tenant.id=acme-01;prop=val,"
        "bad_crlf=hello\r\nworld,"
        "bad_nul=abc\x00def,"
        "bad_key\n=value,"
        "empty_val=,"
        "no_equals,"
        "bad key=val,"
        "long_val=" + ("x" * 200)
    )
    parsed = parse_baggage(raw, max_entries=16, max_value_len=128)
    assert parsed["tenant.id"] == "acme-01"
    assert "bad_crlf" not in parsed
    assert "bad_nul" not in parsed
    assert "bad_key" not in parsed
    assert "empty_val" not in parsed
    assert "bad key" not in parsed
    assert len(parsed["long_val"]) == 128

    many = ",".join(f"k{i}=v{i}" for i in range(30))
    bounded = parse_baggage(many, max_entries=16, max_value_len=128)
    assert len(bounded) == 16
    assert "k0" in bounded
    assert "k15" in bounded
    assert "k16" not in bounded


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (None, ""),
        ("", ""),
        ("sess_123:abc/def.v1-2", "sess_123:abc/def.v1-2"),
        ("  run-42  ", "run-42"),
        ("bad space", ""),
        ("bad\nline", ""),
        ("bad\rline", ""),
        ("bad\x00nul", ""),
        ("<script>alert(1)</script>", ""),
        ("unicode-\u2603", ""),
    ],
)
def test_sanitize_correlation_id(raw: str | None, expected: str) -> None:
    assert sanitize_correlation_id(raw) == expected
    assert len(sanitize_correlation_id("a" * 250, max_len=128)) == 128


def test_extract_trace_context_case_insensitive_and_absent_parent() -> None:
    empty_ctx = extract_trace_context(None)
    assert empty_ctx == TraceContext()
    assert empty_ctx.has_parent is False
    assert build_otel_parent_context(empty_ctx) is None

    no_tp_ctx = extract_trace_context(
        {
            "x-minusgateway-session-id": "sess_abc-1",
            "X-MINUSGATEWAY-RUN-ID": "run/xyz:2",
            "Baggage": "env=prod",
        }
    )
    assert no_tp_ctx.has_parent is False
    assert no_tp_ctx.trace_id == ""
    assert no_tp_ctx.parent_span_id == ""
    assert no_tp_ctx.session_id == "sess_abc-1"
    assert no_tp_ctx.run_id == "run/xyz:2"
    assert no_tp_ctx.baggage == {"env": "prod"}
    assert build_otel_parent_context(no_tp_ctx) is None

    full_ctx = extract_trace_context(
        {
            "TraceParent": VALID_TRACEPARENT,
            "TraceState": "vendor=value\n",
            "BAGGAGE": "team=infra,bad=a\rb",
            "X-MinusGateway-Session-Id": "sess_001",
            "X-MinusGateway-Run-Id": "run_002\n",
        }
    )
    assert full_ctx.has_parent is True
    assert full_ctx.trace_id == VALID_TRACE_ID
    assert full_ctx.parent_span_id == VALID_SPAN_ID
    assert full_ctx.trace_flags == 1
    assert full_ctx.traceparent == VALID_TRACEPARENT
    assert full_ctx.tracestate == "vendor=value"
    assert full_ctx.baggage == {"team": "infra"}
    assert full_ctx.session_id == "sess_001"
    assert full_ctx.run_id == ""

    parent_otel_ctx = build_otel_parent_context(full_ctx)
    assert parent_otel_ctx is not None
    parent_span_ctx = otel_trace.get_current_span(parent_otel_ctx).get_span_context()
    assert parent_span_ctx.trace_id == int(VALID_TRACE_ID, 16)
    assert parent_span_ctx.span_id == int(VALID_SPAN_ID, 16)
    assert parent_span_ctx.is_remote is True
    assert int(parent_span_ctx.trace_flags) == 1


def test_telemetry_parents_otel_span_and_emits_attributes_and_scrubbed_events() -> None:
    captured: list[dict[str, Any]] = []
    secret = "sk-super-secret-value-987654"
    ctx = extract_trace_context(
        {
            "traceparent": VALID_TRACEPARENT,
            "X-MinusGateway-Session-Id": "sess_live_01",
            "X-MinusGateway-Run-Id": "run_live_02",
        }
    )

    with _recording_client(captured) as mock_client:
        rec = TelemetryRecorder(
            LangfuseSettings(
                enabled=True,
                public_key="pk-lf-trace-test",
                secret_key="sk-lf-trace-test",
                base_url="https://langfuse.mock",
                capture_content=False,
            ),
            known_secrets=(secret,),
            http_client=mock_client,
            otlp_traces_endpoint="https://otel.mock/v1/traces",
        )
        assert rec.tracer_provider is not None
        mem_exp = InMemorySpanExporter()
        rec.tracer_provider.add_span_processor(SimpleSpanProcessor(mem_exp))

        rec.record_generation(
            name="chat.completions",
            requested_model="req-model",
            resolved_model="res-model",
            provider="openai",
            account_id="openai-0",
            quota_group="default",
            input_payload={"messages": [{"role": "user", "content": "private"}]},
            output_payload={"content": "private"},
            prompt_tokens=100,
            completion_tokens=40,
            total_tokens=140,
            latency_ms=35.0,
            ttft_ms=10.0,
            attempts=2,
            stream=False,
            error=None,
            cost_usd=0.0042,
            trace_context=ctx,
            cost_source="catalog",
            cached_tokens=60,
            reasoning_tokens=12,
            cache_hit=True,
            finish_reason="stop",
            span_events=[
                ("cache.lookup", {"hit": True, "layer": "exact"}),
                (
                    "dlp.redact",
                    {
                        "redacted_count": 2,
                        "detail": f"leaked {secret} email alice@example.com\r\n",
                        "api_key": secret,
                        "nested": {"drop": "me"},
                        "bad_float": float("nan"),
                    },
                ),
                ("route.skip", {"reason": "cooldown", "skipped": 1}),
                ("tool_call.translate", {"count": 3}),
                ("cost.computed", {"usd": 0.0042, "source": "catalog"}),
            ],
        )
        rec.flush(final_exit=True)

        spans = mem_exp.get_finished_spans()
        assert len(spans) == 1
        span = spans[0]
        assert span.context is not None
        assert f"{span.context.trace_id:032x}" == VALID_TRACE_ID
        assert span.parent is not None
        assert f"{span.parent.span_id:016x}" == VALID_SPAN_ID

        attrs = dict(span.attributes or {})
        assert attrs["gen_ai.usage.cache_read.input_tokens"] == 60
        assert attrs["gen_ai.usage.reasoning_tokens"] == 12
        assert attrs["gen_ai.response.finish_reasons"] == ("stop",)
        assert attrs["minusgateway.cost_source"] == "catalog"
        assert attrs["minusgateway.cache_hit"] is True
        assert attrs["minusgateway.session_id"] == "sess_live_01"
        assert attrs["minusgateway.run_id"] == "run_live_02"
        assert attrs["minusgateway.traceparent"] == VALID_TRACEPARENT

        assert json.loads(str(attrs["langfuse.observation.metadata.session_id"])) == "sess_live_01"
        assert json.loads(str(attrs["langfuse.observation.metadata.run_id"])) == "run_live_02"
        assert json.loads(str(attrs["langfuse.observation.metadata.trace_id"])) == VALID_TRACE_ID
        assert json.loads(str(attrs["langfuse.observation.metadata.cost_source"])) == "catalog"
        assert json.loads(str(attrs["langfuse.observation.metadata.cache_hit"])) is True
        assert json.loads(str(attrs["langfuse.observation.metadata.cached_tokens"])) == 60
        assert json.loads(str(attrs["langfuse.observation.metadata.reasoning_tokens"])) == 12
        assert json.loads(str(attrs["langfuse.observation.metadata.finish_reason"])) == "stop"

        events_by_name = {ev.name: dict(ev.attributes or {}) for ev in span.events}
        assert set(events_by_name) == {
            "cache.lookup",
            "dlp.redact",
            "route.skip",
            "tool_call.translate",
            "cost.computed",
        }
        assert events_by_name["cache.lookup"] == {"hit": True, "layer": "exact"}
        dlp_attrs = events_by_name["dlp.redact"]
        assert dlp_attrs["redacted_count"] == 2
        assert secret not in dlp_attrs["detail"]
        assert "alice@example.com" not in dlp_attrs["detail"]
        assert "\r" not in dlp_attrs["detail"]
        assert "\n" not in dlp_attrs["detail"]
        assert "api_key" not in dlp_attrs
        assert "nested" not in dlp_attrs
        assert "bad_float" not in dlp_attrs
        assert events_by_name["cost.computed"] == {"usd": 0.0042, "source": "catalog"}

        serialized = json.dumps(attrs, default=str) + json.dumps(events_by_name, default=str)
        assert secret not in serialized
        assert "alice@example.com" not in serialized


def test_telemetry_emit_span_event_directly_and_without_parent_traceparent() -> None:
    captured: list[dict[str, Any]] = []
    secret = "sk-direct-event-secret-55555"
    ctx = extract_trace_context({"X-MinusGateway-Session-Id": "sess_no_parent"})

    with _recording_client(captured) as mock_client:
        rec = TelemetryRecorder(
            LangfuseSettings(enabled=False, capture_content=False),
            known_secrets=(secret,),
            http_client=mock_client,
            otlp_traces_endpoint="https://otel.mock/v1/traces",
        )
        assert rec.tracer_provider is not None
        mem_exp = InMemorySpanExporter()
        rec.tracer_provider.add_span_processor(SimpleSpanProcessor(mem_exp))

        span = rec._start_genai_span(name="chat.completions", start_ns=1_000_000_000, trace_context=ctx)
        assert span is not None
        rec.emit_span_event(span, "route.skip\n", {"provider": "gemini", "note": f"key={secret}"})
        span.end(end_time=2_000_000_000)
        rec.flush(final_exit=True)

        spans = mem_exp.get_finished_spans()
        assert len(spans) == 1
        assert spans[0].parent is None
        assert len(spans[0].events) == 1
        ev = spans[0].events[0]
        assert ev.name == "route.skip"
        ev_attrs = dict(ev.attributes or {})
        assert ev_attrs["provider"] == "gemini"
        assert secret not in ev_attrs["note"]
