"""Unified event bus and per-app Prometheus metrics for live TUI and observability."""

from __future__ import annotations

import asyncio
import re
import time
import uuid
from collections import OrderedDict, deque
from dataclasses import asdict, dataclass, field
from typing import Any

from prometheus_client import CONTENT_TYPE_LATEST, CollectorRegistry, Counter, Gauge, Histogram, generate_latest

MAX_METRIC_MODEL_SAMPLES = 512
SAMPLE_WINDOW_LEN = 60
MAX_FAILOVER_REASON_LABELS = 64
_HTTP_REASON_RE = re.compile(r"^http_[1-5][0-9]{2}$")
_FAILOVER_TOKEN_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")


@dataclass(slots=True)
class GatewayEvent:
    """Single lifecycle event emitted to the ring buffer and /v1/events SSE subscribers."""

    seq_id: int
    ts: float
    event_type: str
    request_id: str = ""
    provider: str = ""
    account_id: str = ""
    quota_group: str = ""
    requested_model: str = ""
    resolved_model: str = ""
    status_code: int = 0
    attempts: int = 1
    stream: bool = False
    ttft_ms: float | None = None
    latency_ms: float | None = None
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    cooldown_seconds: float | None = None
    circuit_state: str | None = None
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize event as a JSON-compatible dictionary."""
        return asdict(self)


class _SubscriberQueue:
    def __init__(self, queue: asyncio.Queue[GatewayEvent | None], provider_filter: str | None) -> None:
        self.queue = queue
        self.provider_filter = provider_filter
        self.dropped = 0


class GatewayEventBus:
    """Bounded ring buffer + non-blocking per-subscriber asyncio queues for /v1/events SSE."""

    def __init__(self, maxlen: int = 500, subscriber_queue_size: int = 256) -> None:
        self._buffer: deque[GatewayEvent] = deque(maxlen=maxlen)
        self._subscriber_queue_size = subscriber_queue_size
        self._subscribers: set[_SubscriberQueue] = set()
        self._next_seq = 1
        self.boot_id = uuid.uuid4().hex[:12]

    @property
    def next_seq(self) -> int:
        """Next sequence ID to be assigned by this in-process event bus."""
        return self._next_seq

    def publish(self, event_type: str, **kwargs: Any) -> GatewayEvent:
        """Append event to ring buffer and fan out non-blockingly to live subscribers."""
        event = GatewayEvent(
            seq_id=self._next_seq,
            ts=time.time(),
            event_type=event_type,
            **kwargs,
        )
        self._next_seq += 1
        self._buffer.append(event)

        for sub in tuple(self._subscribers):
            if sub.provider_filter and event.provider and event.provider != sub.provider_filter:
                continue
            try:
                sub.queue.put_nowait(event)
            except asyncio.QueueFull:
                sub.dropped += 1
        return event

    def replay(
        self,
        *,
        last_event_id: int | None = None,
        tail: int = 50,
        provider_filter: str | None = None,
    ) -> list[GatewayEvent]:
        """Return buffered historical events after last_event_id or the latest tail N events."""
        items = list(self._buffer)
        if provider_filter:
            items = [e for e in items if not e.provider or e.provider == provider_filter]
        if last_event_id is not None:
            # A Last-Event-ID at or above our next_seq indicates a prior process boot.
            if last_event_id < self._next_seq:
                return [e for e in items if e.seq_id > last_event_id]
        if tail <= 0:
            return []
        return items[-tail:]

    def subscribe(self, provider_filter: str | None = None) -> _SubscriberQueue:
        """Register a new SSE subscriber queue."""
        sub = _SubscriberQueue(
            queue=asyncio.Queue(maxsize=self._subscriber_queue_size),
            provider_filter=provider_filter,
        )
        self._subscribers.add(sub)
        return sub

    def unsubscribe(self, sub: _SubscriberQueue) -> None:
        """Remove a closed SSE subscriber."""
        self._subscribers.discard(sub)

    def recent(self, limit: int = 50) -> list[dict[str, Any]]:
        """Return recent serialized events for non-SSE diagnostics."""
        if limit <= 0:
            return []
        return [e.to_dict() for e in list(self._buffer)[-limit:]]


def _percentile(values: list[float], pct: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return round(ordered[idx], 2)


class GatewayMetrics:
    """Per-app Prometheus metrics and bounded rolling latency/TTFT windows for TUI display."""

    def __init__(self) -> None:
        self.registry = CollectorRegistry(auto_describe=True)
        self.requests_counter = Counter(
            "minusgateway_requests_total",
            "Total gateway requests processed",
            labelnames=("endpoint", "provider", "model", "stream", "outcome"),
            registry=self.registry,
        )
        self.duration_hist = Histogram(
            "minusgateway_request_duration_seconds",
            "Total request duration in seconds",
            labelnames=("endpoint", "provider", "model", "stream", "outcome"),
            buckets=(0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 20.0, 30.0, 60.0, 120.0, 300.0),
            registry=self.registry,
        )
        self.ttft_hist = Histogram(
            "minusgateway_ttft_seconds",
            "Time to first meaningful token in seconds",
            labelnames=("provider", "model"),
            buckets=(0.05, 0.1, 0.2, 0.4, 0.75, 1.0, 1.5, 2.5, 5.0, 10.0, 20.0, 30.0, 60.0),
            registry=self.registry,
        )
        self.tokens_counter = Counter(
            "minusgateway_tokens_total",
            "Total prompt and completion tokens observed",
            labelnames=("provider", "model", "token_type"),
            registry=self.registry,
        )
        self.failovers_counter = Counter(
            "minusgateway_failovers_total",
            "Total upstream key/provider failover events",
            labelnames=("provider", "reason"),
            registry=self.registry,
        )
        self.active_streams_gauge = Gauge(
            "minusgateway_active_streams",
            "Current active SSE streams",
            labelnames=("provider",),
            registry=self.registry,
        )
        self.telemetry_dropped_counter = Counter(
            "minusgateway_telemetry_dropped_total",
            "Total telemetry events dropped due to bounded queue saturation",
            labelnames=("reason",),
            registry=self.registry,
        )

        self._max_model_samples = MAX_METRIC_MODEL_SAMPLES
        self._max_failover_reasons = MAX_FAILOVER_REASON_LABELS
        self._ttft_samples: OrderedDict[str, deque[float]] = OrderedDict()
        self._latency_samples: OrderedDict[str, deque[float]] = OrderedDict()
        self._seen_failover_reasons: set[str] = set()
        self.total_requests: int = 0
        self.total_failovers: int = 0
        self.started_at: float = time.monotonic()

    def _append_bounded_sample(
        self,
        store: OrderedDict[str, deque[float]],
        model: str,
        value: float,
    ) -> None:
        buf = store.get(model)
        if buf is None:
            buf = deque(maxlen=SAMPLE_WINDOW_LEN)
            store[model] = buf
        else:
            store.move_to_end(model)
        buf.append(round(value, 2))
        while len(store) > self._max_model_samples:
            store.popitem(last=False)

    def _normalize_failover_reason(self, reason: str) -> str:
        cleaned = str(reason or "").strip().lower()
        if not (_HTTP_REASON_RE.fullmatch(cleaned) or _FAILOVER_TOKEN_RE.fullmatch(cleaned)):
            return "other"
        if cleaned == "other":
            return "other"
        if cleaned in self._seen_failover_reasons:
            return cleaned
        if len(self._seen_failover_reasons) >= max(0, self._max_failover_reasons - 1):
            return "other"
        self._seen_failover_reasons.add(cleaned)
        return cleaned

    def record_request(
        self,
        *,
        endpoint: str,
        provider: str,
        model: str,
        known_model: bool,
        stream: bool,
        outcome: str,
        duration_ms: float,
        ttft_ms: float | None,
        prompt_tokens: int,
        completion_tokens: int,
    ) -> None:
        """Record bounded-cardinality Prometheus metrics and TUI sparkline samples."""
        self.total_requests += 1
        label_model = model if known_model else "_unknown"
        stream_str = "true" if stream else "false"

        self.requests_counter.labels(
            endpoint=endpoint,
            provider=provider,
            model=label_model,
            stream=stream_str,
            outcome=outcome,
        ).inc()
        self.duration_hist.labels(
            endpoint=endpoint,
            provider=provider,
            model=label_model,
            stream=stream_str,
            outcome=outcome,
        ).observe(max(0.0, duration_ms / 1000.0))

        self._append_bounded_sample(self._latency_samples, model, duration_ms)
        if ttft_ms is not None:
            self.ttft_hist.labels(provider=provider, model=label_model).observe(max(0.0, ttft_ms / 1000.0))
            self._append_bounded_sample(self._ttft_samples, model, ttft_ms)

        if prompt_tokens > 0:
            self.tokens_counter.labels(provider=provider, model=label_model, token_type="prompt").inc(prompt_tokens)
        if completion_tokens > 0:
            self.tokens_counter.labels(provider=provider, model=label_model, token_type="completion").inc(
                completion_tokens
            )

    def record_failover(self, *, provider: str, reason: str) -> None:
        """Increment total failovers and bounded-cardinality Prometheus failover counter."""
        self.total_failovers += 1
        safe_reason = self._normalize_failover_reason(reason)
        self.failovers_counter.labels(provider=provider, reason=safe_reason).inc()

    def model_latency_summary(self, model: str) -> dict[str, Any]:
        """Return rolling p50/p95 and raw sparkline samples for TUI display."""
        ttft = list(self._ttft_samples.get(model, ()))
        lat = list(self._latency_samples.get(model, ()))
        return {
            "ttft_p50_ms": _percentile(ttft, 50),
            "ttft_p95_ms": _percentile(ttft, 95),
            "ttft_samples": ttft,
            "latency_p50_ms": _percentile(lat, 50),
            "latency_p95_ms": _percentile(lat, 95),
            "latency_samples": lat,
        }

    def render_prometheus(self) -> tuple[bytes, str]:
        """Serialize Prometheus text exposition payload and content type."""
        return generate_latest(self.registry), CONTENT_TYPE_LATEST
