"""Pure-stdlib priority bands, token-weighted DRR fair queuing, and load-shedding headers."""

from __future__ import annotations

import math
import random
import threading
import time
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Literal

PriorityBand = Literal["interactive", "standard", "batch"]
SaturationTier = Literal["normal", "warn_70", "high_85", "critical_95"]

PRIORITY_INTERACTIVE = 100
PRIORITY_STANDARD = 0
PRIORITY_BATCH = -10

PRIORITY_BAND_VALUES: dict[PriorityBand, int] = {
    "interactive": PRIORITY_INTERACTIVE,
    "standard": PRIORITY_STANDARD,
    "batch": PRIORITY_BATCH,
}

DEFAULT_MAX_WAIT_SECONDS: dict[PriorityBand, float] = {
    "interactive": 1.5,
    "standard": 10.0,
    "batch": 30.0,
}

_UNTRUSTED_FAIRNESS_HEADER_PREFIX = "x-llm-d-"
_UNTRUSTED_FAIRNESS_HEADERS = frozenset(
    {
        "x-minusgateway-priority",
        "x-minusgateway-fairness-id",
        "x-minusgateway-org-id",
    }
)


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _jittered_retry_after(
    base_seconds: float,
    *,
    jitter_ratio: float = 0.25,
    rng: Callable[[], float] = random.random,
) -> int:
    safe_base = max(1.0, base_seconds)
    sample = min(1.0, max(0.0, float(rng())))
    return max(1, math.ceil(safe_base * (1.0 + sample * jitter_ratio)))


def priority_to_band(priority: int) -> PriorityBand:
    """Map a numeric priority to its canonical priority band."""
    if priority >= PRIORITY_INTERACTIVE:
        return "interactive"
    if priority >= PRIORITY_STANDARD:
        return "standard"
    return "batch"


@dataclass(frozen=True, slots=True)
class FlowKey:
    """Fair-queuing flow identity pairing a trusted tenant/fairness key with priority."""

    fairness_id: str
    priority: int = PRIORITY_STANDARD

    def __post_init__(self) -> None:
        if not isinstance(self.fairness_id, str) or not self.fairness_id.strip():
            raise ValueError("fairness_id must be a non-empty string.")
        if _has_control_chars(self.fairness_id):
            raise ValueError("fairness_id must not contain control characters.")
        if isinstance(self.priority, bool) or not isinstance(self.priority, int):
            raise ValueError("priority must be an integer.")
        object.__setattr__(self, "fairness_id", self.fairness_id.strip())

    @property
    def band(self) -> PriorityBand:
        """Canonical priority band for this flow."""
        return priority_to_band(self.priority)


@dataclass(frozen=True, slots=True)
class ShedDecision:
    """Admission decision returned by classify_shed_decision."""

    should_shed: bool
    reason: str
    band: PriorityBand
    saturation_tier: SaturationTier
    retry_after_seconds: int


class QueueRejectedError(RuntimeError):
    """Raised when a request cannot be admitted into the fair queue."""

    def __init__(
        self,
        message: str,
        *,
        reason: str,
        band: PriorityBand,
        retry_after_seconds: int,
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.band = band
        self.retry_after_seconds = retry_after_seconds


def classify_shed_decision(
    saturation: float,
    *,
    priority: int = PRIORITY_STANDARD,
    jitter_ratio: float = 0.25,
    rng: Callable[[], float] = random.random,
) -> ShedDecision:
    """Classify load-shedding action at 70%/85%/95% saturation thresholds.

    - < 70%: admit all bands.
    - 70% to < 85%: shed batch.
    - 85% to < 95%: shed batch and standard.
    - >= 95%: shed batch, standard, and interactive.
    """
    if (
        isinstance(saturation, bool)
        or not isinstance(saturation, (int, float))
        or not math.isfinite(saturation)
        or saturation < 0.0
    ):
        raise ValueError("saturation must be a finite non-negative number.")
    if isinstance(priority, bool) or not isinstance(priority, int):
        raise ValueError("priority must be an integer.")

    band = priority_to_band(priority)
    if saturation >= 0.95:
        return ShedDecision(
            should_shed=True,
            reason="saturation_critical_95",
            band=band,
            saturation_tier="critical_95",
            retry_after_seconds=_jittered_retry_after(5.0, jitter_ratio=jitter_ratio, rng=rng),
        )
    if saturation >= 0.85:
        should_shed = band in ("batch", "standard")
        return ShedDecision(
            should_shed=should_shed,
            reason="saturation_high_85" if should_shed else "",
            band=band,
            saturation_tier="high_85",
            retry_after_seconds=(
                _jittered_retry_after(3.0, jitter_ratio=jitter_ratio, rng=rng) if should_shed else 0
            ),
        )
    if saturation >= 0.70:
        should_shed = band == "batch"
        return ShedDecision(
            should_shed=should_shed,
            reason="saturation_warn_70" if should_shed else "",
            band=band,
            saturation_tier="warn_70",
            retry_after_seconds=(
                _jittered_retry_after(2.0, jitter_ratio=jitter_ratio, rng=rng) if should_shed else 0
            ),
        )
    return ShedDecision(
        should_shed=False,
        reason="",
        band=band,
        saturation_tier="normal",
        retry_after_seconds=0,
    )


@dataclass(slots=True)
class QueuedRequest:
    """Handle representing one request queued in FairQueue."""

    request_id: str
    flow_key: FlowKey
    band: PriorityBand
    cost_bytes: int
    cost_tokens: int
    enqueued_at: float
    deadline: float
    _cancelled_check: Callable[[], bool] | None = None
    _cancelled: bool = field(default=False, init=False)

    def cancel(self) -> None:
        """Mark this queued request as cancelled so it is skipped before slot grant."""
        self._cancelled = True

    def is_cancelled(self) -> bool:
        """Return True if cancelled explicitly or by the external cancellation predicate."""
        if self._cancelled:
            return True
        if self._cancelled_check is not None and bool(self._cancelled_check()):
            self._cancelled = True
            return True
        return False


@dataclass(slots=True)
class _FlowState:
    queue: deque[QueuedRequest]
    deficit: int = 0


@dataclass(slots=True)
class _PriorityRing:
    active_flows: deque[FlowKey]
    flows: dict[FlowKey, _FlowState]


class FairQueue:
    """Thread-safe priority-banded token-weighted DRR fair queue.

    # Rationale: Higher priority bands (interactive=100 > standard=0 > batch=-10) are
    # strictly served first. Within a priority level, Deficit Round-Robin weights service
    # by cost_tokens while capping global request count, global queued bytes, per-tenant
    # depth across all bands, and per-band wait deadlines.
    """

    def __init__(
        self,
        *,
        max_queued_requests: int = 256,
        max_queued_bytes: int = 16 * 1024 * 1024,
        max_per_tenant_requests: int = 64,
        max_wait_by_band: Mapping[PriorityBand, float] | None = None,
        quantum_tokens: int = 1000,
        clock: Callable[[], float] = time.monotonic,
        rng: Callable[[], float] = random.random,
    ) -> None:
        if (
            isinstance(max_queued_requests, bool)
            or not isinstance(max_queued_requests, int)
            or max_queued_requests < 1
        ):
            raise ValueError("max_queued_requests must be an integer >= 1.")
        if (
            isinstance(max_queued_bytes, bool)
            or not isinstance(max_queued_bytes, int)
            or max_queued_bytes < 1
        ):
            raise ValueError("max_queued_bytes must be an integer >= 1.")
        if (
            isinstance(max_per_tenant_requests, bool)
            or not isinstance(max_per_tenant_requests, int)
            or max_per_tenant_requests < 1
        ):
            raise ValueError("max_per_tenant_requests must be an integer >= 1.")
        if isinstance(quantum_tokens, bool) or not isinstance(quantum_tokens, int) or quantum_tokens < 1:
            raise ValueError("quantum_tokens must be an integer >= 1.")

        resolved_waits: dict[PriorityBand, float] = dict(DEFAULT_MAX_WAIT_SECONDS)
        if max_wait_by_band is not None:
            for band_name, wait_val in max_wait_by_band.items():
                if band_name not in DEFAULT_MAX_WAIT_SECONDS:
                    raise ValueError(f"Unsupported priority band {band_name!r}.")
                if (
                    isinstance(wait_val, bool)
                    or not isinstance(wait_val, (int, float))
                    or not math.isfinite(wait_val)
                    or wait_val <= 0.0
                ):
                    raise ValueError(f"max_wait_by_band[{band_name!r}] must be a finite positive number.")
                resolved_waits[band_name] = float(wait_val)

        self._max_queued_requests = max_queued_requests
        self._max_queued_bytes = max_queued_bytes
        self._max_per_tenant_requests = max_per_tenant_requests
        self._max_wait_by_band = resolved_waits
        self._quantum_tokens = quantum_tokens
        self._clock = clock
        self._rng = rng
        self._lock = threading.Lock()
        self._rings: dict[int, _PriorityRing] = {}
        self._tenant_counts: dict[str, int] = {}
        self._queued_requests = 0
        self._queued_bytes = 0
        self._dropped_expired = 0
        self._dropped_cancelled = 0
        self._shed_count = 0

    def _decrement_item_locked(self, item: QueuedRequest) -> None:
        self._queued_requests -= 1
        self._queued_bytes -= item.cost_bytes
        remaining = self._tenant_counts.get(item.flow_key.fairness_id, 0) - 1
        if remaining <= 0:
            self._tenant_counts.pop(item.flow_key.fairness_id, None)
        else:
            self._tenant_counts[item.flow_key.fairness_id] = remaining

    def _purge_ring_locked(self, priority: int, now: float) -> None:
        ring = self._rings.get(priority)
        if ring is None:
            return
        remaining_flows: deque[FlowKey] = deque()
        for flow_key in ring.active_flows:
            state = ring.flows[flow_key]
            kept: deque[QueuedRequest] = deque()
            for item in state.queue:
                if item.is_cancelled():
                    self._decrement_item_locked(item)
                    self._dropped_cancelled += 1
                elif now >= item.deadline:
                    self._decrement_item_locked(item)
                    self._dropped_expired += 1
                else:
                    kept.append(item)
            if kept:
                state.queue = kept
                remaining_flows.append(flow_key)
            else:
                del ring.flows[flow_key]
        if remaining_flows:
            ring.active_flows = remaining_flows
        else:
            del self._rings[priority]

    def _purge_all_locked(self, now: float) -> None:
        for priority in list(self._rings.keys()):
            self._purge_ring_locked(priority, now)

    def enqueue(
        self,
        request_id: str,
        *,
        flow_key: FlowKey,
        cost_bytes: int,
        cost_tokens: int = 1,
        deadline: float | None = None,
        cancelled: Callable[[], bool] | None = None,
    ) -> QueuedRequest:
        """Admit a request into the fair queue or raise QueueRejectedError when capped."""
        if not isinstance(request_id, str) or not request_id.strip():
            raise ValueError("request_id must be a non-empty string.")
        if isinstance(cost_bytes, bool) or not isinstance(cost_bytes, int) or cost_bytes < 0:
            raise ValueError("cost_bytes must be a non-negative integer.")
        if isinstance(cost_tokens, bool) or not isinstance(cost_tokens, int) or cost_tokens < 1:
            raise ValueError("cost_tokens must be an integer >= 1.")
        if deadline is not None and (
            isinstance(deadline, bool)
            or not isinstance(deadline, (int, float))
            or not math.isfinite(deadline)
        ):
            raise ValueError("deadline must be a finite number or None.")

        band = flow_key.band
        with self._lock:
            now = self._clock()
            effective_deadline = now + self._max_wait_by_band[band]
            if deadline is not None:
                effective_deadline = min(effective_deadline, float(deadline))

            if (
                self._queued_requests >= self._max_queued_requests
                or self._queued_bytes + cost_bytes > self._max_queued_bytes
                or self._tenant_counts.get(flow_key.fairness_id, 0) >= self._max_per_tenant_requests
            ):
                self._purge_all_locked(now)

            if self._queued_requests >= self._max_queued_requests:
                self._shed_count += 1
                raise QueueRejectedError(
                    "Fair queue request capacity exceeded.",
                    reason="max_queued_requests",
                    band=band,
                    retry_after_seconds=_jittered_retry_after(2.0, rng=self._rng),
                )
            if self._queued_bytes + cost_bytes > self._max_queued_bytes:
                self._shed_count += 1
                raise QueueRejectedError(
                    "Fair queue byte capacity exceeded.",
                    reason="max_queued_bytes",
                    band=band,
                    retry_after_seconds=_jittered_retry_after(2.0, rng=self._rng),
                )
            if self._tenant_counts.get(flow_key.fairness_id, 0) >= self._max_per_tenant_requests:
                self._shed_count += 1
                raise QueueRejectedError(
                    f"Per-tenant queue depth exceeded for {flow_key.fairness_id!r}.",
                    reason="max_per_tenant_requests",
                    band=band,
                    retry_after_seconds=_jittered_retry_after(2.0, rng=self._rng),
                )

            item = QueuedRequest(
                request_id=request_id.strip(),
                flow_key=flow_key,
                band=band,
                cost_bytes=cost_bytes,
                cost_tokens=cost_tokens,
                enqueued_at=now,
                deadline=effective_deadline,
                _cancelled_check=cancelled,
            )
            ring = self._rings.get(flow_key.priority)
            if ring is None:
                ring = _PriorityRing(active_flows=deque(), flows={})
                self._rings[flow_key.priority] = ring

            state = ring.flows.get(flow_key)
            if state is None:
                state = _FlowState(queue=deque())
                ring.flows[flow_key] = state
                ring.active_flows.append(flow_key)
            state.queue.append(item)

            self._queued_requests += 1
            self._queued_bytes += cost_bytes
            self._tenant_counts[flow_key.fairness_id] = (
                self._tenant_counts.get(flow_key.fairness_id, 0) + 1
            )
            return item

    def _dequeue_from_ring_locked(self, priority: int, now: float) -> QueuedRequest | None:
        ring = self._rings.get(priority)
        if ring is None:
            return None

        while ring.active_flows:
            visited = 0
            initial_len = len(ring.active_flows)
            while visited < initial_len and ring.active_flows:
                flow_key = ring.active_flows.popleft()
                state = ring.flows[flow_key]
                head: QueuedRequest | None = None
                while state.queue:
                    candidate = state.queue[0]
                    if candidate.is_cancelled():
                        state.queue.popleft()
                        self._decrement_item_locked(candidate)
                        self._dropped_cancelled += 1
                    elif now >= candidate.deadline:
                        state.queue.popleft()
                        self._decrement_item_locked(candidate)
                        self._dropped_expired += 1
                    else:
                        head = candidate
                        break

                if head is None:
                    del ring.flows[flow_key]
                    visited += 1
                    continue

                state.deficit += self._quantum_tokens
                if state.deficit >= head.cost_tokens:
                    state.queue.popleft()
                    state.deficit -= head.cost_tokens
                    self._decrement_item_locked(head)
                    if state.queue:
                        ring.active_flows.append(flow_key)
                    else:
                        del ring.flows[flow_key]
                    if not ring.active_flows:
                        del self._rings[priority]
                    return head

                ring.active_flows.append(flow_key)
                visited += 1

            if not ring.active_flows:
                del self._rings[priority]
                return None

            # Fast-forward deficits so large-token requests never spin O(cost / quantum) rounds.
            min_extra_rounds = min(
                math.ceil((ring.flows[fk].queue[0].cost_tokens - ring.flows[fk].deficit) / self._quantum_tokens)
                for fk in ring.active_flows
            )
            if min_extra_rounds > 1:
                boost = (min_extra_rounds - 1) * self._quantum_tokens
                for fk in ring.active_flows:
                    ring.flows[fk].deficit += boost

        del self._rings[priority]
        return None

    def dequeue_next(self) -> QueuedRequest | None:
        """Pop the next eligible request by priority band and token-weighted DRR."""
        with self._lock:
            now = self._clock()
            for priority in sorted(list(self._rings.keys()), reverse=True):
                item = self._dequeue_from_ring_locked(priority, now)
                if item is not None:
                    return item
            return None

    def stats(self) -> dict[str, int]:
        """Return live queue depth and drop/shed counters."""
        with self._lock:
            active_flows = sum(len(ring.active_flows) for ring in self._rings.values())
            return {
                "queued_requests": self._queued_requests,
                "queued_bytes": self._queued_bytes,
                "active_flows": active_flows,
                "dropped_expired": self._dropped_expired,
                "dropped_cancelled": self._dropped_cancelled,
                "shed_count": self._shed_count,
            }


def strip_untrusted_fairness_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """Return a copy of headers with untrusted client fairness/tenant headers removed.

    Strips x-llm-d-*, x-minusgateway-priority, x-minusgateway-fairness-id, and
    x-minusgateway-org-id case-insensitively without mutating the input mapping.
    """
    cleaned: dict[str, str] = {}
    for name, value in headers.items():
        lowered = name.lower()
        if lowered.startswith(_UNTRUSTED_FAIRNESS_HEADER_PREFIX):
            continue
        if lowered in _UNTRUSTED_FAIRNESS_HEADERS:
            continue
        cleaned[name] = value
    return cleaned


def build_ratelimit_headers(
    *,
    limit: int,
    remaining: int,
    reset_seconds: float,
    window_seconds: int = 60,
    policy_name: str = "requests",
    retry_after_seconds: float | None = None,
    jitter_ratio: float = 0.25,
    rng: Callable[[], float] = random.random,
) -> dict[str, str]:
    """Build Retry-After, RateLimit-Policy, RateLimit, and X-RateLimit-* headers."""
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
        raise ValueError("limit must be a non-negative integer.")
    if isinstance(remaining, bool) or not isinstance(remaining, int) or remaining < 0:
        raise ValueError("remaining must be a non-negative integer.")
    if (
        isinstance(reset_seconds, bool)
        or not isinstance(reset_seconds, (int, float))
        or not math.isfinite(reset_seconds)
        or reset_seconds < 0.0
    ):
        raise ValueError("reset_seconds must be a finite non-negative number.")
    if isinstance(window_seconds, bool) or not isinstance(window_seconds, int) or window_seconds < 1:
        raise ValueError("window_seconds must be an integer >= 1.")
    if (
        not isinstance(policy_name, str)
        or not policy_name.strip()
        or _has_control_chars(policy_name)
        or any(ch in policy_name for ch in ('"', ";", ","))
    ):
        raise ValueError("policy_name must be a non-empty token without quotes, commas, semicolons, or control characters.")
    if (
        isinstance(jitter_ratio, bool)
        or not isinstance(jitter_ratio, (int, float))
        or not math.isfinite(jitter_ratio)
        or jitter_ratio < 0.0
        or jitter_ratio > 1.0
    ):
        raise ValueError("jitter_ratio must be a finite number in [0.0, 1.0].")
    if retry_after_seconds is not None and (
        isinstance(retry_after_seconds, bool)
        or not isinstance(retry_after_seconds, (int, float))
        or not math.isfinite(retry_after_seconds)
        or retry_after_seconds < 0.0
    ):
        raise ValueError("retry_after_seconds must be a finite non-negative number or None.")

    safe_policy = policy_name.strip()
    clamped_remaining = min(remaining, limit)
    reset_int = max(0, math.ceil(reset_seconds))
    base_retry = reset_seconds if retry_after_seconds is None else retry_after_seconds
    retry_after_int = _jittered_retry_after(base_retry, jitter_ratio=jitter_ratio, rng=rng)

    return {
        "Retry-After": str(retry_after_int),
        "RateLimit-Policy": f'"{safe_policy}";q={limit};w={window_seconds}',
        "RateLimit": f'"{safe_policy}";r={clamped_remaining};t={reset_int}',
        "X-RateLimit-Limit": str(limit),
        "X-RateLimit-Remaining": str(clamped_remaining),
        "X-RateLimit-Reset": str(reset_int),
    }
