"""Pure-stdlib billing event schema, outbox state machine, sink formatters, and relay worker seam."""

from __future__ import annotations

import math
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal, Protocol, runtime_checkable

BillingSource = Literal[
    "upstream_pooled",
    "upstream_byok",
    "gateway_exact_cache",
    "gateway_semantic_cache",
    "batch_discount",
]

OutboxState = Literal[
    "PENDING",
    "LEASED",
    "RETRY_WAIT",
    "DELIVERED_ACKED",
    "DEAD_LETTER_MANUAL_REVIEW",
    "EXPIRED_WINDOW",
]

DeliveryOutcome = Literal["ack", "retryable_error", "permanent_error"]
TransitionEvent = Literal["claim", "ack", "retryable_error", "permanent_error", "lease_expired"]

BILLING_SOURCES: frozenset[str] = frozenset(
    {
        "upstream_pooled",
        "upstream_byok",
        "gateway_exact_cache",
        "gateway_semantic_cache",
        "batch_discount",
    }
)

OUTBOX_STATES: frozenset[str] = frozenset(
    {
        "PENDING",
        "LEASED",
        "RETRY_WAIT",
        "DELIVERED_ACKED",
        "DEAD_LETTER_MANUAL_REVIEW",
        "EXPIRED_WINDOW",
    }
)

TERMINAL_OUTBOX_STATES: frozenset[str] = frozenset(
    {
        "DELIVERED_ACKED",
        "DEAD_LETTER_MANUAL_REVIEW",
        "EXPIRED_WINDOW",
    }
)


@dataclass(frozen=True)
class SinkRetryPolicy:
    """Retry ceiling, max event age, and idempotency-key constraints for a billing sink."""

    sink_name: str
    safe_retry_ceiling_seconds: float | None = None
    max_age_seconds: float | None = None
    max_idempotency_key_len: int | None = None
    max_attempts: int = 10
    base_backoff_seconds: float = 1.0
    max_backoff_seconds: float = 3600.0
    immutable_timestamp: bool = True

    def __post_init__(self) -> None:
        if not self.sink_name:
            raise ValueError("sink_name must be non-empty.")
        if self.max_attempts < 1:
            raise ValueError("max_attempts must be >= 1.")
        if self.base_backoff_seconds <= 0.0 or not math.isfinite(self.base_backoff_seconds):
            raise ValueError("base_backoff_seconds must be finite and > 0.")
        if self.max_backoff_seconds < self.base_backoff_seconds or not math.isfinite(self.max_backoff_seconds):
            raise ValueError("max_backoff_seconds must be finite and >= base_backoff_seconds.")
        if self.safe_retry_ceiling_seconds is not None and self.safe_retry_ceiling_seconds <= 0.0:
            raise ValueError("safe_retry_ceiling_seconds must be > 0 or None.")
        if self.max_age_seconds is not None and self.max_age_seconds <= 0.0:
            raise ValueError("max_age_seconds must be > 0 or None.")
        if self.max_idempotency_key_len is not None and self.max_idempotency_key_len < 1:
            raise ValueError("max_idempotency_key_len must be >= 1 or None.")


INTERNAL_LEDGER_POLICY = SinkRetryPolicy(
    sink_name="internal_ledger",
    safe_retry_ceiling_seconds=None,
    max_age_seconds=None,
    max_idempotency_key_len=256,
    max_attempts=10,
    immutable_timestamp=True,
)

STRIPE_METERS_POLICY = SinkRetryPolicy(
    sink_name="stripe_meters",
    safe_retry_ceiling_seconds=23 * 3600,
    max_age_seconds=34 * 86400,
    max_idempotency_key_len=100,
    max_attempts=12,
    immutable_timestamp=True,
)

ORB_POLICY = SinkRetryPolicy(
    sink_name="orb",
    safe_retry_ceiling_seconds=11 * 3600,
    max_age_seconds=None,
    max_idempotency_key_len=255,
    max_attempts=12,
    immutable_timestamp=True,
)

LAGO_POLICY = SinkRetryPolicy(
    sink_name="lago",
    safe_retry_ceiling_seconds=None,
    max_age_seconds=None,
    max_idempotency_key_len=255,
    max_attempts=12,
    immutable_timestamp=True,
)

DEFAULT_SINK_POLICIES: dict[str, SinkRetryPolicy] = {
    "internal_ledger": INTERNAL_LEDGER_POLICY,
    "stripe_meters": STRIPE_METERS_POLICY,
    "orb": ORB_POLICY,
    "lago": LAGO_POLICY,
}


@dataclass(frozen=True)
class BillingEventRecord:
    """Immutable billing event denominated in integer nanodollars."""

    event_id: str
    org_id: str
    idempotency_key: str
    billing_source: BillingSource
    cost_nanodollars: int
    event_ts: float
    provider: str = ""
    model: str = ""
    input_tokens: int = 0
    output_tokens: int = 0
    cached_tokens: int = 0
    team_id: str | None = None
    project_id: str | None = None
    token_id: str | None = None
    currency: str = "USD"
    event_name: str = "llm.usage"
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.event_id:
            raise ValueError("event_id must be non-empty.")
        if not self.org_id:
            raise ValueError("org_id must be non-empty.")
        if not self.idempotency_key:
            raise ValueError("idempotency_key must be non-empty.")
        if self.billing_source not in BILLING_SOURCES:
            raise ValueError(f"Unsupported billing_source: {self.billing_source!r}")
        if isinstance(self.cost_nanodollars, bool) or not isinstance(self.cost_nanodollars, int):
            raise ValueError("cost_nanodollars must be an integer.")
        if self.cost_nanodollars < 0:
            raise ValueError("cost_nanodollars must be >= 0.")
        if isinstance(self.event_ts, bool) or not isinstance(self.event_ts, (int, float)):
            raise ValueError("event_ts must be a finite number.")
        if not math.isfinite(float(self.event_ts)):
            raise ValueError("event_ts must be a finite number.")
        for name, val in (
            ("input_tokens", self.input_tokens),
            ("output_tokens", self.output_tokens),
            ("cached_tokens", self.cached_tokens),
        ):
            if isinstance(val, bool) or not isinstance(val, int) or val < 0:
                raise ValueError(f"{name} must be a non-negative integer.")
        if not self.event_name:
            raise ValueError("event_name must be non-empty.")


@dataclass(frozen=True)
class OutboxEntry:
    """Outbox delivery record linking a BillingEventRecord to a target sink."""

    outbox_id: str
    org_id: str
    event: BillingEventRecord
    sink_name: str
    state: OutboxState = "PENDING"
    attempt_count: int = 0
    max_attempts: int = 10
    next_attempt_at: float = 0.0
    lease_owner: str | None = None
    lease_expires_at: float | None = None
    last_error: str = ""
    acked_at: float | None = None

    def __post_init__(self) -> None:
        if not self.outbox_id:
            raise ValueError("outbox_id must be non-empty.")
        if not self.org_id:
            raise ValueError("org_id must be non-empty.")
        if not self.sink_name:
            raise ValueError("sink_name must be non-empty.")
        if self.state not in OUTBOX_STATES:
            raise ValueError(f"Unsupported outbox state: {self.state!r}")
        if self.attempt_count < 0:
            raise ValueError("attempt_count must be >= 0.")
        if self.max_attempts < 1:
            raise ValueError("max_attempts must be >= 1.")


def next_outbox_state(
    current_state: OutboxState,
    *,
    outcome: TransitionEvent,
    attempt_count: int,
    event_ts: float,
    now_ts: float,
    policy: SinkRetryPolicy,
    idempotency_key: str | None = None,
) -> tuple[OutboxState, float]:
    """Compute the next outbox state and next_attempt_at timestamp honoring sink safety limits."""
    if current_state not in OUTBOX_STATES:
        raise ValueError(f"Unknown outbox state: {current_state!r}")
    if current_state in TERMINAL_OUTBOX_STATES:
        raise ValueError(f"Cannot transition out of terminal state {current_state!r}.")
    if isinstance(attempt_count, bool) or not isinstance(attempt_count, int) or attempt_count < 0:
        raise ValueError("attempt_count must be a non-negative integer.")
    if not math.isfinite(event_ts) or not math.isfinite(now_ts):
        raise ValueError("event_ts and now_ts must be finite timestamps.")

    age_seconds = max(0.0, now_ts - event_ts)
    if (
        idempotency_key is not None
        and policy.max_idempotency_key_len is not None
        and len(idempotency_key) > policy.max_idempotency_key_len
    ):
        return "DEAD_LETTER_MANUAL_REVIEW", now_ts

    if outcome == "claim":
        if current_state not in ("PENDING", "RETRY_WAIT"):
            raise ValueError(f"Cannot claim entry in state {current_state!r}.")
        if policy.max_age_seconds is not None and age_seconds > policy.max_age_seconds:
            return "EXPIRED_WINDOW", now_ts
        if (
            policy.safe_retry_ceiling_seconds is not None
            and attempt_count > 0
            and age_seconds > policy.safe_retry_ceiling_seconds
        ):
            return "DEAD_LETTER_MANUAL_REVIEW", now_ts
        return "LEASED", now_ts

    if current_state != "LEASED":
        raise ValueError(f"Outcome {outcome!r} requires current_state == 'LEASED', got {current_state!r}.")

    if outcome == "ack":
        return "DELIVERED_ACKED", now_ts

    if outcome == "permanent_error":
        return "DEAD_LETTER_MANUAL_REVIEW", now_ts

    if policy.max_age_seconds is not None and age_seconds > policy.max_age_seconds:
        return "EXPIRED_WINDOW", now_ts

    if outcome == "lease_expired":
        if policy.safe_retry_ceiling_seconds is not None and age_seconds > policy.safe_retry_ceiling_seconds:
            return "DEAD_LETTER_MANUAL_REVIEW", now_ts
        if attempt_count >= policy.max_attempts:
            return "DEAD_LETTER_MANUAL_REVIEW", now_ts
        return "RETRY_WAIT", now_ts

    if outcome == "retryable_error":
        if attempt_count >= policy.max_attempts:
            return "DEAD_LETTER_MANUAL_REVIEW", now_ts
        backoff_exp = max(0, attempt_count - 1)
        delay = min(policy.max_backoff_seconds, policy.base_backoff_seconds * (2 ** backoff_exp))
        next_at = now_ts + delay
        if (
            policy.safe_retry_ceiling_seconds is not None
            and (next_at - event_ts) > policy.safe_retry_ceiling_seconds
        ):
            return "DEAD_LETTER_MANUAL_REVIEW", now_ts
        return "RETRY_WAIT", next_at

    raise ValueError(f"Unsupported transition outcome: {outcome!r}")


def _format_utc_iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat().replace("+00:00", "Z")


def format_stripe_meter_event(event: BillingEventRecord) -> dict[str, Any]:
    """Format a BillingEventRecord for Stripe billing meter ingestion."""
    max_len = STRIPE_METERS_POLICY.max_idempotency_key_len
    if max_len is not None and len(event.idempotency_key) > max_len:
        raise ValueError(f"Stripe idempotency key exceeds max length {max_len}.")
    return {
        "event_name": event.event_name,
        "identifier": event.idempotency_key,
        "timestamp": int(event.event_ts),
        "payload": {
            "org_id": event.org_id,
            "value": str(event.cost_nanodollars),
            "currency": event.currency,
            "billing_source": event.billing_source,
            "provider": event.provider,
            "model": event.model,
            "input_tokens": str(event.input_tokens),
            "output_tokens": str(event.output_tokens),
            "cached_tokens": str(event.cached_tokens),
        },
    }


def format_orb_event(event: BillingEventRecord) -> dict[str, Any]:
    """Format a BillingEventRecord for Orb usage event ingestion."""
    return {
        "idempotency_key": event.idempotency_key,
        "external_customer_id": event.org_id,
        "event_name": event.event_name,
        "timestamp": _format_utc_iso(event.event_ts),
        "properties": {
            "cost_nanodollars": event.cost_nanodollars,
            "currency": event.currency,
            "billing_source": event.billing_source,
            "provider": event.provider,
            "model": event.model,
            "input_tokens": event.input_tokens,
            "output_tokens": event.output_tokens,
            "cached_tokens": event.cached_tokens,
        },
    }


def format_lago_event(event: BillingEventRecord) -> dict[str, Any]:
    """Format a BillingEventRecord for Lago with immutable (transaction_id, timestamp)."""
    return {
        "event": {
            "transaction_id": event.idempotency_key,
            "external_subscription_id": event.org_id,
            "code": event.event_name,
            "timestamp": int(event.event_ts),
            "properties": {
                "cost_nanodollars": event.cost_nanodollars,
                "currency": event.currency,
                "billing_source": event.billing_source,
                "provider": event.provider,
                "model": event.model,
                "input_tokens": event.input_tokens,
                "output_tokens": event.output_tokens,
                "cached_tokens": event.cached_tokens,
            },
        }
    }


def format_event_for_sink(sink_name: str, event: BillingEventRecord) -> dict[str, Any]:
    """Dispatch event formatting by sink_name while preserving immutable event_ts."""
    if sink_name == "stripe_meters":
        return format_stripe_meter_event(event)
    if sink_name == "orb":
        return format_orb_event(event)
    if sink_name == "lago":
        return format_lago_event(event)
    return {
        "event_id": event.event_id,
        "org_id": event.org_id,
        "idempotency_key": event.idempotency_key,
        "event_name": event.event_name,
        "event_ts": float(event.event_ts),
        "cost_nanodollars": event.cost_nanodollars,
        "currency": event.currency,
        "billing_source": event.billing_source,
        "provider": event.provider,
        "model": event.model,
        "input_tokens": event.input_tokens,
        "output_tokens": event.output_tokens,
        "cached_tokens": event.cached_tokens,
        "metadata": dict(event.metadata),
    }


@runtime_checkable
class BillingOutboxStore(Protocol):
    """Persistence protocol for leasing and transitioning billing_outbox rows."""

    async def claim_due(
        self,
        *,
        worker_id: str,
        limit: int,
        lease_seconds: float,
        now_ts: float,
    ) -> list[OutboxEntry]:
        """Claim due outbox entries and return leased records."""
        ...

    async def record_transition(
        self,
        outbox_id: str,
        *,
        state: OutboxState,
        attempt_count: int,
        next_attempt_at: float,
        last_error: str = "",
        acked_at: float | None = None,
    ) -> None:
        """Persist a state transition for outbox_id."""
        ...


SinkDeliverFn = Callable[[OutboxEntry, dict[str, Any]], Awaitable[DeliveryOutcome]]


class BillingOutboxRelay:
    """Async outbox relay worker seam enforcing immutable timestamps and sink retry ceilings."""

    def __init__(
        self,
        *,
        store: BillingOutboxStore,
        sinks: Mapping[str, SinkDeliverFn],
        policies: Mapping[str, SinkRetryPolicy] | None = None,
        worker_id: str = "outbox-relay-1",
        batch_size: int = 50,
        lease_seconds: float = 30.0,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if batch_size < 1:
            raise ValueError("batch_size must be >= 1.")
        if lease_seconds <= 0.0 or not math.isfinite(lease_seconds):
            raise ValueError("lease_seconds must be finite and > 0.")
        self._store = store
        self._sinks = dict(sinks)
        self._policies: dict[str, SinkRetryPolicy] = dict(DEFAULT_SINK_POLICIES)
        if policies is not None:
            self._policies.update(policies)
        self._worker_id = worker_id
        self._batch_size = batch_size
        self._lease_seconds = lease_seconds
        self._clock = clock

    def _policy_for(self, sink_name: str) -> SinkRetryPolicy:
        return self._policies.get(sink_name, INTERNAL_LEDGER_POLICY)

    async def run_once(self) -> dict[str, int]:
        """Claim one batch of due outbox entries, deliver to sinks, and persist transitions."""
        now_ts = float(self._clock())
        entries = await self._store.claim_due(
            worker_id=self._worker_id,
            limit=self._batch_size,
            lease_seconds=self._lease_seconds,
            now_ts=now_ts,
        )
        stats: dict[str, int] = {
            "claimed": len(entries),
            "acked": 0,
            "retry_wait": 0,
            "dead_letter": 0,
            "expired": 0,
        }

        for entry in entries:
            policy = self._policy_for(entry.sink_name)
            pre_state = entry.state if entry.state in ("PENDING", "RETRY_WAIT") else "PENDING"
            prior_attempts = max(0, entry.attempt_count - 1) if entry.state == "LEASED" else entry.attempt_count
            gate_state, gate_next_at = next_outbox_state(
                pre_state,
                outcome="claim",
                attempt_count=prior_attempts,
                event_ts=entry.event.event_ts,
                now_ts=now_ts,
                policy=policy,
                idempotency_key=entry.event.idempotency_key,
            )
            if gate_state != "LEASED":
                reason = "idempotency key or safety ceiling exceeded before delivery"
                await self._store.record_transition(
                    entry.outbox_id,
                    state=gate_state,
                    attempt_count=entry.attempt_count,
                    next_attempt_at=gate_next_at,
                    last_error=reason,
                )
                if gate_state == "EXPIRED_WINDOW":
                    stats["expired"] += 1
                else:
                    stats["dead_letter"] += 1
                continue

            sink_fn = self._sinks.get(entry.sink_name)
            if sink_fn is None:
                await self._store.record_transition(
                    entry.outbox_id,
                    state="DEAD_LETTER_MANUAL_REVIEW",
                    attempt_count=entry.attempt_count,
                    next_attempt_at=now_ts,
                    last_error=f"unregistered sink: {entry.sink_name}",
                )
                stats["dead_letter"] += 1
                continue

            try:
                payload = format_event_for_sink(entry.sink_name, entry.event)
            except ValueError as exc:
                await self._store.record_transition(
                    entry.outbox_id,
                    state="DEAD_LETTER_MANUAL_REVIEW",
                    attempt_count=entry.attempt_count,
                    next_attempt_at=now_ts,
                    last_error=str(exc),
                )
                stats["dead_letter"] += 1
                continue

            next_attempt_count = entry.attempt_count if entry.state == "LEASED" else entry.attempt_count + 1
            last_error = ""
            try:
                delivery_outcome = await sink_fn(entry, payload)
            except Exception as exc:
                delivery_outcome = "retryable_error"
                last_error = str(exc)

            done_ts = float(self._clock())
            next_state, next_at = next_outbox_state(
                "LEASED",
                outcome=delivery_outcome,
                attempt_count=next_attempt_count,
                event_ts=entry.event.event_ts,
                now_ts=done_ts,
                policy=policy,
                idempotency_key=entry.event.idempotency_key,
            )
            await self._store.record_transition(
                entry.outbox_id,
                state=next_state,
                attempt_count=next_attempt_count,
                next_attempt_at=next_at,
                last_error=last_error,
                acked_at=done_ts if next_state == "DELIVERED_ACKED" else None,
            )
            if next_state == "DELIVERED_ACKED":
                stats["acked"] += 1
            elif next_state == "RETRY_WAIT":
                stats["retry_wait"] += 1
            elif next_state == "EXPIRED_WINDOW":
                stats["expired"] += 1
            else:
                stats["dead_letter"] += 1

        return stats


__all__ = [
    "BILLING_SOURCES",
    "BillingEventRecord",
    "BillingOutboxRelay",
    "BillingOutboxStore",
    "BillingSource",
    "DEFAULT_SINK_POLICIES",
    "DeliveryOutcome",
    "INTERNAL_LEDGER_POLICY",
    "LAGO_POLICY",
    "ORB_POLICY",
    "OUTBOX_STATES",
    "OutboxEntry",
    "OutboxState",
    "STRIPE_METERS_POLICY",
    "SinkDeliverFn",
    "SinkRetryPolicy",
    "TERMINAL_OUTBOX_STATES",
    "TransitionEvent",
    "format_event_for_sink",
    "format_lago_event",
    "format_orb_event",
    "format_stripe_meter_event",
    "next_outbox_state",
]
