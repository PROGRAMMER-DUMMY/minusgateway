"""SSRF-validated outbound budget threshold webhook dispatcher with HMAC-SHA256 signing.

Receivers verifying webhook deliveries should enforce replay deduplication on the
X-MinusGateway-Event-ID header (and matching payload event_id field) using a cache
TTL of at least 600s (>= 2 * max_skew_seconds when max_skew_seconds=300).
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import math
import random
import re
import time
import uuid
from collections import OrderedDict, deque
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

import httpx

from minusgateway.security import build_hardened_async_client, scrub_secrets, validate_provider_url

logger = logging.getLogger(__name__)

DEFAULT_BUDGET_THRESHOLDS: tuple[float, ...] = (0.80, 0.95, 1.00)
SIGNATURE_HEADER_NAME = "X-MinusGateway-Signature"
TIMESTAMP_HEADER_NAME = "X-MinusGateway-Timestamp"
EVENT_HEADER_NAME = "X-MinusGateway-Event"
EVENT_ID_HEADER_NAME = "X-MinusGateway-Event-ID"
BUDGET_THRESHOLD_EVENT = "budget.threshold_exceeded"
MAX_TIMEOUT_SECONDS = 15.0
DEFAULT_MAX_CONCURRENT_DELIVERIES = 4
_POOL_MAX_CONNECTIONS = 16
_POOL_MAX_KEEPALIVE = 8
_MAX_ERROR_BODY_CHARS = 512
_MIN_REQUIRED_SECRET_LEN = 16
_SHORT_SECRET_THRESHOLD = 8
_MAX_BACKOFF_EXPONENT = 60
_INT_TIMESTAMP_RE = re.compile(r"\A[0-9]+\Z")


def _normalize_thresholds(thresholds: Iterable[float]) -> tuple[float, ...]:
    cleaned: set[float] = set()
    for raw in thresholds:
        value = float(raw)
        if not math.isfinite(value) or value <= 0.0:
            raise ValueError(f"Webhook threshold must be a positive finite number, got {raw!r}.")
        cleaned.add(value)
    return tuple(sorted(cleaned))


def _hmac_sha256_hex(secret: str, timestamp: str, body: bytes) -> str:
    signed_payload = f"{timestamp}.".encode("utf-8") + body
    return hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()


def _hmac_sha256_hex_v2(secret: str, event_id: str, timestamp: str, body: bytes) -> str:
    signed_payload = f"{event_id}.{timestamp}.".encode("utf-8") + body
    return hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()


def _validate_header_token(name: str, value: str, *, forbid_dot: bool = False) -> str:
    token = str(value).strip()
    if not token or "," in token or "=" in token or any(ord(ch) < 32 or ord(ch) == 127 for ch in token):
        raise ValueError(f"{name} must be a valid single token without ',' or '='.")
    if forbid_dot and "." in token:
        raise ValueError(f"{name} must not contain '.'.")
    return token


def compute_webhook_signature(
    secret: str,
    timestamp: str,
    body: bytes,
    *,
    event_id: str = "",
    secondary_secret: str = "",
) -> str:
    """Compute an HMAC-SHA256 signature header with v1 and optional event-bound v2 digests."""
    if not isinstance(secret, str) or not secret:
        raise ValueError("secret must be a non-empty string.")
    if not isinstance(body, (bytes, bytearray)):
        raise TypeError("body must be bytes.")
    ts = _validate_header_token("timestamp", timestamp)
    body_bytes = bytes(body)
    parts = [f"t={ts}", f"v1={_hmac_sha256_hex(secret, ts, body_bytes)}"]
    if secondary_secret:
        parts.append(f"v1={_hmac_sha256_hex(secondary_secret, ts, body_bytes)}")
    if event_id:
        eid = _validate_header_token("event_id", event_id, forbid_dot=True)
        parts.append(f"v2={_hmac_sha256_hex_v2(secret, eid, ts, body_bytes)}")
        if secondary_secret:
            parts.append(f"v2={_hmac_sha256_hex_v2(secondary_secret, eid, ts, body_bytes)}")
    return ",".join(parts)


def verify_webhook_signature(
    secret: str,
    header: str,
    body: bytes,
    *,
    event_id: str = "",
    max_skew_seconds: int = 300,
    now_ts: float | None = None,
) -> bool:
    """Verify an HMAC-SHA256 signature header using strict integer timestamps and compare_digest.

    When event_id is supplied, requires a matching event-bound v2=<hex> digest.
    Receivers should deduplicate seen event_id values for at least 600s when max_skew_seconds=300.
    """
    if not isinstance(secret, str) or not secret:
        return False
    if not isinstance(header, str) or not header.strip():
        return False
    if not isinstance(body, (bytes, bytearray)):
        return False
    if isinstance(max_skew_seconds, bool) or max_skew_seconds < 0:
        return False

    timestamps: list[str] = []
    v1_signatures: list[str] = []
    v2_signatures: list[str] = []
    for part in header.split(","):
        segment = part.strip()
        if not segment or "=" not in segment:
            return False
        key, value = segment.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not key or not value:
            return False
        if key == "t":
            timestamps.append(value)
        elif key == "v1":
            v1_signatures.append(value.lower())
        elif key == "v2":
            v2_signatures.append(value.lower())

    if len(timestamps) != 1:
        return False

    ts_raw = timestamps[0]
    if _INT_TIMESTAMP_RE.fullmatch(ts_raw) is None:
        return False
    ts_val = int(ts_raw)

    current_ts = time.time() if now_ts is None else float(now_ts)
    if not math.isfinite(current_ts) or abs(current_ts - float(ts_val)) > max_skew_seconds:
        return False

    body_bytes = bytes(body)
    if event_id:
        if not v2_signatures:
            return False
        expected_v2 = _hmac_sha256_hex_v2(secret, event_id, ts_raw, body_bytes)
        matched = False
        for candidate in v2_signatures:
            if hmac.compare_digest(candidate, expected_v2):
                matched = True
        return matched

    if not v1_signatures:
        return False
    expected_v1 = _hmac_sha256_hex(secret, ts_raw, body_bytes)
    matched = False
    for candidate in v1_signatures:
        if hmac.compare_digest(candidate, expected_v1):
            matched = True
    return matched


@dataclass(slots=True)
class _EndpointCircuitState:
    state: str = "closed"
    consecutive_failures: int = 0
    opened_at: float = 0.0
    half_open_inflight: bool = False


@dataclass(frozen=True, slots=True)
class _WebhookDeliveryItem:
    event_id: str
    dedup_key: tuple[str, float]
    current_ts: float
    ts_str: str
    body: bytes
    threshold: float


def _is_retryable_status(status_code: int) -> bool:
    return status_code in (408, 429) or status_code >= 500


class BudgetWebhookDispatcher:
    """Dispatches SSRF-validated, HMAC-signed budget threshold alerts with bounded retry and CB."""

    def __init__(
        self,
        webhook_url: str,
        *,
        signing_secret: str = "",
        secondary_signing_secret: str = "",
        require_signing_secret: bool = False,
        thresholds: Iterable[float] = DEFAULT_BUDGET_THRESHOLDS,
        cooldown_seconds: float = 3600.0,
        allow_local: bool = False,
        allowed_cidrs: tuple[str, ...] = (),
        gateway_port: int | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        known_secrets: Iterable[str] = (),
        timeout_seconds: float = 5.0,
        max_dedup_entries: int = 4096,
        max_concurrent_deliveries: int = DEFAULT_MAX_CONCURRENT_DELIVERIES,
        cb_failure_threshold: int = 5,
        cb_recovery_seconds: float = 30.0,
        max_queue_size: int = 256,
        max_retries: int = 3,
        retry_base_seconds: float = 0.5,
        retry_cap_seconds: float = 30.0,
        max_dlq_entries: int = 100,
    ) -> None:
        raw_url = (webhook_url or "").strip()
        if raw_url:
            validated_url = validate_provider_url(
                raw_url,
                allow_local=allow_local,
                gateway_port=gateway_port,
                allowed_cidrs=allowed_cidrs,
            )
        else:
            validated_url = ""

        clean_secret = signing_secret or ""
        clean_secondary = secondary_signing_secret or ""
        if validated_url and require_signing_secret:
            if len(clean_secret) < _MIN_REQUIRED_SECRET_LEN:
                raise ValueError(
                    f"signing_secret must be at least {_MIN_REQUIRED_SECRET_LEN} characters "
                    "when require_signing_secret is True."
                )
            if clean_secondary and len(clean_secondary) < _MIN_REQUIRED_SECRET_LEN:
                raise ValueError(
                    f"secondary_signing_secret must be at least {_MIN_REQUIRED_SECRET_LEN} characters "
                    "when provided with require_signing_secret=True."
                )

        if not math.isfinite(cooldown_seconds) or cooldown_seconds < 0.0:
            raise ValueError("cooldown_seconds must be a non-negative finite number.")
        if (
            not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0.0
            or timeout_seconds > MAX_TIMEOUT_SECONDS
        ):
            raise ValueError(
                f"timeout_seconds must be a positive finite number <= {MAX_TIMEOUT_SECONDS}."
            )
        if isinstance(max_dedup_entries, bool) or int(max_dedup_entries) < 1:
            raise ValueError("max_dedup_entries must be an integer >= 1.")
        if isinstance(max_concurrent_deliveries, bool) or int(max_concurrent_deliveries) < 1:
            raise ValueError("max_concurrent_deliveries must be an integer >= 1.")
        if isinstance(cb_failure_threshold, bool) or int(cb_failure_threshold) < 1:
            raise ValueError("cb_failure_threshold must be an integer >= 1.")
        if not math.isfinite(cb_recovery_seconds) or cb_recovery_seconds < 0.0:
            raise ValueError("cb_recovery_seconds must be a non-negative finite number.")
        if isinstance(max_queue_size, bool) or int(max_queue_size) < 1:
            raise ValueError("max_queue_size must be an integer >= 1.")
        if isinstance(max_retries, bool) or int(max_retries) < 0:
            raise ValueError("max_retries must be an integer >= 0.")
        if not math.isfinite(retry_base_seconds) or retry_base_seconds < 0.0:
            raise ValueError("retry_base_seconds must be a non-negative finite number.")
        if not math.isfinite(retry_cap_seconds) or retry_cap_seconds < retry_base_seconds:
            raise ValueError("retry_cap_seconds must be a finite number >= retry_base_seconds.")
        if isinstance(max_dlq_entries, bool) or int(max_dlq_entries) < 1:
            raise ValueError("max_dlq_entries must be an integer >= 1.")

        self._webhook_url = validated_url
        self._signing_secret = clean_secret
        self._secondary_signing_secret = clean_secondary
        self._require_signing_secret = bool(require_signing_secret)
        self._thresholds = _normalize_thresholds(thresholds)
        self._cooldown_seconds = float(cooldown_seconds)
        self._allow_local = allow_local
        self._allowed_cidrs = tuple(allowed_cidrs)
        self._gateway_port = gateway_port
        self._transport = transport
        self._timeout_seconds = float(timeout_seconds)
        self._max_dedup_entries = int(max_dedup_entries)
        self._max_concurrent_deliveries = int(max_concurrent_deliveries)
        self._cb_failure_threshold = int(cb_failure_threshold)
        self._cb_recovery_seconds = float(cb_recovery_seconds)
        self._max_queue_size = int(max_queue_size)
        self._max_retries = int(max_retries)
        self._retry_base_seconds = float(retry_base_seconds)
        self._retry_cap_seconds = float(retry_cap_seconds)
        self._max_dlq_entries = int(max_dlq_entries)

        secrets_list = [s for s in known_secrets if s]
        if self._signing_secret:
            secrets_list.append(self._signing_secret)
        if self._secondary_signing_secret:
            secrets_list.append(self._secondary_signing_secret)
        self._known_secrets = tuple(secrets_list)
        self._short_secrets = tuple(
            sorted(
                {s for s in secrets_list if 0 < len(s) < _SHORT_SECRET_THRESHOLD},
                key=len,
                reverse=True,
            )
        )

        self._client: httpx.AsyncClient | None = None
        self._last_sent: OrderedDict[tuple[str, float], float] = OrderedDict()
        self._inflight: set[tuple[str, float]] = set()
        self._last_error: str = ""
        self._endpoint_semaphores: dict[str, asyncio.Semaphore] = {}
        self._circuit_breakers: dict[str, _EndpointCircuitState] = {}
        self._queue: asyncio.Queue[_WebhookDeliveryItem] | None = None
        self._worker_task: asyncio.Task[None] | None = None
        self._dlq: deque[dict[str, Any]] = deque(maxlen=self._max_dlq_entries)
        self._dlq_count: int = 0
        self._dropped_count: int = 0

    @property
    def webhook_url(self) -> str:
        """Validated webhook URL, or empty string when disabled."""
        return self._webhook_url

    @property
    def thresholds(self) -> tuple[float, ...]:
        """Sorted budget ratio thresholds monitored by this dispatcher."""
        return self._thresholds

    @property
    def last_error(self) -> str:
        """Most recent secret-scrubbed delivery error message, if any."""
        return self._last_error

    @property
    def circuit_state(self) -> str:
        """Current circuit breaker state for the configured webhook URL."""
        cb = self._circuit_breakers.get(self._webhook_url)
        return cb.state if cb is not None else "closed"

    @property
    def dlq_count(self) -> int:
        """Cumulative count of webhook delivery items moved to the DLQ."""
        return self._dlq_count

    @property
    def dropped_count(self) -> int:
        """Cumulative count of enqueued items rejected because the bounded queue was full."""
        return self._dropped_count

    @property
    def dlq(self) -> list[dict[str, Any]]:
        """Shallow copy of metadata entries currently held in the bounded DLQ."""
        return list(self._dlq)

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = build_hardened_async_client(
                timeout=httpx.Timeout(self._timeout_seconds),
                allow_local=self._allow_local,
                allowed_cidrs=self._allowed_cidrs,
                gateway_port=self._gateway_port,
                max_connections=_POOL_MAX_CONNECTIONS,
                max_keepalive_connections=_POOL_MAX_KEEPALIVE,
                transport=self._transport,
            )
        return self._client

    def _get_semaphore(self, endpoint: str) -> asyncio.Semaphore:
        sem = self._endpoint_semaphores.get(endpoint)
        if sem is None:
            sem = asyncio.Semaphore(self._max_concurrent_deliveries)
            self._endpoint_semaphores[endpoint] = sem
        return sem

    def _get_circuit(self, endpoint: str) -> _EndpointCircuitState:
        cb = self._circuit_breakers.get(endpoint)
        if cb is None:
            cb = _EndpointCircuitState()
            self._circuit_breakers[endpoint] = cb
        return cb

    def _get_queue(self) -> asyncio.Queue[_WebhookDeliveryItem]:
        if self._queue is None:
            self._queue = asyncio.Queue(maxsize=self._max_queue_size)
        return self._queue

    def _cb_allow_request(self, endpoint: str) -> tuple[bool, bool]:
        """Check circuit breaker admission, returning (allowed, is_half_open_probe)."""
        cb = self._get_circuit(endpoint)
        now_mono = time.monotonic()
        if cb.state == "closed":
            return True, False
        if cb.state == "open":
            if (now_mono - cb.opened_at) >= self._cb_recovery_seconds:
                cb.state = "half_open"
                cb.half_open_inflight = True
                return True, True
            return False, False
        if cb.half_open_inflight:
            return False, False
        cb.half_open_inflight = True
        return True, True

    def _cb_record_success(self, endpoint: str) -> None:
        cb = self._get_circuit(endpoint)
        cb.state = "closed"
        cb.consecutive_failures = 0
        cb.half_open_inflight = False

    def _cb_record_failure(self, endpoint: str, *, is_probe: bool) -> None:
        cb = self._get_circuit(endpoint)
        now_mono = time.monotonic()
        if is_probe or cb.state == "half_open":
            cb.state = "open"
            cb.opened_at = now_mono
            cb.half_open_inflight = False
            return
        cb.consecutive_failures += 1
        if cb.consecutive_failures >= self._cb_failure_threshold:
            cb.state = "open"
            cb.opened_at = now_mono
            cb.half_open_inflight = False

    def _is_in_cooldown(self, key: tuple[str, float], current_ts: float) -> bool:
        prev_ts = self._last_sent.get(key)
        if prev_ts is None:
            return False
        self._last_sent.move_to_end(key)
        return (current_ts - prev_ts) < self._cooldown_seconds

    def _record_sent(self, key: tuple[str, float], current_ts: float) -> None:
        self._last_sent[key] = current_ts
        self._last_sent.move_to_end(key)
        while len(self._last_sent) > self._max_dedup_entries:
            self._last_sent.popitem(last=False)

    def _scrub(self, text: str) -> str:
        out = scrub_secrets(text, known_secrets=self._known_secrets)
        for secret in self._short_secrets:
            if secret in out:
                out = out.replace(secret, "[REDACTED:CONFIG_KEY]")
        return out

    def _push_dlq(self, item: _WebhookDeliveryItem, reason: str) -> None:
        self._dlq_count += 1
        self._dlq.append(
            {
                "event_id": item.event_id,
                "threshold": item.threshold,
                "reason": self._scrub(reason),
                "timestamp": int(item.current_ts),
            }
        )

    def _build_item(
        self,
        *,
        safe_token_id: str,
        clean_token_id: str,
        threshold: float,
        used: float,
        limit: float,
        ratio: float,
        safe_unit: str,
        current_ts: float,
        ts_str: str,
    ) -> _WebhookDeliveryItem:
        event_id = uuid.uuid4().hex
        payload: dict[str, Any] = {
            "event": BUDGET_THRESHOLD_EVENT,
            "event_id": event_id,
            "token_id": safe_token_id,
            "threshold": threshold,
            "threshold_percent": round(threshold * 100.0, 2),
            "used": round(float(used), 8),
            "limit": round(float(limit), 8),
            "ratio": round(ratio, 6),
            "unit": safe_unit,
            "timestamp": int(current_ts),
        }
        body = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
        return _WebhookDeliveryItem(
            event_id=event_id,
            dedup_key=(clean_token_id, threshold),
            current_ts=current_ts,
            ts_str=ts_str,
            body=body,
            threshold=threshold,
        )

    def _build_headers(self, item: _WebhookDeliveryItem) -> dict[str, str]:
        headers: dict[str, str] = {
            "Content-Type": "application/json",
            EVENT_HEADER_NAME: BUDGET_THRESHOLD_EVENT,
            EVENT_ID_HEADER_NAME: item.event_id,
            TIMESTAMP_HEADER_NAME: item.ts_str,
        }
        if self._signing_secret:
            headers[SIGNATURE_HEADER_NAME] = compute_webhook_signature(
                self._signing_secret,
                item.ts_str,
                item.body,
                event_id=item.event_id,
                secondary_secret=self._secondary_signing_secret,
            )
        return headers

    async def _deliver_once(self, item: _WebhookDeliveryItem) -> tuple[bool, bool, str]:
        """Attempt one delivery. Returns (delivered, retryable, error_message)."""
        allowed, is_probe = self._cb_allow_request(self._webhook_url)
        if not allowed:
            err = "Circuit breaker open for webhook endpoint."
            self._last_error = err
            return False, True, err

        headers = self._build_headers(item)
        semaphore = self._get_semaphore(self._webhook_url)
        try:
            async with semaphore:
                client = self._get_client()
                response = await client.post(self._webhook_url, content=item.body, headers=headers)
        except Exception as exc:
            self._cb_record_failure(self._webhook_url, is_probe=is_probe)
            safe_err = self._scrub(f"{type(exc).__name__}: {exc}")
            self._last_error = safe_err
            logger.warning("Budget webhook delivery error: %s", safe_err)
            return False, True, safe_err

        if 200 <= response.status_code < 300:
            self._cb_record_success(self._webhook_url)
            self._record_sent(item.dedup_key, item.current_ts)
            return True, False, ""

        snippet = response.text[:_MAX_ERROR_BODY_CHARS]
        safe_err = self._scrub(f"HTTP {response.status_code}: {snippet}")
        self._last_error = safe_err
        retryable = _is_retryable_status(response.status_code)
        if retryable:
            self._cb_record_failure(self._webhook_url, is_probe=is_probe)
        elif is_probe:
            self._cb_record_success(self._webhook_url)
        logger.warning("Budget webhook delivery failed: %s", safe_err)
        return False, retryable, safe_err

    async def _drain_loop(self) -> None:
        queue = self._get_queue()
        while True:
            item = await queue.get()
            try:
                delivered = False
                last_err = ""
                for attempt in range(self._max_retries + 1):
                    delivered, retryable, last_err = await self._deliver_once(item)
                    if delivered or not retryable:
                        break
                    if attempt < self._max_retries:
                        exp_cap = min(
                            self._retry_cap_seconds,
                            self._retry_base_seconds * (2.0 ** min(attempt, _MAX_BACKOFF_EXPONENT)),
                        )
                        await asyncio.sleep(random.uniform(0.0, exp_cap))
                if not delivered:
                    self._push_dlq(item, last_err or "delivery_failed")
            finally:
                self._inflight.discard(item.dedup_key)
                queue.task_done()

    def start(self) -> None:
        """Start the background webhook queue drain task if not already running."""
        if not self._webhook_url:
            return
        if self._worker_task is not None and not self._worker_task.done():
            return
        self._get_queue()
        self._worker_task = asyncio.create_task(
            self._drain_loop(),
            name="minusgateway-webhook-dispatcher",
        )

    def enqueue_notify(
        self,
        token_id: str,
        *,
        used: float,
        limit: float,
        unit: str = "usd",
        now_ts: float | None = None,
    ) -> int:
        """Non-blockingly enqueue crossed budget threshold alerts onto the bounded queue."""
        if not self._webhook_url or not self._thresholds:
            return 0
        clean_token_id = token_id.strip() if isinstance(token_id, str) else ""
        if not clean_token_id:
            return 0
        if not math.isfinite(used) or not math.isfinite(limit) or limit <= 0.0 or used < 0.0:
            return 0

        current_ts = time.time() if now_ts is None else float(now_ts)
        if not math.isfinite(current_ts):
            return 0

        ratio = float(used) / float(limit)
        safe_token_id = self._scrub(clean_token_id)
        safe_unit = self._scrub(str(unit).strip() or "usd")
        ts_str = str(int(current_ts))
        queue = self._get_queue()
        enqueued = 0

        for threshold in self._thresholds:
            if ratio < threshold:
                continue
            dedup_key = (clean_token_id, threshold)
            if dedup_key in self._inflight or self._is_in_cooldown(dedup_key, current_ts):
                continue
            item = self._build_item(
                safe_token_id=safe_token_id,
                clean_token_id=clean_token_id,
                threshold=threshold,
                used=used,
                limit=limit,
                ratio=ratio,
                safe_unit=safe_unit,
                current_ts=current_ts,
                ts_str=ts_str,
            )
            try:
                queue.put_nowait(item)
            except asyncio.QueueFull:
                self._dropped_count += 1
                self._push_dlq(item, "queue_full")
                continue
            self._inflight.add(dedup_key)
            enqueued += 1

        return enqueued

    async def check_and_notify(
        self,
        token_id: str,
        *,
        used: float,
        limit: float,
        unit: str = "usd",
        now_ts: float | None = None,
    ) -> list[float]:
        """Send webhook alerts for crossed budget thresholds outside cooldown and return fired ones."""
        if not self._webhook_url or not self._thresholds:
            return []
        clean_token_id = token_id.strip() if isinstance(token_id, str) else ""
        if not clean_token_id:
            return []
        if not math.isfinite(used) or not math.isfinite(limit) or limit <= 0.0 or used < 0.0:
            return []

        current_ts = time.time() if now_ts is None else float(now_ts)
        if not math.isfinite(current_ts):
            return []

        ratio = float(used) / float(limit)
        safe_token_id = self._scrub(clean_token_id)
        safe_unit = self._scrub(str(unit).strip() or "usd")
        ts_str = str(int(current_ts))
        fired: list[float] = []

        for threshold in self._thresholds:
            if ratio < threshold:
                continue
            dedup_key = (clean_token_id, threshold)
            if dedup_key in self._inflight or self._is_in_cooldown(dedup_key, current_ts):
                continue

            self._inflight.add(dedup_key)
            try:
                item = self._build_item(
                    safe_token_id=safe_token_id,
                    clean_token_id=clean_token_id,
                    threshold=threshold,
                    used=used,
                    limit=limit,
                    ratio=ratio,
                    safe_unit=safe_unit,
                    current_ts=current_ts,
                    ts_str=ts_str,
                )
                delivered, _retryable, _err = await self._deliver_once(item)
                if delivered:
                    fired.append(threshold)
            finally:
                self._inflight.discard(dedup_key)

        return fired

    async def aclose(self) -> None:
        """Stop the background drain task and close the underlying hardened async HTTP client."""
        if self._worker_task is not None:
            task = self._worker_task
            self._worker_task = None
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
        if self._client is not None:
            client = self._client
            self._client = None
            await client.aclose()
