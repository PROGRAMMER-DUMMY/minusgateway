"""SSRF-validated outbound budget threshold webhook dispatcher with HMAC-SHA256 signing."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import math
import time
from collections import OrderedDict
from collections.abc import Iterable
from typing import Any

import httpx

from minusgateway.security import build_hardened_async_client, scrub_secrets, validate_provider_url

logger = logging.getLogger(__name__)

DEFAULT_BUDGET_THRESHOLDS: tuple[float, ...] = (0.80, 0.95, 1.00)
SIGNATURE_HEADER_NAME = "X-MinusGateway-Signature"
TIMESTAMP_HEADER_NAME = "X-MinusGateway-Timestamp"
EVENT_HEADER_NAME = "X-MinusGateway-Event"
BUDGET_THRESHOLD_EVENT = "budget.threshold_exceeded"
_MAX_ERROR_BODY_CHARS = 512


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


def compute_webhook_signature(secret: str, timestamp: str, body: bytes) -> str:
    """Compute an HMAC-SHA256 webhook signature header in 't=<ts>,v1=<hex>' format."""
    if not isinstance(secret, str) or not secret:
        raise ValueError("secret must be a non-empty string.")
    if not isinstance(body, (bytes, bytearray)):
        raise TypeError("body must be bytes.")
    ts = str(timestamp).strip()
    if not ts or "," in ts or "=" in ts or any(ord(ch) < 32 or ord(ch) == 127 for ch in ts):
        raise ValueError("timestamp must be a valid single token without ',' or '='.")
    digest = _hmac_sha256_hex(secret, ts, bytes(body))
    return f"t={ts},v1={digest}"


def verify_webhook_signature(
    secret: str,
    header: str,
    body: bytes,
    *,
    max_skew_seconds: int = 300,
    now_ts: float | None = None,
) -> bool:
    """Verify a 't=<ts>,v1=<hex>' HMAC-SHA256 signature header using hmac.compare_digest."""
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

    if len(timestamps) != 1 or not v1_signatures:
        return False

    ts_raw = timestamps[0]
    try:
        ts_val = float(ts_raw)
    except ValueError:
        return False
    if not math.isfinite(ts_val):
        return False

    current_ts = time.time() if now_ts is None else float(now_ts)
    if not math.isfinite(current_ts) or abs(current_ts - ts_val) > max_skew_seconds:
        return False

    expected_hex = _hmac_sha256_hex(secret, ts_raw, bytes(body))
    matched = False
    for candidate in v1_signatures:
        if hmac.compare_digest(candidate, expected_hex):
            matched = True
    return matched


class BudgetWebhookDispatcher:
    """Dispatches SSRF-validated, HMAC-signed budget threshold alerts with LRU cooldown dedup."""

    def __init__(
        self,
        webhook_url: str,
        *,
        signing_secret: str = "",
        thresholds: Iterable[float] = DEFAULT_BUDGET_THRESHOLDS,
        cooldown_seconds: float = 3600.0,
        allow_local: bool = False,
        allowed_cidrs: tuple[str, ...] = (),
        transport: httpx.AsyncBaseTransport | None = None,
        known_secrets: Iterable[str] = (),
        timeout_seconds: float = 5.0,
        max_dedup_entries: int = 4096,
    ) -> None:
        raw_url = (webhook_url or "").strip()
        if raw_url:
            validated_url = validate_provider_url(
                raw_url,
                allow_local=allow_local,
                allowed_cidrs=allowed_cidrs,
            )
        else:
            validated_url = ""

        if not math.isfinite(cooldown_seconds) or cooldown_seconds < 0.0:
            raise ValueError("cooldown_seconds must be a non-negative finite number.")
        if not math.isfinite(timeout_seconds) or timeout_seconds <= 0.0:
            raise ValueError("timeout_seconds must be a positive finite number.")
        if isinstance(max_dedup_entries, bool) or int(max_dedup_entries) < 1:
            raise ValueError("max_dedup_entries must be an integer >= 1.")

        self._webhook_url = validated_url
        self._signing_secret = signing_secret or ""
        self._thresholds = _normalize_thresholds(thresholds)
        self._cooldown_seconds = float(cooldown_seconds)
        self._allow_local = allow_local
        self._allowed_cidrs = tuple(allowed_cidrs)
        self._transport = transport
        self._timeout_seconds = float(timeout_seconds)
        self._max_dedup_entries = int(max_dedup_entries)

        secrets_list = [s for s in known_secrets if s]
        if self._signing_secret:
            secrets_list.append(self._signing_secret)
        self._known_secrets = tuple(secrets_list)

        self._client: httpx.AsyncClient | None = None
        self._last_sent: OrderedDict[tuple[str, float], float] = OrderedDict()
        self._inflight: set[tuple[str, float]] = set()
        self._last_error: str = ""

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

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = build_hardened_async_client(
                timeout=httpx.Timeout(self._timeout_seconds),
                allow_local=self._allow_local,
                allowed_cidrs=self._allowed_cidrs,
                transport=self._transport,
            )
        return self._client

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
        return scrub_secrets(text, known_secrets=self._known_secrets)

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
                payload: dict[str, Any] = {
                    "event": BUDGET_THRESHOLD_EVENT,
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
                headers: dict[str, str] = {
                    "Content-Type": "application/json",
                    EVENT_HEADER_NAME: BUDGET_THRESHOLD_EVENT,
                    TIMESTAMP_HEADER_NAME: ts_str,
                }
                if self._signing_secret:
                    headers[SIGNATURE_HEADER_NAME] = compute_webhook_signature(
                        self._signing_secret,
                        ts_str,
                        body,
                    )

                client = self._get_client()
                response = await client.post(self._webhook_url, content=body, headers=headers)
                if 200 <= response.status_code < 300:
                    self._record_sent(dedup_key, current_ts)
                    fired.append(threshold)
                else:
                    snippet = response.text[:_MAX_ERROR_BODY_CHARS]
                    safe_err = self._scrub(f"HTTP {response.status_code}: {snippet}")
                    self._last_error = safe_err
                    logger.warning("Budget webhook delivery failed: %s", safe_err)
            except Exception as exc:
                safe_err = self._scrub(f"{type(exc).__name__}: {exc}")
                self._last_error = safe_err
                logger.warning("Budget webhook delivery error: %s", safe_err)
            finally:
                self._inflight.discard(dedup_key)

        return fired

    async def aclose(self) -> None:
        """Close the underlying hardened async HTTP client if initialized."""
        if self._client is not None:
            client = self._client
            self._client = None
            await client.aclose()
