"""SQLite-backed sliding-window RPM/TPM and Pacific-Time RPD quota ledger."""

from __future__ import annotations

import asyncio
import datetime
import json
import sqlite3
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from minusgateway.models import AccountSlot, GatewayConfig, ModelQuotaSpec


def _pacific_date_str(now_ts: float | None = None) -> str:
    """Return current YYYY-MM-DD in America/Los_Angeles (Google AI Studio daily reset)."""
    dt = datetime.datetime.fromtimestamp(now_ts or time.time(), tz=datetime.timezone.utc)
    try:
        tz = ZoneInfo("America/Los_Angeles")
    except ZoneInfoNotFoundError:
        tz = datetime.timezone(datetime.timedelta(hours=-8))
    return dt.astimezone(tz).strftime("%Y-%m-%d")


def _seconds_until_pacific_midnight(now_ts: float | None = None) -> float:
    """Return seconds remaining until next midnight in America/Los_Angeles."""
    current = now_ts or time.time()
    dt_utc = datetime.datetime.fromtimestamp(current, tz=datetime.timezone.utc)
    try:
        tz = ZoneInfo("America/Los_Angeles")
    except ZoneInfoNotFoundError:
        tz = datetime.timezone(datetime.timedelta(hours=-8))
    dt_pt = dt_utc.astimezone(tz)
    next_midnight = (dt_pt + datetime.timedelta(days=1)).replace(
        hour=0, minute=0, second=5, microsecond=0
    )
    return max(60.0, next_midnight.timestamp() - current)


def estimate_request_tokens(payload: dict[str, Any]) -> int:
    """Estimate request prompt + requested completion tokens conservatively."""
    char_count = 0
    for msg in payload.get("messages", []) or []:
        if isinstance(msg, dict):
            content = msg.get("content")
            if isinstance(content, str):
                char_count += len(content)
            elif content is not None:
                char_count += len(json.dumps(content, ensure_ascii=False))
            if msg.get("tool_calls"):
                char_count += len(json.dumps(msg["tool_calls"], ensure_ascii=False))

    if "input" in payload and not payload.get("messages"):
        raw_input = payload["input"]
        if isinstance(raw_input, str):
            char_count += len(raw_input)
        elif raw_input is not None:
            char_count += len(json.dumps(raw_input, ensure_ascii=False))

    if payload.get("tools"):
        char_count += len(json.dumps(payload["tools"], ensure_ascii=False))

    prompt_est = max(1, (char_count // 4) + 16)
    requested_out = payload.get("max_completion_tokens") or payload.get("max_tokens") or 512
    try:
        out_est = max(0, min(int(requested_out), 8192))
    except (TypeError, ValueError):
        out_est = 512
    return prompt_est + out_est


@dataclass(slots=True)
class CandidateLease:
    """Active in-flight reservation for one (account, target_model) pair."""

    account: AccountSlot
    model: str
    spec: ModelQuotaSpec
    estimated_tokens: int


class QuotaLedger:
    """Tracks per-(quota_group, model) RPM, TPM, RPD, cooldowns, and in-flight leases."""

    def __init__(self, sqlite_path: str = "data/gateway_quotas.db") -> None:
        self._sqlite_path = sqlite_path
        if sqlite_path != ":memory:":
            Path(sqlite_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(sqlite_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = asyncio.Lock()
        self._window_events: dict[tuple[str, str], deque[tuple[float, int]]] = defaultdict(deque)
        self._in_flight_count: dict[tuple[str, str], int] = defaultdict(int)
        self._in_flight_tokens: dict[tuple[str, str], int] = defaultdict(int)
        self._last_used_at: dict[tuple[str, str], float] = {}
        self._init_db()

    def _init_db(self) -> None:
        with self._conn:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS daily_usage (
                    quota_group TEXT NOT NULL,
                    model TEXT NOT NULL,
                    pt_date TEXT NOT NULL,
                    requests INTEGER NOT NULL DEFAULT 0,
                    tokens INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (quota_group, model, pt_date)
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS cooldowns (
                    quota_group TEXT NOT NULL,
                    model TEXT NOT NULL,
                    cooldown_until REAL NOT NULL,
                    reason TEXT NOT NULL,
                    PRIMARY KEY (quota_group, model)
                )
                """
            )

    def close(self) -> None:
        self._conn.close()

    def _prune_window(self, bucket: tuple[str, str], now_ts: float) -> tuple[int, int]:
        events = self._window_events[bucket]
        cutoff = now_ts - 60.0
        while events and events[0][0] < cutoff:
            events.popleft()
        rpm_used = len(events)
        tpm_used = sum(tok for _, tok in events)
        return rpm_used, tpm_used

    def _get_daily_requests(self, quota_group: str, model: str, pt_date: str) -> int:
        row = self._conn.execute(
            "SELECT requests FROM daily_usage WHERE quota_group = ? AND model = ? AND pt_date = ?",
            (quota_group, model, pt_date),
        ).fetchone()
        return int(row["requests"]) if row else 0

    def _get_cooldown(self, quota_group: str, model: str, now_ts: float) -> tuple[float, str] | None:
        row = self._conn.execute(
            "SELECT cooldown_until, reason FROM cooldowns WHERE quota_group = ? AND model = ?",
            (quota_group, model),
        ).fetchone()
        if not row:
            return None
        until = float(row["cooldown_until"])
        if until <= now_ts:
            return None
        return until, str(row["reason"])

    def _is_eligible(
        self,
        *,
        account: AccountSlot,
        model: str,
        spec: ModelQuotaSpec,
        estimated_tokens: int,
        now_ts: float,
        pt_date: str,
    ) -> tuple[bool, tuple[float, ...]]:
        if not account.enabled:
            return False, ()
        if spec.rpm <= 0 or spec.rpd <= 0:
            return False, ()
        if self._get_cooldown(account.quota_group, model, now_ts) is not None:
            return False, ()

        bucket = (account.quota_group, model)
        rpm_used, tpm_used = self._prune_window(bucket, now_ts)
        in_flight = self._in_flight_count[bucket]
        in_flight_toks = self._in_flight_tokens[bucket]
        daily_used = self._get_daily_requests(account.quota_group, model, pt_date)

        if (daily_used + in_flight) >= spec.rpd:
            return False, ()
        if (rpm_used + in_flight) >= spec.rpm:
            return False, ()
        if (tpm_used + in_flight_toks) > 0 and (tpm_used + in_flight_toks + estimated_tokens) > spec.tpm:
            return False, ()

        rpm_ratio = (rpm_used + in_flight) / max(1, spec.rpm)
        rpd_ratio = (daily_used + in_flight) / max(1, spec.rpd)
        last_used = self._last_used_at.get(bucket, 0.0)
        score = (
            float(in_flight),
            round(rpm_ratio, 4),
            round(rpd_ratio, 4),
            float(account.priority),
            last_used,
        )
        return True, score

    async def acquire_next_lease(
        self,
        *,
        targets: list[tuple[str, str]],
        config: GatewayConfig,
        estimated_tokens: int,
        excluded_pairs: set[tuple[str, str]] | None = None,
    ) -> CandidateLease | None:
        """Select and reserve the highest-headroom eligible (account, target) pair."""
        excluded = excluded_pairs or set()
        async with self._lock:
            now_ts = time.time()
            pt_date = _pacific_date_str(now_ts)

            for provider, model in targets:
                spec = config.spec_for(provider, model)
                ranked: list[tuple[tuple[float, ...], AccountSlot]] = []
                for account in config.accounts:
                    if account.provider != provider:
                        continue
                    if (account.id, model) in excluded:
                        continue
                    ok, score = self._is_eligible(
                        account=account,
                        model=model,
                        spec=spec,
                        estimated_tokens=estimated_tokens,
                        now_ts=now_ts,
                        pt_date=pt_date,
                    )
                    if ok:
                        ranked.append((score, account))

                if ranked:
                    ranked.sort(key=lambda item: item[0])
                    _, best_account = ranked[0]
                    bucket = (best_account.quota_group, model)
                    self._in_flight_count[bucket] += 1
                    self._in_flight_tokens[bucket] += estimated_tokens
                    self._last_used_at[bucket] = now_ts
                    return CandidateLease(
                        account=best_account,
                        model=model,
                        spec=spec,
                        estimated_tokens=estimated_tokens,
                    )

            return None

    async def commit_success(self, lease: CandidateLease, actual_tokens: int | None = None) -> None:
        """Release in-flight lease and persist request + token consumption."""
        tokens = lease.estimated_tokens if actual_tokens is None or actual_tokens <= 0 else actual_tokens
        async with self._lock:
            now_ts = time.time()
            pt_date = _pacific_date_str(now_ts)
            bucket = (lease.account.quota_group, lease.model)
            self._release_inflight(bucket, lease.estimated_tokens)
            self._window_events[bucket].append((now_ts, tokens))
            with self._conn:
                self._conn.execute(
                    """
                    INSERT INTO daily_usage (quota_group, model, pt_date, requests, tokens)
                    VALUES (?, ?, ?, 1, ?)
                    ON CONFLICT(quota_group, model, pt_date)
                    DO UPDATE SET
                        requests = requests + 1,
                        tokens = tokens + excluded.tokens
                    """,
                    (lease.account.quota_group, lease.model, pt_date, tokens),
                )

    async def mark_failure(
        self,
        lease: CandidateLease,
        *,
        status_code: int,
        error_text: str = "",
        retry_after_seconds: float | None = None,
    ) -> float:
        """Release in-flight lease and place (quota_group, model) into cooldown."""
        async with self._lock:
            now_ts = time.time()
            bucket = (lease.account.quota_group, lease.model)
            self._release_inflight(bucket, lease.estimated_tokens)

            lower = error_text.lower()
            if status_code in (401, 403):
                duration = 3600.0
                reason = f"auth_{status_code}"
            elif status_code == 429:
                if "perday" in lower or "daily" in lower or "rpd" in lower or ("quota" in lower and "limit: 0" in lower):
                    duration = _seconds_until_pacific_midnight(now_ts)
                    reason = "rpd_or_zero_quota"
                elif retry_after_seconds is not None and retry_after_seconds > 0:
                    duration = min(max(retry_after_seconds, 5.0), _seconds_until_pacific_midnight(now_ts))
                    reason = "rate_limit_retry_after"
                else:
                    duration = 45.0
                    reason = "rate_limit_429"
            elif status_code >= 500 or status_code == 0:
                duration = 15.0
                reason = f"upstream_{status_code}"
            else:
                return 0.0

            until = now_ts + duration
            with self._conn:
                self._conn.execute(
                    """
                    INSERT INTO cooldowns (quota_group, model, cooldown_until, reason)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(quota_group, model)
                    DO UPDATE SET cooldown_until = excluded.cooldown_until, reason = excluded.reason
                    """,
                    (lease.account.quota_group, lease.model, until, reason),
                )
            return duration

    async def release_without_commit(self, lease: CandidateLease) -> None:
        """Release an in-flight lease when a non-cooldown client error occurs."""
        async with self._lock:
            bucket = (lease.account.quota_group, lease.model)
            self._release_inflight(bucket, lease.estimated_tokens)

    def _release_inflight(self, bucket: tuple[str, str], estimated_tokens: int) -> None:
        self._in_flight_count[bucket] = max(0, self._in_flight_count[bucket] - 1)
        self._in_flight_tokens[bucket] = max(0, self._in_flight_tokens[bucket] - estimated_tokens)

    def _active_tracked_models(self, config: GatewayConfig, pt_date: str) -> list[tuple[str, str]]:
        group_to_provider = {acc.quota_group: acc.provider for acc in config.accounts}
        pairs: set[tuple[str, str]] = set()

        for model_id in config.model_limits:
            pairs.add(("gemini", model_id))
        for acc in config.accounts:
            if acc.provider == "nvidia":
                pairs.add(("nvidia", "nvidia/nemotron-3.5-lightning-30b-a3b"))

        for row in self._conn.execute(
            "SELECT DISTINCT quota_group, model FROM daily_usage WHERE pt_date = ?", (pt_date,)
        ):
            provider = group_to_provider.get(str(row["quota_group"]))
            if provider:
                pairs.add((provider, str(row["model"])))

        for row in self._conn.execute("SELECT DISTINCT quota_group, model FROM cooldowns"):
            provider = group_to_provider.get(str(row["quota_group"]))
            if provider:
                pairs.add((provider, str(row["model"])))

        return sorted(pairs)

    async def snapshot(self, config: GatewayConfig) -> dict[str, Any]:
        """Return redacted per-account and pooled capacity metrics."""
        async with self._lock:
            now_ts = time.time()
            pt_date = _pacific_date_str(now_ts)
            tracked_models = self._active_tracked_models(config, pt_date)
            account_views: list[dict[str, Any]] = []
            pool_totals: dict[str, dict[str, int]] = {}

            for acc in config.accounts:
                model_views: dict[str, Any] = {}
                for provider, model in tracked_models:
                    if provider != acc.provider:
                        continue
                    spec = config.spec_for(provider, model)
                    bucket = (acc.quota_group, model)
                    rpm_used, tpm_used = self._prune_window(bucket, now_ts)
                    daily_used = self._get_daily_requests(acc.quota_group, model, pt_date)
                    cooldown = self._get_cooldown(acc.quota_group, model, now_ts)
                    in_flight = self._in_flight_count[bucket]
                    remaining_rpd = max(0, spec.rpd - daily_used - in_flight)
                    remaining_rpm = max(0, spec.rpm - rpm_used - in_flight)

                    model_views[model] = {
                        "rpm_used": rpm_used,
                        "rpm_limit": spec.rpm,
                        "tpm_used": tpm_used,
                        "tpm_limit": spec.tpm,
                        "rpd_used": daily_used,
                        "rpd_limit": spec.rpd,
                        "rpd_remaining": remaining_rpd,
                        "in_flight": in_flight,
                        "cooldown_seconds": round(cooldown[0] - now_ts, 1) if cooldown else 0.0,
                        "cooldown_reason": cooldown[1] if cooldown else None,
                    }

                    agg = pool_totals.setdefault(
                        model,
                        {"rpm_limit": 0, "rpm_remaining": 0, "rpd_limit": 0, "rpd_remaining": 0},
                    )
                    agg["rpm_limit"] += spec.rpm
                    agg["rpd_limit"] += spec.rpd
                    if cooldown is None:
                        agg["rpm_remaining"] += remaining_rpm
                        agg["rpd_remaining"] += remaining_rpd

                account_views.append(
                    {
                        "id": acc.id,
                        "provider": acc.provider,
                        "quota_group": acc.quota_group,
                        "masked_key": acc.masked_key,
                        "enabled": acc.enabled,
                        "models": model_views,
                    }
                )

            return {
                "pt_date": pt_date,
                "account_count": len(config.accounts),
                "pooled_models": pool_totals,
                "accounts": account_views,
            }
