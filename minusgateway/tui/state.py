"""Pure state models, SQLite RO reader, API snapshot builder, and width-safe formatters."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
import datetime
import math
from pathlib import Path
import re
import sqlite3
import time
from typing import Any
from urllib.parse import quote
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from rich.cells import cell_len, split_graphemes

from minusgateway.models import GatewayConfig, ModelQuotaSpec
from minusgateway.security import scrub_secrets

GCRA_PERIOD_SECONDS = 60.0
_SLOT_SORT_RE = re.compile(r"^(.*?)-(\d+)$")


@dataclass(slots=True)
class DegradedNote:
    """Degraded or partially configured provider diagnostic shown in banner."""

    provider: str
    reason: str
    missing_vars: tuple[str, ...] = ()
    source_var: str = ""


@dataclass(slots=True)
class LatencyStats:
    """Rolling TTFT and end-to-end latency statistics for a single model."""

    model: str
    ttft_p50_ms: float | None = None
    ttft_p95_ms: float | None = None
    ttft_last_ms: float | None = None
    ttft_samples: list[float] = field(default_factory=list)
    latency_p50_ms: float | None = None
    latency_p95_ms: float | None = None
    latency_last_ms: float | None = None
    latency_samples: list[float] = field(default_factory=list)


@dataclass(slots=True)
class ModelPoolRow:
    """Deduplicated capacity summary across active quota groups for one model."""

    model: str
    providers: list[str] = field(default_factory=list)
    rpm_used: int | None = None
    rpm_limit: int = 0
    rpm_remaining: int | None = None
    tpm_used: int | None = None
    tpm_limit: int = 0
    tpm_remaining: int | None = None
    rpd_used: int = 0
    rpd_limit: int = 0
    rpd_remaining: int = 0
    daily_tokens_used: int = 0
    in_flight: int | None = None
    active_slots: int = 0
    total_slots: int = 0
    cooling_slots: int = 0
    circuit_state: str = "CLOSED"
    cooldown_seconds: float = 0.0
    is_active: bool = False
    is_configured: bool = False


@dataclass(slots=True)
class AccountSlotRow:
    """Per-account and per-model quota, circuit-breaker, and cooldown state."""

    slot_id: str
    provider: str
    quota_group: str
    model: str
    masked_key: str
    key_fingerprint: str
    enabled: bool = True
    rpm_used: int | None = None
    rpm_limit: int = 0
    rpm_remaining: int | None = None
    tpm_used: int | None = None
    tpm_limit: int = 0
    tpm_remaining: int | None = None
    rpd_used: int = 0
    rpd_limit: int = 0
    rpd_remaining: int = 0
    daily_tokens_used: int = 0
    in_flight: int | None = None
    circuit_state: str = "CLOSED"
    cooldown_seconds: float = 0.0
    cooldown_reason: str | None = None
    consecutive_failures: int = 0
    is_active: bool = False


@dataclass(slots=True)
class EventRow:
    """Normalized lifecycle event entry for the bounded TUI event feed."""

    seq_id: int
    ts: float
    timestamp_str: str
    event_type: str
    provider: str = ""
    account_id: str = ""
    quota_group: str = ""
    model: str = ""
    status_code: int = 0
    cooldown_seconds: float | None = None
    latency_ms: float | None = None
    ttft_ms: float | None = None
    circuit_state: str | None = None
    reason: str = ""


@dataclass(slots=True)
class TuiSnapshot:
    """Complete point-in-time dashboard snapshot from live API or offline SQLite."""

    mode: str
    base_url: str = ""
    version: str = ""
    pt_date: str = ""
    uptime_seconds: float | None = None
    catalog_model_count: int | None = None
    requests_total: int | None = None
    failovers_total: int | None = None
    active_requests: int | None = None
    account_count: int = 0
    langfuse_enabled: bool | None = None
    providers: dict[str, int] = field(default_factory=dict)
    degraded_providers: list[DegradedNote] = field(default_factory=list)
    model_pools: list[ModelPoolRow] = field(default_factory=list)
    account_slots: list[AccountSlotRow] = field(default_factory=list)
    latencies: dict[str, LatencyStats] = field(default_factory=dict)
    events: list[EventRow] = field(default_factory=list)
    error_message: str | None = None
    captured_at: float = field(default_factory=time.time)


def _pacific_tz() -> datetime.tzinfo:
    try:
        return ZoneInfo("America/Los_Angeles")
    except ZoneInfoNotFoundError:
        return datetime.timezone(datetime.timedelta(hours=-8))


def pacific_date_str(now_ts: float | None = None) -> str:
    """Return current YYYY-MM-DD in America/Los_Angeles."""
    current = time.time() if now_ts is None else now_ts
    dt = datetime.datetime.fromtimestamp(current, tz=datetime.timezone.utc)
    return dt.astimezone(_pacific_tz()).strftime("%Y-%m-%d")


def truncate_cell_width(text: str, max_width: int, ellipsis: str = "...") -> str:
    """Truncate text to fit within max_width terminal display cells."""
    if max_width <= 0:
        return ""
    if cell_len(text) <= max_width:
        return text

    ellipsis_width = cell_len(ellipsis)
    if ellipsis_width >= max_width:
        return _chop_within_cells(ellipsis, max_width) or ("." * max_width)

    budget = max_width - ellipsis_width
    kept = _chop_within_cells(text, budget)
    return f"{kept}{ellipsis}"


def _chop_within_cells(text: str, max_width: int) -> str:
    if max_width <= 0:
        return ""
    spans, _ = split_graphemes(text)
    used = 0
    end_idx = 0
    for start, end, width in spans:
        if used + width > max_width:
            break
        used += width
        end_idx = end
    return text[:end_idx]


def format_circuit_badge(circuit_state: str) -> str:
    """Return a non-color ASCII status badge for a circuit breaker state."""
    upper = (circuit_state or "CLOSED").upper()
    if upper == "CLOSED":
        return "[OK] CLOSED"
    if upper == "HALF_OPEN":
        return "[~] HALF"
    if upper == "OPEN":
        return "[X] OPEN"
    return f"[?] {truncate_cell_width(upper, 8)}"


def format_connection_badge(mode: str) -> str:
    """Return a non-color ASCII connection status badge."""
    upper = (mode or "").upper()
    if upper.startswith("LIVE"):
        return "[*] LIVE"
    if upper.startswith("OFFLINE"):
        return "[o] OFFLINE"
    return "[!] RETRYING"


def format_compact_number(value: int | float | None) -> str:
    """Format numbers concisely (e.g. 250000 -> 250k) or 'n/a' when None."""
    if value is None:
        return "n/a"
    num = int(round(value))
    abs_num = abs(num)
    if abs_num >= 1_000_000:
        scaled = num / 1_000_000.0
        return f"{scaled:.1f}M" if abs(scaled) < 10 and num % 1_000_000 != 0 else f"{int(round(scaled))}M"
    if abs_num >= 1_000:
        scaled = num / 1_000.0
        return f"{scaled:.1f}k" if abs(scaled) < 10 and num % 1_000 != 0 else f"{int(round(scaled))}k"
    return str(num)


def format_quota_triplet(
    used: int | None,
    limit: int,
    remaining: int | None,
    *,
    compact: bool = False,
) -> str:
    """Render used/limit (remaining) or 'n/a' for unavailable RAM-only metrics."""
    if used is None or remaining is None:
        return "n/a"
    if compact:
        return (
            f"{format_compact_number(used)}/{format_compact_number(limit)}"
            f" ({format_compact_number(remaining)})"
        )
    return f"{used}/{limit} ({remaining})"


def format_cooldown(seconds: float, reason: str | None = None) -> str:
    """Format remaining cooldown duration and optional short reason."""
    if seconds <= 0:
        return "-"
    total = max(1, int(math.ceil(seconds)))
    if total >= 3600:
        dur = f"{total // 3600}h{(total % 3600) // 60:02d}m"
    elif total >= 60:
        dur = f"{total // 60}m{total % 60:02d}s"
    else:
        dur = f"{total}s"
    if reason:
        return f"{dur} ({truncate_cell_width(reason, 12)})"
    return dur


def format_uptime(seconds: float | None) -> str:
    """Format uptime seconds concisely."""
    if seconds is None:
        return "n/a"
    total = max(0, int(seconds))
    if total >= 3600:
        return f"{total // 3600}h{(total % 3600) // 60:02d}m"
    if total >= 60:
        return f"{total // 60}m{total % 60:02d}s"
    return f"{total}s"


def format_ms(value: float | None) -> str:
    """Format millisecond latency value cleanly or 'n/a'."""
    if value is None:
        return "n/a"
    if value >= 1000:
        return f"{value:.0f}ms"
    return f"{value:.1f}ms"


def _natural_slot_key(slot_id: str) -> tuple[str, int, str]:
    match = _SLOT_SORT_RE.match(slot_id)
    if match:
        return match.group(1), int(match.group(2)), slot_id
    return slot_id, 0, slot_id


def _format_event_ts(ts: float) -> str:
    if ts <= 0:
        return "--:--:--"
    dt = datetime.datetime.fromtimestamp(ts)
    return dt.strftime("%H:%M:%S")


def event_row_from_dict(raw: dict[str, Any]) -> EventRow:
    """Convert a serialized GatewayEvent dictionary into an EventRow."""
    ts_val = float(raw.get("ts") or 0.0)
    seq_raw = raw.get("seq_id")
    seq_id = int(seq_raw) if seq_raw is not None else 0
    model = str(raw.get("resolved_model") or raw.get("requested_model") or raw.get("model") or "")
    cooldown = raw.get("cooldown_seconds")
    latency = raw.get("latency_ms")
    ttft = raw.get("ttft_ms")
    return EventRow(
        seq_id=seq_id,
        ts=ts_val,
        timestamp_str=_format_event_ts(ts_val),
        event_type=str(raw.get("event_type") or raw.get("event") or "event"),
        provider=str(raw.get("provider") or ""),
        account_id=str(raw.get("account_id") or ""),
        quota_group=str(raw.get("quota_group") or ""),
        model=model,
        status_code=int(raw.get("status_code") or 0),
        cooldown_seconds=float(cooldown) if cooldown is not None else None,
        latency_ms=float(latency) if latency is not None else None,
        ttft_ms=float(ttft) if ttft is not None else None,
        circuit_state=str(raw["circuit_state"]) if raw.get("circuit_state") is not None else None,
        reason=scrub_secrets(str(raw.get("reason") or "")),
    )


def _extract_degraded(raw_list: Any) -> list[DegradedNote]:
    notes: list[DegradedNote] = []
    if not isinstance(raw_list, list):
        return notes
    for item in raw_list:
        if not isinstance(item, dict):
            continue
        notes.append(
            DegradedNote(
                provider=str(item.get("provider") or "unknown"),
                reason=scrub_secrets(str(item.get("reason") or "")),
                missing_vars=tuple(str(v) for v in (item.get("missing_vars") or [])),
                source_var=str(item.get("source_var") or ""),
            )
        )
    return notes


def _pool_circuit_summary(states: list[str], cooldowns: list[float]) -> tuple[str, float]:
    if not states:
        return "CLOSED", 0.0
    upper_states = [s.upper() for s in states]
    positive_cds = [cd for cd in cooldowns if cd > 0.0]
    if all(s == "OPEN" for s in upper_states):
        return "OPEN", min(positive_cds) if positive_cds else 0.0
    if any(s in ("OPEN", "HALF_OPEN") for s in upper_states):
        return "HALF_OPEN", min(positive_cds) if positive_cds and len(positive_cds) == len(states) else 0.0
    return "CLOSED", 0.0


def _build_latency_stats(raw_latencies: Any) -> dict[str, LatencyStats]:
    result: dict[str, LatencyStats] = {}
    if not isinstance(raw_latencies, dict):
        return result
    for model_id, entry in raw_latencies.items():
        if not isinstance(entry, dict):
            continue
        ttft_samples = [float(x) for x in (entry.get("ttft_samples") or [])]
        lat_samples = [float(x) for x in (entry.get("latency_samples") or [])]
        result[str(model_id)] = LatencyStats(
            model=str(model_id),
            ttft_p50_ms=float(entry["ttft_p50_ms"]) if entry.get("ttft_p50_ms") is not None else None,
            ttft_p95_ms=float(entry["ttft_p95_ms"]) if entry.get("ttft_p95_ms") is not None else None,
            ttft_last_ms=ttft_samples[-1] if ttft_samples else None,
            ttft_samples=ttft_samples,
            latency_p50_ms=float(entry["latency_p50_ms"]) if entry.get("latency_p50_ms") is not None else None,
            latency_p95_ms=float(entry["latency_p95_ms"]) if entry.get("latency_p95_ms") is not None else None,
            latency_last_ms=lat_samples[-1] if lat_samples else None,
            latency_samples=lat_samples,
        )
    return result


def snapshot_from_api(
    health: dict[str, Any],
    quotas: dict[str, Any],
    events: list[dict[str, Any]] | None = None,
    *,
    base_url: str = "",
    configured_models: set[str] | None = None,
) -> TuiSnapshot:
    """Build a TuiSnapshot from /health, /v1/quotas, and optional /v1/events payloads."""
    raw_accounts = quotas.get("accounts") or []
    pooled_models_raw = quotas.get("pooled_models") or {}
    latencies = _build_latency_stats(quotas.get("model_latencies"))
    configured_set = configured_models or set()

    slot_rows: list[AccountSlotRow] = []
    bucket_agg: dict[str, dict[str, Any]] = {}
    seen_buckets_per_model: dict[str, set[tuple[str, str]]] = {}

    for acc in raw_accounts:
        if not isinstance(acc, dict):
            continue
        slot_id = str(acc.get("id") or "")
        provider = str(acc.get("provider") or "")
        quota_group = str(acc.get("quota_group") or "")
        masked_key = str(acc.get("masked_key") or "****")
        key_fingerprint = str(acc.get("key_fingerprint") or "")
        enabled = bool(acc.get("enabled", True))
        models_map = acc.get("models") or {}

        if not models_map:
            slot_rows.append(
                AccountSlotRow(
                    slot_id=slot_id,
                    provider=provider,
                    quota_group=quota_group,
                    model="(default)",
                    masked_key=masked_key,
                    key_fingerprint=key_fingerprint,
                    enabled=enabled,
                )
            )
            continue

        for model_id, mdata in models_map.items():
            if not isinstance(mdata, dict):
                continue
            rpm_used = int(mdata.get("rpm_used", 0))
            rpm_limit = int(mdata.get("rpm_limit", 0))
            rpm_remaining = int(mdata.get("rpm_remaining", 0))
            tpm_used = int(mdata.get("tpm_used", 0))
            tpm_limit = int(mdata.get("tpm_limit", 0))
            tpm_remaining = int(mdata.get("tpm_remaining", 0))
            rpd_used = int(mdata.get("rpd_used", 0))
            rpd_limit = int(mdata.get("rpd_limit", 0))
            rpd_remaining = int(mdata.get("rpd_remaining", 0))
            daily_tokens = int(mdata.get("daily_tokens_used", 0))
            in_flight = int(mdata.get("in_flight", 0))
            cooldown_seconds = float(mdata.get("cooldown_seconds", 0.0) or 0.0)
            cooldown_reason = str(mdata["cooldown_reason"]) if mdata.get("cooldown_reason") else None
            circuit_state = str(mdata.get("circuit_state") or "CLOSED")
            consecutive_failures = int(mdata.get("consecutive_failures", 0))

            is_active = bool(
                rpm_used > 0
                or tpm_used > 0
                or rpd_used > 0
                or daily_tokens > 0
                or in_flight > 0
                or cooldown_seconds > 0.0
                or circuit_state != "CLOSED"
            )

            slot_rows.append(
                AccountSlotRow(
                    slot_id=slot_id,
                    provider=provider,
                    quota_group=quota_group,
                    model=str(model_id),
                    masked_key=masked_key,
                    key_fingerprint=key_fingerprint,
                    enabled=enabled,
                    rpm_used=rpm_used,
                    rpm_limit=rpm_limit,
                    rpm_remaining=rpm_remaining,
                    tpm_used=tpm_used,
                    tpm_limit=tpm_limit,
                    tpm_remaining=tpm_remaining,
                    rpd_used=rpd_used,
                    rpd_limit=rpd_limit,
                    rpd_remaining=rpd_remaining,
                    daily_tokens_used=daily_tokens,
                    in_flight=in_flight,
                    circuit_state=circuit_state,
                    cooldown_seconds=cooldown_seconds,
                    cooldown_reason=cooldown_reason,
                    consecutive_failures=consecutive_failures,
                    is_active=is_active,
                )
            )

            agg = bucket_agg.setdefault(
                str(model_id),
                {
                    "providers": [],
                    "rpm_used": 0,
                    "tpm_used": 0,
                    "rpd_used": 0,
                    "daily_tokens_used": 0,
                    "in_flight": 0,
                    "total_slots": 0,
                    "active_slots": 0,
                    "cooling_slots": 0,
                    "states": [],
                    "cooldowns": [],
                },
            )
            if provider and provider not in agg["providers"]:
                agg["providers"].append(provider)
            agg["total_slots"] += 1
            if cooldown_seconds > 0.0 or circuit_state == "OPEN":
                agg["cooling_slots"] += 1
            elif enabled and circuit_state != "HALF_OPEN":
                agg["active_slots"] += 1
            agg["states"].append(circuit_state)
            agg["cooldowns"].append(cooldown_seconds)

            bucket_key = (provider, quota_group)
            seen = seen_buckets_per_model.setdefault(str(model_id), set())
            if enabled and bucket_key not in seen:
                seen.add(bucket_key)
                agg["rpm_used"] += rpm_used
                agg["tpm_used"] += tpm_used
                agg["rpd_used"] += rpd_used
                agg["daily_tokens_used"] += daily_tokens
                agg["in_flight"] += in_flight

    all_model_ids = sorted(set(pooled_models_raw.keys()) | set(bucket_agg.keys()))
    pool_rows: list[ModelPoolRow] = []
    for model_id in all_model_ids:
        pool_info = pooled_models_raw.get(model_id) or {}
        agg = bucket_agg.get(model_id) or {}
        states = list(agg.get("states") or [])
        cooldowns = list(agg.get("cooldowns") or [])
        circuit_state, pool_cd = _pool_circuit_summary(states, cooldowns)

        rpm_limit = int(pool_info.get("rpm_limit", 0))
        rpm_remaining = int(pool_info.get("rpm_remaining", 0))
        tpm_limit = int(pool_info.get("tpm_limit", 0))
        tpm_remaining = int(pool_info.get("tpm_remaining", 0))
        rpd_limit = int(pool_info.get("rpd_limit", 0))
        rpd_remaining = int(pool_info.get("rpd_remaining", 0))

        rpm_used = int(agg.get("rpm_used", max(0, rpm_limit - rpm_remaining)))
        tpm_used = int(agg.get("tpm_used", max(0, tpm_limit - tpm_remaining)))
        rpd_used = int(agg.get("rpd_used", max(0, rpd_limit - rpd_remaining)))
        daily_tokens = int(agg.get("daily_tokens_used", 0))
        in_flight = int(agg.get("in_flight", 0))
        cooling_slots = int(agg.get("cooling_slots", 0))

        lat = latencies.get(model_id)
        has_samples = bool(lat and (lat.latency_samples or lat.ttft_samples))
        is_active = bool(
            rpm_used > 0
            or tpm_used > 0
            or rpd_used > 0
            or daily_tokens > 0
            or in_flight > 0
            or cooling_slots > 0
            or circuit_state != "CLOSED"
            or has_samples
        )

        pool_rows.append(
            ModelPoolRow(
                model=model_id,
                providers=sorted(agg.get("providers") or []),
                rpm_used=rpm_used,
                rpm_limit=rpm_limit,
                rpm_remaining=rpm_remaining,
                tpm_used=tpm_used,
                tpm_limit=tpm_limit,
                tpm_remaining=tpm_remaining,
                rpd_used=rpd_used,
                rpd_limit=rpd_limit,
                rpd_remaining=rpd_remaining,
                daily_tokens_used=daily_tokens,
                in_flight=in_flight,
                active_slots=int(agg.get("active_slots", 0)),
                total_slots=int(agg.get("total_slots", 0)),
                cooling_slots=cooling_slots,
                circuit_state=circuit_state,
                cooldown_seconds=pool_cd,
                is_active=is_active,
                is_configured=model_id in configured_set,
            )
        )

    slot_rows.sort(key=lambda r: (r.provider, _natural_slot_key(r.slot_id), r.model))

    providers_map: dict[str, int] = {}
    raw_providers = health.get("providers")
    if isinstance(raw_providers, dict):
        providers_map = {str(k): int(v) for k, v in raw_providers.items()}
    else:
        for acc in raw_accounts:
            if isinstance(acc, dict) and acc.get("enabled", True):
                prov = str(acc.get("provider") or "")
                if prov:
                    providers_map[prov] = providers_map.get(prov, 0) + 1

    degraded = _extract_degraded(
        quotas.get("degraded_providers") or health.get("degraded_providers") or []
    )

    event_rows = [event_row_from_dict(ev) for ev in (events or []) if isinstance(ev, dict)]
    uptime_raw = quotas.get("uptime_seconds", health.get("uptime_seconds"))
    reqs_raw = quotas.get("requests_total", health.get("requests_total"))
    fails_raw = quotas.get("failovers_total", health.get("failovers_total"))
    active_raw = health.get("active_requests")
    if active_raw is None:
        active_raw = sum(row.in_flight or 0 for row in pool_rows)

    return TuiSnapshot(
        mode="LIVE",
        base_url=base_url,
        version=str(health.get("version") or ""),
        pt_date=str(quotas.get("pt_date") or pacific_date_str()),
        uptime_seconds=float(uptime_raw) if uptime_raw is not None else None,
        catalog_model_count=(
            int(health["catalog_model_count"])
            if health.get("catalog_model_count") is not None
            else len(pool_rows)
        ),
        requests_total=int(reqs_raw) if reqs_raw is not None else None,
        failovers_total=int(fails_raw) if fails_raw is not None else None,
        active_requests=int(active_raw) if active_raw is not None else None,
        account_count=int(quotas.get("account_count", len(raw_accounts))),
        langfuse_enabled=(
            bool(health["langfuse_enabled"]) if health.get("langfuse_enabled") is not None else None
        ),
        providers=providers_map,
        degraded_providers=degraded,
        model_pools=pool_rows,
        account_slots=slot_rows,
        latencies=latencies,
        events=event_rows,
    )


def _sqlite_ro_uri(sqlite_path: str) -> str:
    if sqlite_path.startswith("file:"):
        if "mode=" in sqlite_path:
            return sqlite_path
        sep = "&" if "?" in sqlite_path else "?"
        return f"{sqlite_path}{sep}mode=ro"
    resolved = Path(sqlite_path).resolve()
    encoded = quote(resolved.as_posix(), safe="/:")
    if not encoded.startswith("/"):
        encoded = f"/{encoded}"
    return f"file:{encoded}?mode=ro"


def _infer_provider_simple(model_id: str, config: GatewayConfig) -> str | None:
    available = {acc.provider for acc in config.accounts}
    if not available:
        return None
    if ":" in model_id:
        prefix = model_id.split(":", 1)[0].lower()
        if prefix in available:
            return prefix
    lower_model = model_id.lower()
    if lower_model.startswith(("models/", "gemini-", "gemma-")):
        return "gemini" if "gemini" in available else None
    if any(lower_model.startswith(p) for p in ("nvidia/", "moonshotai/", "mistralai/", "z-ai/")):
        return "nvidia" if "nvidia" in available else None
    if lower_model.endswith(":free"):
        return "openrouter" if "openrouter" in available else None
    for spec in sorted(config.providers.values(), key=lambda s: (s.infer_priority, s.slug)):
        if spec.slug not in available:
            continue
        if spec.required_prefix and model_id.startswith(spec.required_prefix):
            return spec.slug
        if spec.infer_prefixes and any(lower_model.startswith(p.lower()) for p in spec.infer_prefixes):
            return spec.slug
        if spec.infer_suffixes and any(lower_model.endswith(suf.lower()) for suf in spec.infer_suffixes):
            return spec.slug
    return None


def _read_sqlite_tables(
    conn: sqlite3.Connection,
    pt_date: str,
) -> tuple[
    dict[tuple[str, str, str], tuple[int, int]],
    dict[tuple[str, str, str], tuple[str, int, float, str]],
    dict[tuple[str, str], tuple[float, str]],
    set[tuple[str, str]],
]:
    existing_tables = {
        str(row[0])
        for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
    }
    daily_map: dict[tuple[str, str, str], tuple[int, int]] = {}
    cb_map: dict[tuple[str, str, str], tuple[str, int, float, str]] = {}
    acct_cd_map: dict[tuple[str, str], tuple[float, str]] = {}
    tracked_pairs: set[tuple[str, str]] = set()

    if "daily_usage" in existing_tables:
        rows = conn.execute(
            "SELECT provider, quota_group, model, requests, tokens FROM daily_usage WHERE pt_date = ?",
            (pt_date,),
        ).fetchall()
        for row in rows:
            prov = str(row["provider"])
            qgroup = str(row["quota_group"])
            model = str(row["model"])
            daily_map[(prov, qgroup, model)] = (int(row["requests"] or 0), int(row["tokens"] or 0))
            tracked_pairs.add((prov, model))

    if "circuit_breakers" in existing_tables:
        rows = conn.execute(
            """
            SELECT provider, quota_group, model, state, consecutive_failures, open_until, reason
            FROM circuit_breakers
            """
        ).fetchall()
        for row in rows:
            prov = str(row["provider"])
            qgroup = str(row["quota_group"])
            model = str(row["model"])
            cb_map[(prov, qgroup, model)] = (
                str(row["state"] or "CLOSED"),
                int(row["consecutive_failures"] or 0),
                float(row["open_until"] or 0.0),
                str(row["reason"] or ""),
            )
            tracked_pairs.add((prov, model))

    if "account_cooldowns" in existing_tables:
        rows = conn.execute(
            "SELECT provider, quota_group, open_until, reason FROM account_cooldowns"
        ).fetchall()
        for row in rows:
            acct_cd_map[(str(row["provider"]), str(row["quota_group"]))] = (
                float(row["open_until"] or 0.0),
                str(row["reason"] or ""),
            )

    if "gcra_state" in existing_tables:
        for row in conn.execute("SELECT DISTINCT provider, model FROM gcra_state").fetchall():
            tracked_pairs.add((str(row["provider"]), str(row["model"])))

    return daily_map, cb_map, acct_cd_map, tracked_pairs


def snapshot_from_sqlite(
    sqlite_path: str,
    config: GatewayConfig | None = None,
    *,
    base_url: str = "",
    now_ts: float | None = None,
) -> TuiSnapshot:
    """Open SQLite read-only and build an offline TuiSnapshot with RAM-only metrics marked None."""
    current_ts = time.time() if now_ts is None else now_ts
    pt_date = pacific_date_str(current_ts)

    degraded = (
        [
            DegradedNote(
                provider=item.provider,
                reason=scrub_secrets(item.reason),
                missing_vars=item.missing_vars,
                source_var=item.source_var,
            )
            for item in config.degraded_providers
        ]
        if config is not None
        else []
    )
    providers_map: dict[str, int] = {}
    if config is not None:
        for acc in config.accounts:
            if acc.enabled:
                providers_map[acc.provider] = providers_map.get(acc.provider, 0) + 1

    path_obj = Path(sqlite_path)
    if not sqlite_path.startswith("file:") and sqlite_path != ":memory:" and not path_obj.exists():
        return TuiSnapshot(
            mode="OFFLINE (SQLite RO)",
            base_url=base_url,
            pt_date=pt_date,
            account_count=len(config.accounts) if config is not None else 0,
            providers=providers_map,
            degraded_providers=degraded,
            error_message=f"SQLite file not found: {sqlite_path}",
            captured_at=current_ts,
        )

    uri = _sqlite_ro_uri(sqlite_path)
    conn: sqlite3.Connection | None = None
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=1.0)
        conn.row_factory = sqlite3.Row
        daily_map, cb_map, acct_cd_map, tracked_pairs = _read_sqlite_tables(conn, pt_date)
    except sqlite3.Error as exc:
        return TuiSnapshot(
            mode="OFFLINE (SQLite RO)",
            base_url=base_url,
            pt_date=pt_date,
            account_count=len(config.accounts) if config is not None else 0,
            providers=providers_map,
            degraded_providers=degraded,
            error_message=f"SQLite read error: {scrub_secrets(str(exc))}",
            captured_at=current_ts,
        )
    finally:
        if conn is not None:
            conn.close()

    configured_set: set[str] = set(config.model_limits.keys()) if config is not None else set()
    if config is not None:
        available_providers = {acc.provider for acc in config.accounts}
        for model_id in config.model_limits:
            inferred = _infer_provider_simple(model_id, config)
            if inferred and inferred in available_providers:
                tracked_pairs.add((inferred, model_id))

    accounts = list(config.accounts) if config is not None else []
    slot_rows: list[AccountSlotRow] = []
    pool_agg: dict[str, dict[str, Any]] = {}
    seen_buckets: set[tuple[str, str, str]] = set()

    for acc in accounts:
        acct_cd = acct_cd_map.get((acc.provider, acc.quota_group))
        acct_open_until = acct_cd[0] if acct_cd and acct_cd[0] > current_ts else 0.0
        acct_reason = acct_cd[1] if acct_cd else ""

        provider_models = sorted(model for prov, model in tracked_pairs if prov == acc.provider)
        if not provider_models:
            cd_secs = round(acct_open_until - current_ts, 1) if acct_open_until > current_ts else 0.0
            slot_rows.append(
                AccountSlotRow(
                    slot_id=acc.id,
                    provider=acc.provider,
                    quota_group=acc.quota_group,
                    model="(default)",
                    masked_key=acc.masked_key,
                    key_fingerprint=acc.key_fingerprint,
                    enabled=acc.enabled,
                    rpd_limit=config.spec_for(acc.provider, "").rpd if config else 0,
                    rpd_remaining=config.spec_for(acc.provider, "").rpd if config else 0,
                    circuit_state="OPEN" if cd_secs > 0 else "CLOSED",
                    cooldown_seconds=cd_secs,
                    cooldown_reason=acct_reason or None,
                    is_active=cd_secs > 0,
                )
            )
            continue

        for model_id in provider_models:
            spec = config.spec_for(acc.provider, model_id) if config else ModelQuotaSpec()
            daily_reqs, daily_tokens = daily_map.get((acc.provider, acc.quota_group, model_id), (0, 0))
            cb_state, failures, cb_until, cb_reason = cb_map.get(
                (acc.provider, acc.quota_group, model_id),
                ("CLOSED", 0, 0.0, ""),
            )
            model_open_until = cb_until if cb_state == "OPEN" and cb_until > current_ts else 0.0
            effective_until = max(model_open_until, acct_open_until)
            if effective_until > current_ts:
                cd_secs = round(effective_until - current_ts, 1)
                cd_reason: str | None = (
                    cb_reason if model_open_until >= acct_open_until and cb_reason else (acct_reason or cb_reason or None)
                )
            else:
                cd_secs = 0.0
                cd_reason = None

            rpd_remaining = max(0, spec.rpd - daily_reqs)
            is_active = bool(
                daily_reqs > 0 or daily_tokens > 0 or cd_secs > 0.0 or cb_state != "CLOSED"
            )
            slot_rows.append(
                AccountSlotRow(
                    slot_id=acc.id,
                    provider=acc.provider,
                    quota_group=acc.quota_group,
                    model=model_id,
                    masked_key=acc.masked_key,
                    key_fingerprint=acc.key_fingerprint,
                    enabled=acc.enabled,
                    rpm_used=None,
                    rpm_limit=spec.rpm,
                    rpm_remaining=None,
                    tpm_used=None,
                    tpm_limit=spec.tpm,
                    tpm_remaining=None,
                    rpd_used=daily_reqs,
                    rpd_limit=spec.rpd,
                    rpd_remaining=rpd_remaining,
                    daily_tokens_used=daily_tokens,
                    in_flight=None,
                    circuit_state=cb_state,
                    cooldown_seconds=cd_secs,
                    cooldown_reason=cd_reason,
                    consecutive_failures=failures,
                    is_active=is_active,
                )
            )

            agg = pool_agg.setdefault(
                model_id,
                {
                    "providers": [],
                    "rpm_limit": 0,
                    "tpm_limit": 0,
                    "rpd_used": 0,
                    "rpd_limit": 0,
                    "rpd_remaining": 0,
                    "daily_tokens_used": 0,
                    "active_slots": 0,
                    "total_slots": 0,
                    "cooling_slots": 0,
                    "states": [],
                    "cooldowns": [],
                },
            )
            if acc.provider not in agg["providers"]:
                agg["providers"].append(acc.provider)
            agg["total_slots"] += 1
            if cd_secs > 0.0 or cb_state == "OPEN":
                agg["cooling_slots"] += 1
            elif acc.enabled and cb_state != "HALF_OPEN":
                agg["active_slots"] += 1
            agg["states"].append(cb_state)
            agg["cooldowns"].append(cd_secs)

            bucket_key = (acc.provider, acc.quota_group, model_id)
            if acc.enabled and bucket_key not in seen_buckets:
                seen_buckets.add(bucket_key)
                agg["rpm_limit"] += spec.rpm
                agg["tpm_limit"] += spec.tpm
                agg["rpd_limit"] += spec.rpd
                agg["rpd_used"] += daily_reqs
                agg["daily_tokens_used"] += daily_tokens
                if cd_secs == 0.0 and cb_state != "HALF_OPEN":
                    agg["rpd_remaining"] += rpd_remaining

    pool_rows: list[ModelPoolRow] = []
    for model_id in sorted(pool_agg):
        agg = pool_agg[model_id]
        circuit_state, pool_cd = _pool_circuit_summary(agg["states"], agg["cooldowns"])
        is_active = bool(
            agg["rpd_used"] > 0
            or agg["daily_tokens_used"] > 0
            or agg["cooling_slots"] > 0
            or circuit_state != "CLOSED"
        )
        pool_rows.append(
            ModelPoolRow(
                model=model_id,
                providers=sorted(agg["providers"]),
                rpm_used=None,
                rpm_limit=int(agg["rpm_limit"]),
                rpm_remaining=None,
                tpm_used=None,
                tpm_limit=int(agg["tpm_limit"]),
                tpm_remaining=None,
                rpd_used=int(agg["rpd_used"]),
                rpd_limit=int(agg["rpd_limit"]),
                rpd_remaining=int(agg["rpd_remaining"]),
                daily_tokens_used=int(agg["daily_tokens_used"]),
                in_flight=None,
                active_slots=int(agg["active_slots"]),
                total_slots=int(agg["total_slots"]),
                cooling_slots=int(agg["cooling_slots"]),
                circuit_state=circuit_state,
                cooldown_seconds=pool_cd,
                is_active=is_active,
                is_configured=model_id in configured_set,
            )
        )

    slot_rows.sort(key=lambda r: (r.provider, _natural_slot_key(r.slot_id), r.model))
    return TuiSnapshot(
        mode="OFFLINE (SQLite RO)",
        base_url=base_url,
        pt_date=pt_date,
        account_count=len(accounts),
        providers=providers_map,
        degraded_providers=degraded,
        model_pools=pool_rows,
        account_slots=slot_rows,
        captured_at=current_ts,
    )


def tick_cooldowns(snapshot: TuiSnapshot, elapsed_seconds: float = 1.0) -> TuiSnapshot:
    """Return a copy of snapshot with cooldown countdowns decremented by elapsed_seconds."""
    step = max(0.0, float(elapsed_seconds))
    if step <= 0.0:
        return snapshot

    updated_slots = [
        replace(
            slot,
            cooldown_seconds=max(0.0, round(slot.cooldown_seconds - step, 1)),
        )
        if slot.cooldown_seconds > 0.0
        else slot
        for slot in snapshot.account_slots
    ]
    updated_pools = [
        replace(
            pool,
            cooldown_seconds=max(0.0, round(pool.cooldown_seconds - step, 1)),
        )
        if pool.cooldown_seconds > 0.0
        else pool
        for pool in snapshot.model_pools
    ]
    return replace(
        snapshot,
        account_slots=updated_slots,
        model_pools=updated_pools,
    )


def _matches_query(text_parts: list[str], query: str) -> bool:
    cleaned = query.strip().lower()
    if not cleaned:
        return True
    haystack = " ".join(part.lower() for part in text_parts if part)
    return cleaned in haystack


def filter_model_pools(
    snapshot: TuiSnapshot,
    *,
    show_all: bool = False,
    query: str = "",
) -> list[ModelPoolRow]:
    """Filter model pool rows using active/configured smart view and text search."""
    cleaned_query = query.strip()
    rows = [
        row
        for row in snapshot.model_pools
        if _matches_query([row.model, *row.providers, row.circuit_state], cleaned_query)
    ]
    if show_all or cleaned_query:
        return rows

    shown_providers: set[str] = set()
    kept: list[ModelPoolRow] = []
    for row in rows:
        if row.is_active or row.is_configured:
            kept.append(row)
            shown_providers.update(row.providers)

    for row in rows:
        if row in kept:
            continue
        if any(prov not in shown_providers for prov in row.providers):
            kept.append(row)
            shown_providers.update(row.providers)

    if not kept:
        return rows
    kept_models = {row.model for row in kept}
    return [row for row in rows if row.model in kept_models]


def filter_account_slots(
    snapshot: TuiSnapshot,
    *,
    show_all: bool = False,
    selected_model: str | None = None,
    query: str = "",
) -> list[AccountSlotRow]:
    """Filter account slot rows to active/selected/representative rows unless searching or show_all=True."""
    cleaned_query = query.strip()
    rows = [
        row
        for row in snapshot.account_slots
        if _matches_query(
            [row.slot_id, row.provider, row.quota_group, row.model, row.circuit_state, row.cooldown_reason or ""],
            cleaned_query,
        )
    ]
    if show_all or cleaned_query:
        return rows

    kept: list[AccountSlotRow] = []
    kept_keys: set[tuple[str, str]] = set()
    represented_slots: set[str] = set()

    for row in rows:
        matches_selected = bool(selected_model and row.model == selected_model)
        if row.is_active or matches_selected:
            key = (row.slot_id, row.model)
            if key not in kept_keys:
                kept.append(row)
                kept_keys.add(key)
                represented_slots.add(row.slot_id)

    for row in rows:
        if row.slot_id in represented_slots:
            continue
        key = (row.slot_id, row.model)
        if key not in kept_keys:
            kept.append(row)
            kept_keys.add(key)
            represented_slots.add(row.slot_id)

    return kept


def filter_events(events: list[EventRow], *, query: str = "") -> list[EventRow]:
    """Filter event rows by text query."""
    if not query.strip():
        return list(events)
    return [
        ev
        for ev in events
        if _matches_query(
            [ev.event_type, ev.provider, ev.account_id, ev.quota_group, ev.model, ev.reason],
            query,
        )
    ]


def snapshot_to_json_dict(snapshot: TuiSnapshot) -> dict[str, Any]:
    """Serialize a TuiSnapshot into a pure JSON-compatible dictionary."""
    return {
        "mode": snapshot.mode,
        "base_url": snapshot.base_url,
        "version": snapshot.version,
        "pt_date": snapshot.pt_date,
        "uptime_seconds": snapshot.uptime_seconds,
        "catalog_model_count": snapshot.catalog_model_count,
        "requests_total": snapshot.requests_total,
        "failovers_total": snapshot.failovers_total,
        "active_requests": snapshot.active_requests,
        "account_count": snapshot.account_count,
        "langfuse_enabled": snapshot.langfuse_enabled,
        "providers": dict(snapshot.providers),
        "error_message": snapshot.error_message,
        "degraded_providers": [
            {
                "provider": item.provider,
                "reason": item.reason,
                "missing_vars": list(item.missing_vars),
                "source_var": item.source_var,
            }
            for item in snapshot.degraded_providers
        ],
        "model_pools": [
            {
                "model": row.model,
                "providers": list(row.providers),
                "rpm_used": row.rpm_used,
                "rpm_limit": row.rpm_limit,
                "rpm_remaining": row.rpm_remaining,
                "tpm_used": row.tpm_used,
                "tpm_limit": row.tpm_limit,
                "tpm_remaining": row.tpm_remaining,
                "rpd_used": row.rpd_used,
                "rpd_limit": row.rpd_limit,
                "rpd_remaining": row.rpd_remaining,
                "daily_tokens_used": row.daily_tokens_used,
                "in_flight": row.in_flight,
                "active_slots": row.active_slots,
                "total_slots": row.total_slots,
                "cooling_slots": row.cooling_slots,
                "circuit_state": row.circuit_state,
                "cooldown_seconds": row.cooldown_seconds,
                "is_active": row.is_active,
                "is_configured": row.is_configured,
            }
            for row in snapshot.model_pools
        ],
        "account_slots": [
            {
                "slot_id": row.slot_id,
                "provider": row.provider,
                "quota_group": row.quota_group,
                "model": row.model,
                "masked_key": row.masked_key,
                "key_fingerprint": row.key_fingerprint,
                "enabled": row.enabled,
                "rpm_used": row.rpm_used,
                "rpm_limit": row.rpm_limit,
                "rpm_remaining": row.rpm_remaining,
                "tpm_used": row.tpm_used,
                "tpm_limit": row.tpm_limit,
                "tpm_remaining": row.tpm_remaining,
                "rpd_used": row.rpd_used,
                "rpd_limit": row.rpd_limit,
                "rpd_remaining": row.rpd_remaining,
                "daily_tokens_used": row.daily_tokens_used,
                "in_flight": row.in_flight,
                "circuit_state": row.circuit_state,
                "cooldown_seconds": row.cooldown_seconds,
                "cooldown_reason": row.cooldown_reason,
                "consecutive_failures": row.consecutive_failures,
                "is_active": row.is_active,
            }
            for row in snapshot.account_slots
        ],
        "model_latencies": {
            model_id: {
                "ttft_p50_ms": stats.ttft_p50_ms,
                "ttft_p95_ms": stats.ttft_p95_ms,
                "ttft_last_ms": stats.ttft_last_ms,
                "ttft_samples": list(stats.ttft_samples),
                "latency_p50_ms": stats.latency_p50_ms,
                "latency_p95_ms": stats.latency_p95_ms,
                "latency_last_ms": stats.latency_last_ms,
                "latency_samples": list(stats.latency_samples),
            }
            for model_id, stats in snapshot.latencies.items()
        },
        "events": [
            {
                "seq_id": ev.seq_id,
                "ts": ev.ts,
                "timestamp_str": ev.timestamp_str,
                "event_type": ev.event_type,
                "provider": ev.provider,
                "account_id": ev.account_id,
                "quota_group": ev.quota_group,
                "model": ev.model,
                "status_code": ev.status_code,
                "cooldown_seconds": ev.cooldown_seconds,
                "latency_ms": ev.latency_ms,
                "ttft_ms": ev.ttft_ms,
                "circuit_state": ev.circuit_state,
                "reason": ev.reason,
            }
            for ev in snapshot.events
        ],
    }
