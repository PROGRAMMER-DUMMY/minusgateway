"""Single-writer SQLite WAL quota ledger with GCRA, 3-state circuit breakers, and modality token estimation."""

from __future__ import annotations

import asyncio
import datetime
import email.utils
import hmac
import json
import math
import os
import random
import secrets
import socket
import sqlite3
import sys
import threading
import time
import uuid
from collections import defaultdict
from collections.abc import Callable, Iterable
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TypeVar
from urllib.parse import quote
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from minusgateway.audit_log import (
    GENESIS_HASH,
    prepare_audit_record,
    verify_audit_chain,
)
from minusgateway.db_schema import (
    SCHEMA_VERSION as SCHEMA_VERSION,
    create_v2_tables_sync as create_v2_tables_sync,
    create_v3_tables_and_columns_sync as create_v3_tables_and_columns_sync,
    create_v4_tables_and_columns_sync as create_v4_tables_and_columns_sync,
    create_v5_tables_and_columns_sync as create_v5_tables_and_columns_sync,
    create_v6_tables_and_columns_sync as create_v6_tables_and_columns_sync,
    migrate_and_create_schema_sync as migrate_and_create_schema_sync,
)
from minusgateway.events import GatewayEventBus
from minusgateway.models import AccountSlot, GatewayConfig, ModelQuotaSpec
from minusgateway.providers.registry import (
    BUILTIN_PROVIDER_SPECS,
    ProviderRegistry,
    resolve_provider_alias,
)
from minusgateway.routing_policy import (
    SUPPORTED_ROUTING_STRATEGIES,
    CandidateScoreMeta,
    rank_candidates,
)
from minusgateway.security import (
    LONG_TOKEN_MAX_TTL_SECONDS,
    SHORT_TOKEN_MAX_TTL_SECONDS,
    SHORT_TOKEN_MIN_TTL_SECONDS,
    ClientPrincipal,
    _normalize_constraint_strings,
    extract_dynamic_token_id,
    generate_gateway_token_secret,
    hash_dynamic_token,
    normalize_token_constraints,
)
from minusgateway.token_estimation import (
    AUDIO_BYTES_PER_SECOND,
    AUDIO_TOKENS_PER_SECOND,
    DEFAULT_IMAGE_TOKENS,
    IMAGE_HEADER_B64_PREFIX_CHARS,
    MAX_IMAGE_TOKENS,
    MIN_AUDIO_TOKENS,
    MIN_IMAGE_TOKENS,
    PDF_BYTES_PER_CHUNK,
    PDF_TOKENS_PER_CHUNK,
    estimate_request_tokens,
)

_T = TypeVar("_T")

GCRA_PERIOD_SECONDS = 60.0
GCRA_BURST_TOLERANCE_SECONDS = 60.0
GCRA_EPSILON_SECONDS = 1e-6

DEFAULT_LEASE_TTL_SECONDS = 120.0
TOUCH_DEBOUNCE_SECONDS = 60.0
_SQLITE_IN_BATCH_SIZE = 500
MIN_RETRY_AFTER_SECONDS = 5.0
MAX_NON_GEMINI_RETRY_AFTER_SECONDS = 86400.0
AUTH_COOLDOWN_SECONDS = 3600.0
MODEL_ACCESS_403_COOLDOWN_SECONDS = 600.0
MODEL_UNAVAILABLE_404_COOLDOWN_SECONDS = 3600.0

_MODEL_SCOPED_403_MARKERS = (
    "model agreement",
    "community license",
    "prior to using this model",
    "submit the prompt 'agree'",
    "not enabled for this model",
    "model access",
)
_PER_ACCOUNT_MODEL_404_MARKERS = (
    "no longer available to new users",
    "not found for account",
    "specified function in account",
)


def is_model_scoped_403(error_text: str) -> bool:
    """Return True when a 403 reflects a model license/access gate rather than invalid credentials."""
    lower = (error_text or "").lower()
    return any(marker in lower for marker in _MODEL_SCOPED_403_MARKERS)


def is_per_account_model_404(status_code: int, error_text: str) -> bool:
    """Return True when a 404 indicates per-key/per-account model unavailability."""
    if status_code != 404:
        return False
    lower = (error_text or "").lower()
    return any(marker in lower for marker in _PER_ACCOUNT_MODEL_404_MARKERS)


def _connect_sqlite_autocommit(path: str, *, uri: bool = False) -> sqlite3.Connection:
    """Open a SQLite connection in autocommit mode across Python 3.11 and 3.12+."""
    if sys.version_info >= (3, 12):
        return sqlite3.connect(path, uri=uri, check_same_thread=True, autocommit=True)
    return sqlite3.connect(path, uri=uri, check_same_thread=True, isolation_level=None)
_MODALITY_DICT_KEYS = frozenset(
    {
        "image_url",
        "input_image",
        "image",
        "input_audio",
        "file_data",
        "document",
        "input_file",
        "inlineData",
        "inline_data",
    }
)


def _pacific_tz() -> datetime.tzinfo:
    try:
        return ZoneInfo("America/Los_Angeles")
    except ZoneInfoNotFoundError:
        return datetime.timezone(datetime.timedelta(hours=-8))


def pacific_date_str(now_ts: float | None = None) -> str:
    """Return current YYYY-MM-DD in America/Los_Angeles (Google AI Studio daily reset)."""
    current = time.time() if now_ts is None else now_ts
    dt = datetime.datetime.fromtimestamp(current, tz=datetime.timezone.utc)
    return dt.astimezone(_pacific_tz()).strftime("%Y-%m-%d")


_pacific_date_str = pacific_date_str


def _seconds_until_pacific_midnight(now_ts: float | None = None) -> float:
    """Return seconds remaining until next midnight in America/Los_Angeles."""
    current = time.time() if now_ts is None else now_ts
    dt_utc = datetime.datetime.fromtimestamp(current, tz=datetime.timezone.utc)
    dt_pt = dt_utc.astimezone(_pacific_tz())
    next_midnight = (dt_pt + datetime.timedelta(days=1)).replace(
        hour=0, minute=0, second=5, microsecond=0
    )
    return max(60.0, next_midnight.timestamp() - current)


def parse_retry_after(
    raw: str | int | float | None,
    *,
    now_ts: float | None = None,
) -> float | None:
    """Parse numeric or RFC 9110 HTTP-date Retry-After into finite non-negative seconds."""
    if raw is None:
        return None
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        val = float(raw)
        if not math.isfinite(val) or val < 0:
            return None
        return val

    text = str(raw).strip()
    if not text:
        return None
    try:
        val = float(text)
    except ValueError:
        pass
    else:
        if not math.isfinite(val) or val < 0:
            return None
        return val

    try:
        dt = email.utils.parsedate_to_datetime(text)
    except (TypeError, ValueError, IndexError):
        return None
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    current = time.time() if now_ts is None else now_ts
    delta = dt.timestamp() - current
    if not math.isfinite(delta):
        return None
    return max(0.0, delta)


def _safe_nonneg_cost(value: float | int | None) -> float:
    if value is None or isinstance(value, bool):
        return 0.0
    val = float(value)
    if not math.isfinite(val) or val <= 0.0:
        return 0.0
    return val


def _validate_max_usd_budget(value: float | int | None) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("max_usd_budget must be a non-negative finite number or None.")
    budget = float(value)
    if not math.isfinite(budget) or budget < 0.0:
        raise ValueError("max_usd_budget must be a non-negative finite number or None.")
    return budget


def _full_jitter_backoff_seconds(
    *,
    consecutive_failures: int,
    base_seconds: float,
    cap_seconds: float,
    floor_seconds: float,
) -> float:
    exp = min(max(0, consecutive_failures - 1), 6)
    upper = min(cap_seconds, base_seconds * (2**exp))
    upper = max(floor_seconds, upper)
    return round(random.uniform(floor_seconds, upper), 3)


def _infer_provider_from_config(
    model_id: str,
    config: GatewayConfig,
    catalog_providers: dict[str, list[str]],
) -> str | None:
    available = {acc.provider for acc in config.accounts}
    if not available:
        return None

    if model_id in catalog_providers:
        for prov in catalog_providers[model_id]:
            if prov in available:
                return prov

    specs_map = config.providers or BUILTIN_PROVIDER_SPECS
    registry = ProviderRegistry(specs=specs_map)
    return registry.infer_provider(model_id, available)


_API_TOKEN_PUBLIC_COLUMN_NAMES: tuple[str, ...] = (
    "token_id",
    "name",
    "role",
    "lifetime_kind",
    "token_prefix",
    "ttl_seconds",
    "created_at",
    "expires_at",
    "revoked_at",
    "last_used_at",
    "created_by",
    "allowed_models_json",
    "allowed_providers_json",
    "allowed_mcp_tools_json",
    "dlp_enabled",
    "rpm_limit",
    "rpd_limit",
    "max_tokens_budget",
    "max_usd_budget",
    "cost_usd_used_total",
    "cost_usd_reserved_total",
    "tokens_used_total",
    "tokens_reserved_total",
    "requests_used_total",
    "metadata_json",
)
_API_TOKEN_PUBLIC_COLUMNS = ", ".join(_API_TOKEN_PUBLIC_COLUMN_NAMES)


def sqlite_ro_uri(sqlite_path: str) -> str:
    """Build a SQLite URI with mode=ro for read-only connections."""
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


def _decode_json_str_list(raw: Any) -> list[str] | None:
    if raw is None:
        return None
    if isinstance(raw, (list, tuple)):
        return [str(item) for item in raw]
    if isinstance(raw, str) and raw.strip():
        try:
            loaded = json.loads(raw)
        except json.JSONDecodeError:
            return None
        if isinstance(loaded, list):
            return [str(item) for item in loaded]
    return None


def _decode_json_dict(raw: Any) -> dict[str, Any] | None:
    if raw is None:
        return None
    if isinstance(raw, dict):
        return dict(raw)
    if isinstance(raw, str) and raw.strip():
        try:
            loaded = json.loads(raw)
        except json.JSONDecodeError:
            return None
        if isinstance(loaded, dict):
            return loaded
    return None


def _decode_json_list(raw: Any) -> list[Any]:
    if isinstance(raw, list):
        return list(raw)
    if isinstance(raw, str) and raw.strip():
        try:
            loaded = json.loads(raw)
        except json.JSONDecodeError:
            return []
        if isinstance(loaded, list):
            return loaded
    return []


def _serialize_batch_job_row(row: sqlite3.Row) -> dict[str, Any]:
    completed_at_raw = row["completed_at"]
    return {
        "batch_id": str(row["batch_id"]),
        "endpoint": str(row["endpoint"]),
        "model": str(row["model"]),
        "status": str(row["status"]),
        "requests": _decode_json_list(row["requests_json"]),
        "results": _decode_json_list(row["results_json"]),
        "error_text": str(row["error_text"] or ""),
        "created_by": str(row["created_by"] or ""),
        "created_at": float(row["created_at"]),
        "updated_at": float(row["updated_at"]),
        "completed_at": float(completed_at_raw) if completed_at_raw is not None else None,
        "total_requests": int(row["total_requests"] or 0),
        "completed_requests": int(row["completed_requests"] or 0),
        "failed_requests": int(row["failed_requests"] or 0),
    }


def _row_value(row: sqlite3.Row | dict[str, Any], key: str, default: Any = None) -> Any:
    if isinstance(row, dict):
        return row.get(key, default)
    return row[key] if key in row.keys() else default


def serialize_token_row(
    row: sqlite3.Row | dict[str, Any],
    *,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """Serialize an api_tokens row into public metadata without salt or token_hash."""
    current = time.time() if now_ts is None else now_ts
    expires_at = float(row["expires_at"]) if row["expires_at"] is not None else None
    revoked_at = float(row["revoked_at"]) if row["revoked_at"] is not None else None
    last_used_at = float(row["last_used_at"]) if row["last_used_at"] is not None else None
    ttl_seconds = int(row["ttl_seconds"]) if row["ttl_seconds"] is not None else None

    if revoked_at is not None:
        status = "revoked"
        remaining_seconds: int | None = None
    elif expires_at is not None and expires_at <= current:
        status = "expired"
        remaining_seconds = 0
    else:
        status = "active"
        remaining_seconds = max(0, round(expires_at - current)) if expires_at is not None else None

    allowed_models = _decode_json_str_list(_row_value(row, "allowed_models_json"))
    allowed_providers = _decode_json_str_list(_row_value(row, "allowed_providers_json"))
    allowed_mcp_tools = _decode_json_str_list(_row_value(row, "allowed_mcp_tools_json"))
    dlp_enabled_raw = _row_value(row, "dlp_enabled", 0)
    rpm_raw = _row_value(row, "rpm_limit")
    rpd_raw = _row_value(row, "rpd_limit")
    budget_raw = _row_value(row, "max_tokens_budget")
    max_usd_raw = _row_value(row, "max_usd_budget")
    cost_used_raw = _row_value(row, "cost_usd_used_total", 0.0)
    cost_reserved_raw = _row_value(row, "cost_usd_reserved_total", 0.0)
    tokens_used_raw = _row_value(row, "tokens_used_total", 0)
    tokens_reserved_raw = _row_value(row, "tokens_reserved_total", 0)
    reqs_used_raw = _row_value(row, "requests_used_total", 0)
    metadata = _decode_json_dict(_row_value(row, "metadata_json"))

    return {
        "token_id": str(row["token_id"]),
        "name": str(row["name"]),
        "role": str(row["role"]),
        "lifetime": str(row["lifetime_kind"]),
        "token_prefix": str(row["token_prefix"]),
        "ttl_seconds": ttl_seconds,
        "created_at": float(row["created_at"]),
        "expires_at": expires_at,
        "revoked_at": revoked_at,
        "last_used_at": last_used_at,
        "created_by": str(row["created_by"]),
        "status": status,
        "remaining_seconds": remaining_seconds,
        "allowed_models": allowed_models,
        "allowed_providers": allowed_providers,
        "allowed_mcp_tools": allowed_mcp_tools,
        "dlp_enabled": bool(dlp_enabled_raw),
        "rpm_limit": int(rpm_raw) if rpm_raw is not None else None,
        "rpd_limit": int(rpd_raw) if rpd_raw is not None else None,
        "max_tokens_budget": int(budget_raw) if budget_raw is not None else None,
        "max_usd_budget": float(max_usd_raw) if max_usd_raw is not None else None,
        "cost_usd_used_total": float(cost_used_raw or 0.0),
        "cost_usd_reserved_total": float(cost_reserved_raw or 0.0),
        "tokens_used_total": int(tokens_used_raw or 0),
        "tokens_reserved_total": int(tokens_reserved_raw or 0),
        "requests_used_total": int(reqs_used_raw or 0),
        "metadata": metadata,
    }


def _validate_token_request(
    *,
    name: str,
    role: str,
    lifetime_kind: str,
    ttl_seconds: int | None,
) -> tuple[str, str, str, int | None]:
    """Validate and normalize parameters for API token creation."""
    if not isinstance(name, str):
        raise ValueError("Token name must be a string.")
    clean_name = name.strip()
    if not (1 <= len(clean_name) <= 80):
        raise ValueError("Token name must be between 1 and 80 characters.")

    if role not in ("inference", "admin"):
        raise ValueError("Token role must be 'inference' or 'admin'.")

    if lifetime_kind not in ("short", "long"):
        raise ValueError("Token lifetime must be 'short' or 'long'.")

    if lifetime_kind == "short" and ttl_seconds is None:
        raise ValueError(
            f"Short-lived tokens require an integer ttl_seconds between "
            f"{SHORT_TOKEN_MIN_TTL_SECONDS} and {SHORT_TOKEN_MAX_TTL_SECONDS}."
        )

    if ttl_seconds is not None:
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int):
            raise ValueError("Token ttl_seconds must be an integer.")
        max_ttl = SHORT_TOKEN_MAX_TTL_SECONDS if lifetime_kind == "short" else LONG_TOKEN_MAX_TTL_SECONDS
        if not (SHORT_TOKEN_MIN_TTL_SECONDS <= ttl_seconds <= max_ttl):
            raise ValueError(
                f"{lifetime_kind}-lived token ttl_seconds must be between "
                f"{SHORT_TOKEN_MIN_TTL_SECONDS} and {max_ttl}."
            )

    return clean_name, role, lifetime_kind, ttl_seconds


@dataclass(slots=True)
class CandidateLease:
    """Active in-flight reservation for one (account, target_model) pair."""

    account: AccountSlot
    model: str
    spec: ModelQuotaSpec
    estimated_tokens: int
    lease_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    acquired_at: float = field(default_factory=time.time)
    expires_at: float = 0.0
    is_probe: bool = False


class QuotaLedger:
    """Single-writer SQLite WAL ledger with GCRA, lease reaper, and 3-state circuit breakers."""

    def __init__(
        self,
        sqlite_path: str = "data/gateway_quotas.db",
        *,
        event_bus: GatewayEventBus | None = None,
        lease_ttl_seconds: float = DEFAULT_LEASE_TTL_SECONDS,
    ) -> None:
        self._sqlite_path = sqlite_path
        self._event_bus = event_bus
        self._lease_ttl_seconds = max(0.01, float(lease_ttl_seconds))
        self._worker_id = f"{socket.gethostname()}:{os.getpid()}:{uuid.uuid4().hex[:8]}"
        self._pid = os.getpid()
        self._ttft_ewma_ms: dict[tuple[str, str, str], float] = {}
        self._nonstream_latency_ewma_ms: dict[tuple[str, str, str], float] = {}
        self._closed = False
        self._touch_lock = threading.Lock()
        self._last_token_touch: dict[str, tuple[float, float]] = {}
        self._pending_token_touches: dict[str, float] = {}
        self._last_touch_future: Future[None] | None = None
        self._next_lease_expiry_ts: float = float("inf")
        self._next_probe_expiry_ts: float = float("inf")
        self._next_res_expiry_ts: float = float("inf")
        self._next_tombstone_gc_ts: float = float("inf")
        self._ro_conn: sqlite3.Connection | None = None
        self._auth_ro_conn: sqlite3.Connection | None = None

        if sqlite_path != ":memory:" and not sqlite_path.startswith("file:"):
            Path(sqlite_path).parent.mkdir(parents=True, exist_ok=True)

        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="quota-sqlite")
        self._conn: sqlite3.Connection = self._executor.submit(self._init_sync).result()
        self._ro_executor: ThreadPoolExecutor | None = (
            None
            if self._is_memory_db()
            else ThreadPoolExecutor(max_workers=1, thread_name_prefix="quota-sqlite-ro")
        )
        self._auth_ro_executor: ThreadPoolExecutor | None = (
            None
            if self._is_memory_db()
            else ThreadPoolExecutor(max_workers=1, thread_name_prefix="quota-sqlite-auth-ro")
        )

    def _is_memory_db(self) -> bool:
        return (
            self._sqlite_path == ":memory:"
            or self._sqlite_path.startswith("file::memory:")
            or "mode=memory" in self._sqlite_path
        )

    def _init_sync(self) -> sqlite3.Connection:
        conn = _connect_sqlite_autocommit(self._sqlite_path)
        conn.row_factory = sqlite3.Row
        if not self._is_memory_db():
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA synchronous = NORMAL")
            conn.execute("PRAGMA journal_size_limit = 67108864")
        conn.execute("PRAGMA busy_timeout = 5000")
        conn.execute("PRAGMA temp_store = MEMORY")
        migrate_and_create_schema_sync(conn)
        self._refresh_reap_watermarks_sync(conn)
        return conn

    def close(self) -> None:
        """Flush pending token touches and close SQLite connections and executors."""
        if self._closed:
            return
        self._closed = True
        try:
            self._executor.submit(self._close_sync).result()
        finally:
            self._executor.shutdown(wait=True)
            if self._ro_executor is not None:
                try:
                    self._ro_executor.submit(self._close_ro_sync).result()
                finally:
                    self._ro_executor.shutdown(wait=True)
            if self._auth_ro_executor is not None:
                try:
                    self._auth_ro_executor.submit(self._close_auth_ro_sync).result()
                finally:
                    self._auth_ro_executor.shutdown(wait=True)

    def _close_sync(self) -> None:
        self._flush_pending_token_touches_tx_sync()
        self._conn.close()

    def _close_ro_sync(self) -> None:
        if self._ro_conn is not None:
            self._ro_conn.close()
            self._ro_conn = None

    def _close_auth_ro_sync(self) -> None:
        if self._auth_ro_conn is not None:
            self._auth_ro_conn.close()
            self._auth_ro_conn = None

    def _open_ro_conn_sync(self) -> sqlite3.Connection:
        ro_uri = sqlite_ro_uri(self._sqlite_path)
        conn = _connect_sqlite_autocommit(ro_uri, uri=True)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only = ON")
        conn.execute("PRAGMA busy_timeout = 5000")
        conn.execute("PRAGMA temp_store = MEMORY")
        return conn

    def _get_ro_conn_sync(self) -> sqlite3.Connection:
        if self._ro_conn is None:
            self._ro_conn = self._open_ro_conn_sync()
        return self._ro_conn

    def _get_auth_ro_conn_sync(self) -> sqlite3.Connection:
        if self._auth_ro_conn is None:
            self._auth_ro_conn = self._open_ro_conn_sync()
        return self._auth_ro_conn

    def _read_tx_sync(self, conn: sqlite3.Connection, fn: Callable[[sqlite3.Connection], _T]) -> _T:
        conn.execute("BEGIN DEFERRED")
        try:
            return fn(conn)
        finally:
            if conn.in_transaction:
                conn.execute("ROLLBACK")

    async def _run_read(self, fn: Callable[[sqlite3.Connection], _T]) -> _T:
        loop = asyncio.get_running_loop()
        if self._ro_executor is None:
            return await loop.run_in_executor(
                self._executor,
                lambda: self._read_tx_sync(self._conn, fn),
            )
        return await loop.run_in_executor(
            self._ro_executor,
            lambda: self._read_tx_sync(self._get_ro_conn_sync(), fn),
        )

    def _tx_sync(self, fn: Callable[[], _T]) -> _T:
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            result = fn()
        except BaseException:
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK")
            raise
        if self._conn.in_transaction:
            self._conn.execute("COMMIT")
        return result

    async def _run_db(self, fn: Callable[[], tuple[_T, list[tuple[str, dict[str, Any]]]]]) -> _T:
        loop = asyncio.get_running_loop()
        result, pending_events = await loop.run_in_executor(self._executor, lambda: self._tx_sync(fn))
        self._emit_events(pending_events)
        return result

    def _emit_events(self, pending_events: list[tuple[str, dict[str, Any]]]) -> None:
        if self._event_bus is None or not pending_events:
            return
        for event_type, kwargs in pending_events:
            self._event_bus.publish(event_type, **kwargs)

    def _refresh_lease_watermark_sync(self, conn: sqlite3.Connection | None = None) -> None:
        target = conn or self._conn
        row = target.execute("SELECT MIN(expires_at) AS m FROM inflight_leases").fetchone()
        self._next_lease_expiry_ts = float(row["m"]) if row is not None and row["m"] is not None else float("inf")

    def _refresh_probe_watermark_sync(self, conn: sqlite3.Connection | None = None) -> None:
        target = conn or self._conn
        row = target.execute(
            """
            SELECT MIN(
                CASE
                    WHEN probe_lease_id IS NULL OR probe_expires_at IS NULL THEN 0.0
                    ELSE probe_expires_at
                END
            ) AS m
            FROM circuit_breakers
            WHERE state = 'HALF_OPEN'
            """
        ).fetchone()
        self._next_probe_expiry_ts = float(row["m"]) if row is not None and row["m"] is not None else float("inf")

    def _refresh_res_watermark_sync(self, conn: sqlite3.Connection | None = None) -> None:
        target = conn or self._conn
        row = target.execute("SELECT MIN(expires_at) AS m FROM client_token_reservations").fetchone()
        self._next_res_expiry_ts = float(row["m"]) if row is not None and row["m"] is not None else float("inf")

    def _refresh_tombstone_watermark_sync(self, conn: sqlite3.Connection | None = None) -> None:
        target = conn or self._conn
        row = target.execute("SELECT MIN(reaped_at) AS m FROM reaped_leases").fetchone()
        if row is not None and row["m"] is not None:
            retention = max(86400.0, self._lease_ttl_seconds * 10.0)
            self._next_tombstone_gc_ts = float(row["m"]) + retention
        else:
            self._next_tombstone_gc_ts = float("inf")

    def _refresh_reap_watermarks_sync(self, conn: sqlite3.Connection | None = None) -> None:
        self._refresh_lease_watermark_sync(conn)
        self._refresh_probe_watermark_sync(conn)
        self._refresh_res_watermark_sync(conn)
        self._refresh_tombstone_watermark_sync(conn)

    def _needs_reap(self, now_ts: float) -> bool:
        return (
            now_ts >= self._next_lease_expiry_ts
            or now_ts >= self._next_probe_expiry_ts
            or now_ts >= self._next_res_expiry_ts
            or now_ts >= self._next_tombstone_gc_ts
        )

    def _refund_gcra_sync(
        self,
        *,
        provider: str,
        quota_group: str,
        model: str,
        spec: ModelQuotaSpec,
        estimated_tokens: int,
        now_ts: float,
    ) -> None:
        row = self._conn.execute(
            """
            SELECT rpm_tat, tpm_tat, last_used_at
            FROM gcra_state
            WHERE provider = ? AND quota_group = ? AND model = ?
            """,
            (provider, quota_group, model),
        ).fetchone()
        if row is None:
            return
        rpm_inc = GCRA_PERIOD_SECONDS / max(1, spec.rpm)
        tpm_inc = max(0, estimated_tokens) * (GCRA_PERIOD_SECONDS / max(1, spec.tpm))
        new_rpm_tat = max(now_ts, float(row["rpm_tat"]) - rpm_inc)
        new_tpm_tat = max(now_ts, float(row["tpm_tat"]) - tpm_inc)
        self._conn.execute(
            """
            UPDATE gcra_state
            SET rpm_tat = ?, tpm_tat = ?, updated_at = ?
            WHERE provider = ? AND quota_group = ? AND model = ?
            """,
            (new_rpm_tat, new_tpm_tat, now_ts, provider, quota_group, model),
        )

    def _reap_expired_sync(
        self,
        now_ts: float,
        config: GatewayConfig,
        events: list[tuple[str, dict[str, Any]]],
    ) -> None:
        if not self._needs_reap(now_ts):
            return

        reaped_lease_count = 0
        lease_was_due = now_ts >= self._next_lease_expiry_ts
        probe_was_due = now_ts >= self._next_probe_expiry_ts
        tombstone_was_due = now_ts >= self._next_tombstone_gc_ts
        res_was_due = now_ts >= self._next_res_expiry_ts

        if lease_was_due:
            expired_rows = self._conn.execute(
                """
                SELECT lease_id, provider, quota_group, model, account_id, estimated_tokens
                FROM inflight_leases
                WHERE expires_at <= ?
                """,
                (now_ts,),
            ).fetchall()

            for row in expired_rows:
                lease_id = str(row["lease_id"])
                provider = str(row["provider"])
                quota_group = str(row["quota_group"])
                model = str(row["model"])
                account_id = str(row["account_id"])
                est_tokens = int(row["estimated_tokens"])

                deleted = self._conn.execute(
                    "DELETE FROM inflight_leases WHERE lease_id = ?",
                    (lease_id,),
                ).rowcount
                if deleted == 0:
                    continue

                reaped_lease_count += 1
                self._conn.execute(
                    """
                    INSERT INTO reaped_leases (lease_id, reaped_at)
                    VALUES (?, ?)
                    ON CONFLICT(lease_id) DO UPDATE SET reaped_at = excluded.reaped_at
                    """,
                    (lease_id, now_ts),
                )

                spec = config.spec_for(provider, model)
                self._refund_gcra_sync(
                    provider=provider,
                    quota_group=quota_group,
                    model=model,
                    spec=spec,
                    estimated_tokens=est_tokens,
                    now_ts=now_ts,
                )
                events.append(
                    (
                        "lease_expired_reaped",
                        {
                            "provider": provider,
                            "account_id": account_id,
                            "quota_group": quota_group,
                            "resolved_model": model,
                            "reason": "lease_ttl_expired",
                        },
                    )
                )
            self._refresh_lease_watermark_sync(self._conn)

        if probe_was_due or reaped_lease_count > 0:
            stale_probes = self._conn.execute(
                """
                SELECT cb.provider, cb.quota_group, cb.model, cb.probe_lease_id
                FROM circuit_breakers AS cb
                WHERE cb.state = 'HALF_OPEN'
                  AND (
                      cb.probe_lease_id IS NULL
                      OR (cb.probe_expires_at IS NOT NULL AND cb.probe_expires_at <= ?)
                      OR NOT EXISTS (
                          SELECT 1 FROM inflight_leases AS il WHERE il.lease_id = cb.probe_lease_id
                      )
                  )
                """,
                (now_ts,),
            ).fetchall()

            for probe in stale_probes:
                prov = str(probe["provider"])
                qgroup = str(probe["quota_group"])
                model = str(probe["model"])
                self._conn.execute(
                    """
                    UPDATE circuit_breakers
                    SET state = 'OPEN',
                        open_until = ?,
                        probe_lease_id = NULL,
                        probe_expires_at = NULL
                    WHERE provider = ? AND quota_group = ? AND model = ? AND state = 'HALF_OPEN'
                    """,
                    (now_ts, prov, qgroup, model),
                )
                events.append(
                    (
                        "circuit_opened",
                        {
                            "provider": prov,
                            "quota_group": qgroup,
                            "resolved_model": model,
                            "circuit_state": "OPEN",
                            "reason": "stale_half_open_probe_reaped",
                        },
                    )
                )
            self._refresh_probe_watermark_sync(self._conn)

        if tombstone_was_due:
            tombstone_cutoff = now_ts - max(86400.0, self._lease_ttl_seconds * 10.0)
            self._conn.execute(
                "DELETE FROM reaped_leases WHERE reaped_at <= ?",
                (tombstone_cutoff,),
            )
            self._refresh_tombstone_watermark_sync(self._conn)
        elif reaped_lease_count > 0:
            self._refresh_tombstone_watermark_sync(self._conn)

        if res_was_due:
            self._reap_client_token_reservations_sync(now_ts)

    def _reap_client_token_reservations_sync(self, now_ts: float) -> None:
        if now_ts < self._next_res_expiry_ts:
            return
        expired = self._conn.execute(
            """
            SELECT reservation_id, token_id, estimated_tokens
            FROM client_token_reservations
            WHERE expires_at <= ?
            """,
            (now_ts,),
        ).fetchall()
        if not expired:
            self._refresh_res_watermark_sync(self._conn)
            return
        reclaimed_by_token: dict[str, int] = defaultdict(int)
        for row in expired:
            res_id = str(row["reservation_id"])
            tok_id = str(row["token_id"])
            est = max(0, int(row["estimated_tokens"] or 0))
            deleted = self._conn.execute(
                "DELETE FROM client_token_reservations WHERE reservation_id = ?",
                (res_id,),
            ).rowcount
            if deleted > 0 and est > 0:
                reclaimed_by_token[tok_id] += est
        for tok_id, reclaimed in reclaimed_by_token.items():
            self._conn.execute(
                """
                UPDATE api_tokens
                SET tokens_reserved_total = MAX(0, tokens_reserved_total - ?)
                WHERE token_id = ?
                """,
                (reclaimed, tok_id),
            )
        self._refresh_res_watermark_sync(self._conn)

    def _release_client_token_reservation_sync(
        self,
        *,
        token_id: str,
        reservation_id: str | None,
    ) -> None:
        if not reservation_id:
            return
        res_row = self._conn.execute(
            "SELECT token_id, estimated_tokens FROM client_token_reservations WHERE reservation_id = ?",
            (reservation_id,),
        ).fetchone()
        if res_row is None or str(res_row["token_id"]) != token_id:
            return
        deleted = self._conn.execute(
            "DELETE FROM client_token_reservations WHERE reservation_id = ?",
            (reservation_id,),
        ).rowcount
        if deleted <= 0:
            return
        est = max(0, int(res_row["estimated_tokens"] or 0))
        if est > 0:
            self._conn.execute(
                """
                UPDATE api_tokens
                SET tokens_reserved_total = MAX(0, tokens_reserved_total - ?)
                WHERE token_id = ?
                """,
                (est, token_id),
            )
        self._refresh_res_watermark_sync(self._conn)

    def _check_gcra_allowance(
        self,
        *,
        rpm_tat: float,
        tpm_tat: float,
        spec: ModelQuotaSpec,
        estimated_tokens: int,
        now_ts: float,
    ) -> tuple[bool, float, float, float]:
        rpm_inc = GCRA_PERIOD_SECONDS / max(1, spec.rpm)
        new_rpm_tat = max(rpm_tat, now_ts) + rpm_inc
        if new_rpm_tat > now_ts + GCRA_BURST_TOLERANCE_SECONDS + GCRA_EPSILON_SECONDS:
            return False, rpm_tat, tpm_tat, 1.0

        safe_tokens = max(0, estimated_tokens)
        tpm_inc = safe_tokens * (GCRA_PERIOD_SECONDS / max(1, spec.tpm))
        cold_tpm_bucket = tpm_tat <= now_ts + GCRA_EPSILON_SECONDS
        cold_tpm_cap = max(spec.tpm, min(spec.context_window, spec.tpm * 4))
        new_tpm_tat = max(tpm_tat, now_ts) + tpm_inc
        if cold_tpm_bucket:
            if safe_tokens > cold_tpm_cap:
                return False, rpm_tat, tpm_tat, 1.0
        elif new_tpm_tat > now_ts + GCRA_BURST_TOLERANCE_SECONDS + GCRA_EPSILON_SECONDS:
            return False, rpm_tat, tpm_tat, 1.0

        rpm_debt = max(0.0, rpm_tat - now_ts)
        rpm_ratio = min(1.0, rpm_debt / GCRA_BURST_TOLERANCE_SECONDS)
        return True, new_rpm_tat, new_tpm_tat, rpm_ratio

    def _compute_cold_ttft_baseline_ms(self) -> float:
        """Compute baseline cold-slot TTFT penalty using median observed warm TTFT (>=200ms)."""
        warm_values = [v for v in self._ttft_ewma_ms.values() if v > 0]
        if not warm_values:
            return 0.0
        median_warm = sorted(warm_values)[len(warm_values) // 2]
        return max(200.0, median_warm)

    def _score_bucket_from_state(
        self,
        *,
        provider: str,
        quota_group: str,
        model: str,
        spec: ModelQuotaSpec,
        estimated_tokens: int,
        now_ts: float,
        acct_cooldown: tuple[float, str] | None,
        cb: dict[str, Any],
        daily_reqs: int,
        in_flight: int,
        gcra: tuple[float, float, float],
        cold_baseline_ms: float | None = None,
    ) -> tuple[bool, bool, int, float, float, float, float, float, float]:
        if spec.rpm <= 0 or spec.tpm <= 0 or spec.rpd <= 0:
            return False, False, 0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0

        if acct_cooldown is not None and acct_cooldown[0] > now_ts:
            return False, False, 0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0

        cb_state = cb["state"]
        is_probe = False
        if cb_state == "HALF_OPEN":
            return False, False, 0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0
        if cb_state == "OPEN":
            if cb["open_until"] > now_ts:
                return False, False, 0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0
            is_probe = True

        if (daily_reqs + in_flight) >= spec.rpd:
            return False, False, 0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0

        rpm_tat, tpm_tat, last_used = gcra
        gcra_ok, new_rpm_tat, new_tpm_tat, rpm_ratio = self._check_gcra_allowance(
            rpm_tat=rpm_tat,
            tpm_tat=tpm_tat,
            spec=spec,
            estimated_tokens=estimated_tokens,
            now_ts=now_ts,
        )
        if not gcra_ok:
            return False, False, 0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0

        rpd_ratio = (daily_reqs + in_flight) / max(1, spec.rpd)
        bucket_key = (provider, quota_group, model)
        ewma_ms = self._ttft_ewma_ms.get(bucket_key)
        if ewma_ms is None or ewma_ms <= 0:
            ewma_ms = self._nonstream_latency_ewma_ms.get(bucket_key)
        if ewma_ms is not None and ewma_ms > 0:
            ttft_penalty = min(1.0, ewma_ms / 10000.0)
        else:
            effective_cold = (
                cold_baseline_ms
                if cold_baseline_ms is not None
                else self._compute_cold_ttft_baseline_ms()
            )
            ttft_penalty = min(1.0, effective_cold / 10000.0) if effective_cold > 0 else 0.0
        return (
            True,
            is_probe,
            in_flight,
            round(rpm_ratio, 4),
            round(rpd_ratio, 4),
            round(ttft_penalty, 4),
            last_used,
            new_rpm_tat,
            new_tpm_tat,
        )

    def _batch_get_account_cooldowns_sync(
        self,
        provider: str,
        quota_groups: list[str],
        now_ts: float,
    ) -> dict[str, tuple[float, str]]:
        result: dict[str, tuple[float, str]] = {}
        for idx in range(0, len(quota_groups), _SQLITE_IN_BATCH_SIZE):
            chunk = quota_groups[idx : idx + _SQLITE_IN_BATCH_SIZE]
            placeholders = ", ".join("?" for _ in chunk)
            rows = self._conn.execute(
                f"""
                SELECT quota_group, open_until, reason
                FROM account_cooldowns
                WHERE provider = ? AND quota_group IN ({placeholders})
                """,
                (provider, *chunk),
            ).fetchall()
            for row in rows:
                until = float(row["open_until"])
                if until > now_ts:
                    result[str(row["quota_group"])] = (until, str(row["reason"]))
        return result

    def _batch_prefetch_target_state_sync(
        self,
        *,
        provider: str,
        model: str,
        quota_groups: list[str],
        pt_date: str,
    ) -> tuple[
        dict[str, dict[str, Any]],
        dict[str, int],
        dict[str, int],
        dict[str, tuple[float, float, float]],
    ]:
        cb_map: dict[str, dict[str, Any]] = {}
        daily_map: dict[str, int] = {}
        inflight_map: dict[str, int] = {}
        gcra_map: dict[str, tuple[float, float, float]] = {}

        for idx in range(0, len(quota_groups), _SQLITE_IN_BATCH_SIZE):
            chunk = quota_groups[idx : idx + _SQLITE_IN_BATCH_SIZE]
            placeholders = ", ".join("?" for _ in chunk)

            for row in self._conn.execute(
                f"""
                SELECT quota_group, state, consecutive_failures, open_until, reason, probe_lease_id, probe_expires_at
                FROM circuit_breakers
                WHERE provider = ? AND model = ? AND quota_group IN ({placeholders})
                """,
                (provider, model, *chunk),
            ).fetchall():
                cb_map[str(row["quota_group"])] = {
                    "state": str(row["state"]),
                    "consecutive_failures": int(row["consecutive_failures"]),
                    "open_until": float(row["open_until"]),
                    "reason": str(row["reason"]),
                    "probe_lease_id": row["probe_lease_id"],
                    "probe_expires_at": float(row["probe_expires_at"]) if row["probe_expires_at"] is not None else None,
                }

            for row in self._conn.execute(
                f"""
                SELECT quota_group, requests
                FROM daily_usage
                WHERE provider = ? AND model = ? AND pt_date = ? AND quota_group IN ({placeholders})
                """,
                (provider, model, pt_date, *chunk),
            ).fetchall():
                daily_map[str(row["quota_group"])] = int(row["requests"])

            for row in self._conn.execute(
                f"""
                SELECT quota_group, COUNT(*) AS cnt
                FROM inflight_leases
                WHERE provider = ? AND model = ? AND quota_group IN ({placeholders})
                GROUP BY quota_group
                """,
                (provider, model, *chunk),
            ).fetchall():
                inflight_map[str(row["quota_group"])] = int(row["cnt"])

            for row in self._conn.execute(
                f"""
                SELECT quota_group, rpm_tat, tpm_tat, last_used_at
                FROM gcra_state
                WHERE provider = ? AND model = ? AND quota_group IN ({placeholders})
                """,
                (provider, model, *chunk),
            ).fetchall():
                gcra_map[str(row["quota_group"])] = (
                    float(row["rpm_tat"]),
                    float(row["tpm_tat"]),
                    float(row["last_used_at"]),
                )

        return cb_map, daily_map, inflight_map, gcra_map

    async def acquire_next_lease(
        self,
        *,
        targets: list[tuple[str, str]],
        config: GatewayConfig,
        estimated_tokens: int,
        excluded_pairs: set[tuple[str, str]] | None = None,
        lease_ttl_seconds: float | None = None,
        routing_strategy: str = "headroom",
        affinity_key: str | None = None,
        max_ttft_ms: float | None = None,
        cost_lookup: Callable[[str, str], float | None] | None = None,
    ) -> CandidateLease | None:
        """Select and atomically persist the highest-ranked eligible (account, model) lease."""
        normalized_strategy = (routing_strategy or "headroom").strip().lower()
        if normalized_strategy not in SUPPORTED_ROUTING_STRATEGIES:
            allowed = ", ".join(SUPPORTED_ROUTING_STRATEGIES)
            raise ValueError(
                f"Unsupported routing_strategy {routing_strategy!r}; expected one of: {allowed}."
            )
        excluded = excluded_pairs or set()
        effective_ttl = max(0.01, float(lease_ttl_seconds)) if lease_ttl_seconds is not None else self._lease_ttl_seconds

        def _op() -> tuple[CandidateLease | None, list[tuple[str, dict[str, Any]]]]:
            now_ts = time.time()
            pt_date = _pacific_date_str(now_ts)
            events: list[tuple[str, dict[str, Any]]] = []
            self._reap_expired_sync(now_ts, config, events)

            accounts_by_provider: dict[str, list[AccountSlot]] = defaultdict(list)
            for acc in config.accounts:
                if acc.enabled:
                    accounts_by_provider[acc.provider].append(acc)

            acct_cooldowns_by_provider: dict[str, dict[str, tuple[float, str]]] = {}
            default_cb: dict[str, Any] = {
                "state": "CLOSED",
                "consecutive_failures": 0,
                "open_until": 0.0,
                "reason": "",
                "probe_lease_id": None,
                "probe_expires_at": None,
            }

            cold_baseline_ms = self._compute_cold_ttft_baseline_ms()
            all_candidates: list[tuple[tuple[float, ...], AccountSlot, bool, float, float, str, str, Any]] = []

            for provider, model in targets:
                spec = config.spec_for(provider, model)
                if spec.rpm <= 0 or spec.tpm <= 0 or spec.rpd <= 0:
                    continue

                provider_accounts = accounts_by_provider.get(provider)
                if not provider_accounts:
                    continue

                eligible_accounts = [
                    acc for acc in provider_accounts if (acc.id, model) not in excluded
                ]
                if not eligible_accounts:
                    continue

                if provider not in acct_cooldowns_by_provider:
                    all_provider_groups = list(dict.fromkeys(acc.quota_group for acc in provider_accounts))
                    acct_cooldowns_by_provider[provider] = self._batch_get_account_cooldowns_sync(
                        provider, all_provider_groups, now_ts
                    )
                acct_cd_map = acct_cooldowns_by_provider[provider]

                quota_groups = list(dict.fromkeys(acc.quota_group for acc in eligible_accounts))
                cb_map, daily_map, inflight_map, gcra_map = self._batch_prefetch_target_state_sync(
                    provider=provider,
                    model=model,
                    quota_groups=quota_groups,
                    pt_date=pt_date,
                )

                bucket_scores: dict[str, tuple[bool, bool, int, float, float, float, float, float, float]] = {}
                for qgroup in quota_groups:
                    bucket_scores[qgroup] = self._score_bucket_from_state(
                        provider=provider,
                        quota_group=qgroup,
                        model=model,
                        spec=spec,
                        estimated_tokens=estimated_tokens,
                        now_ts=now_ts,
                        acct_cooldown=acct_cd_map.get(qgroup),
                        cb=cb_map.get(qgroup, default_cb),
                        daily_reqs=daily_map.get(qgroup, 0),
                        in_flight=inflight_map.get(qgroup, 0),
                        gcra=gcra_map.get(qgroup, (0.0, 0.0, 0.0)),
                        cold_baseline_ms=cold_baseline_ms,
                    )

                for account in eligible_accounts:
                    ok, is_probe, inflight_val, rpm_r, rpd_r, ttft_p, last_used, new_rpm_tat, new_tpm_tat = (
                        bucket_scores[account.quota_group]
                    )
                    if ok:
                        if normalized_strategy == "strict_priority":
                            score = (
                                1.0 if is_probe else 0.0,
                                float(account.priority),
                                float(inflight_val),
                                rpm_r,
                                rpd_r,
                                ttft_p,
                                last_used,
                            )
                        else:
                            score = (
                                1.0 if is_probe else 0.0,
                                float(inflight_val),
                                rpm_r,
                                rpd_r,
                                float(account.priority),
                                ttft_p,
                                last_used,
                            )
                        all_candidates.append((score, account, is_probe, new_rpm_tat, new_tpm_tat, provider, model, spec))

            if not all_candidates:
                return None, events

            if normalized_strategy in ("headroom", "strict_priority") and not affinity_key:
                all_candidates.sort(key=lambda item: item[0])
            else:
                # Rationale: Keep half-open probes strictly after healthy candidates, then apply
                # policy ranking (and tier-preserving affinity) within each group.
                non_probes = [item for item in all_candidates if not item[2]]
                probes = [item for item in all_candidates if item[2]]

                def _order_group(
                    group: list[tuple[Any, ...]],
                ) -> list[tuple[Any, ...]]:
                    if len(group) <= 1:
                        return group
                    meta_to_items: dict[tuple[str, str, str], list[tuple[Any, ...]]] = defaultdict(list)
                    metas: list[CandidateScoreMeta] = []
                    for item in group:
                        score, account, _is_probe, _rpm_t, _tpm_t, provider, model, _spec = item
                        inflight_val = score[1] if normalized_strategy != "strict_priority" else score[2]
                        rpm_r = score[2] if normalized_strategy != "strict_priority" else score[3]
                        rpd_r = score[3] if normalized_strategy != "strict_priority" else score[4]
                        ttft_p = score[5]
                        headroom_val = -(float(inflight_val) * 10.0 + float(rpm_r) + float(rpd_r))
                        est_cost = cost_lookup(provider, model) if cost_lookup is not None else None
                        ewma_val = None if ttft_p == float("inf") else float(ttft_p)
                        meta = CandidateScoreMeta(
                            account_id=account.id,
                            provider=provider,
                            model=model,
                            priority=int(account.priority),
                            is_free_tier=bool(account.is_free_tier),
                            estimated_cost_per_1m=est_cost,
                            ewma_ttft_ms=ewma_val,
                            headroom_score=headroom_val,
                        )
                        metas.append(meta)
                        meta_to_items[(account.id, provider, model)].append(item)
                    ranked_metas = rank_candidates(
                        metas,
                        strategy=normalized_strategy,
                        max_ttft_ms=max_ttft_ms,
                        affinity_key=affinity_key,
                    )
                    ordered: list[tuple[Any, ...]] = []
                    for meta in ranked_metas:
                        key = (meta.account_id, meta.provider, meta.model)
                        if meta_to_items[key]:
                            ordered.append(meta_to_items[key].pop(0))
                    return ordered

                all_candidates = _order_group(non_probes) + _order_group(probes)

            for _, best_account, is_probe, new_rpm_tat, new_tpm_tat, provider, model, spec in all_candidates:
                lease_id = uuid.uuid4().hex
                expires_at = now_ts + effective_ttl
                if is_probe:
                    claimed = self._conn.execute(
                        """
                        UPDATE circuit_breakers
                        SET state = 'HALF_OPEN',
                            probe_lease_id = ?,
                            probe_expires_at = ?
                        WHERE provider = ? AND quota_group = ? AND model = ?
                          AND state = 'OPEN' AND open_until <= ?
                        """,
                        (lease_id, expires_at, provider, best_account.quota_group, model, now_ts),
                    ).rowcount
                    if claimed != 1:
                        continue
                    self._next_probe_expiry_ts = min(self._next_probe_expiry_ts, expires_at)
                    events.append(
                        (
                            "circuit_half_open",
                            {
                                "provider": provider,
                                "account_id": best_account.id,
                                "quota_group": best_account.quota_group,
                                "resolved_model": model,
                                "circuit_state": "HALF_OPEN",
                                "reason": "probe_claimed",
                            },
                        )
                    )

                self._conn.execute(
                    """
                    INSERT INTO gcra_state (provider, quota_group, model, rpm_tat, tpm_tat, last_used_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(provider, quota_group, model)
                    DO UPDATE SET
                        rpm_tat = excluded.rpm_tat,
                        tpm_tat = excluded.tpm_tat,
                        last_used_at = excluded.last_used_at,
                        updated_at = excluded.updated_at
                    """,
                    (provider, best_account.quota_group, model, new_rpm_tat, new_tpm_tat, now_ts, now_ts),
                )
                self._conn.execute(
                    """
                    INSERT INTO inflight_leases (
                        lease_id, provider, quota_group, model, account_id,
                        worker_id, pid, estimated_tokens, acquired_at, heartbeat_at, expires_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        lease_id,
                        provider,
                        best_account.quota_group,
                        model,
                        best_account.id,
                        self._worker_id,
                        self._pid,
                        max(0, int(estimated_tokens)),
                        now_ts,
                        now_ts,
                        expires_at,
                    ),
                )
                self._next_lease_expiry_ts = min(self._next_lease_expiry_ts, expires_at)
                events.append(
                    (
                        "lease_acquired",
                        {
                            "provider": provider,
                            "account_id": best_account.id,
                            "quota_group": best_account.quota_group,
                            "resolved_model": model,
                            "circuit_state": "HALF_OPEN" if is_probe else "CLOSED",
                        },
                    )
                )
                return (
                    CandidateLease(
                        account=best_account,
                        model=model,
                        spec=spec,
                        estimated_tokens=estimated_tokens,
                        lease_id=lease_id,
                        acquired_at=now_ts,
                        expires_at=expires_at,
                        is_probe=is_probe,
                    ),
                    events,
                )

            return None, events

        return await self._run_db(_op)

    async def heartbeat_lease(
        self,
        lease: CandidateLease,
        *,
        lease_ttl_seconds: float | None = None,
        reservation_id: str | None = None,
    ) -> bool:
        """Extend an active lease's TTL, probe expiration, and optional client token reservation."""
        effective_ttl = max(0.01, float(lease_ttl_seconds)) if lease_ttl_seconds is not None else self._lease_ttl_seconds

        def _op() -> tuple[bool, list[tuple[str, dict[str, Any]]]]:
            now_ts = time.time()
            expires_at = now_ts + effective_ttl
            updated = self._conn.execute(
                """
                UPDATE inflight_leases
                SET heartbeat_at = ?, expires_at = ?
                WHERE lease_id = ?
                """,
                (now_ts, expires_at, lease.lease_id),
            ).rowcount
            if updated > 0:
                lease.expires_at = expires_at
                self._refresh_lease_watermark_sync(self._conn)
                probe_updated = self._conn.execute(
                    """
                    UPDATE circuit_breakers
                    SET probe_expires_at = ?
                    WHERE provider = ? AND quota_group = ? AND model = ?
                      AND state = 'HALF_OPEN' AND probe_lease_id = ?
                    """,
                    (
                        expires_at,
                        lease.account.provider,
                        lease.account.quota_group,
                        lease.model,
                        lease.lease_id,
                    ),
                ).rowcount
                if probe_updated > 0:
                    self._refresh_probe_watermark_sync(self._conn)
                if reservation_id:
                    res_updated = self._conn.execute(
                        """
                        UPDATE client_token_reservations
                        SET expires_at = ?
                        WHERE reservation_id = ?
                        """,
                        (expires_at, reservation_id),
                    ).rowcount
                    if res_updated > 0:
                        self._refresh_res_watermark_sync(self._conn)
            return updated > 0, []

        return await self._run_db(_op)

    async def commit_success(
        self,
        lease: CandidateLease,
        actual_tokens: int | None = None,
        *,
        ttft_ms: float | None = None,
        latency_ms: float | None = None,
        cost_usd: float = 0.0,
    ) -> None:
        """Idempotently release lease, reconcile TPM TAT, update RPD/cost, and close circuit breaker."""
        tokens = lease.estimated_tokens if actual_tokens is None or actual_tokens <= 0 else int(actual_tokens)
        safe_cost_usd = _safe_nonneg_cost(cost_usd)

        def _op() -> tuple[None, list[tuple[str, dict[str, Any]]]]:
            now_ts = time.time()
            pt_date = _pacific_date_str(now_ts)
            events: list[tuple[str, dict[str, Any]]] = []

            deleted = self._conn.execute(
                "DELETE FROM inflight_leases WHERE lease_id = ?",
                (lease.lease_id,),
            ).rowcount
            was_reaped = False
            if deleted == 0:
                reaped_deleted = self._conn.execute(
                    "DELETE FROM reaped_leases WHERE lease_id = ?",
                    (lease.lease_id,),
                ).rowcount
                if reaped_deleted == 0:
                    return None, events
                was_reaped = True
                self._refresh_tombstone_watermark_sync(self._conn)
            elif lease.expires_at <= self._next_lease_expiry_ts + 1e-6:
                self._refresh_lease_watermark_sync(self._conn)

            provider = lease.account.provider
            qgroup = lease.account.quota_group
            model = lease.model

            if was_reaped:
                if tokens > 0:
                    charge_tat = tokens * (GCRA_PERIOD_SECONDS / max(1, lease.spec.tpm))
                    row = self._conn.execute(
                        """
                        SELECT tpm_tat
                        FROM gcra_state
                        WHERE provider = ? AND quota_group = ? AND model = ?
                        """,
                        (provider, qgroup, model),
                    ).fetchone()
                    if row is not None:
                        new_tpm_tat = max(now_ts, float(row["tpm_tat"])) + charge_tat
                        self._conn.execute(
                            """
                            UPDATE gcra_state
                            SET tpm_tat = ?, updated_at = ?
                            WHERE provider = ? AND quota_group = ? AND model = ?
                            """,
                            (new_tpm_tat, now_ts, provider, qgroup, model),
                        )
                    else:
                        self._conn.execute(
                            """
                            INSERT INTO gcra_state (
                                provider, quota_group, model, rpm_tat, tpm_tat, last_used_at, updated_at
                            )
                            VALUES (?, ?, ?, ?, ?, ?, ?)
                            """,
                            (provider, qgroup, model, now_ts, now_ts + charge_tat, now_ts, now_ts),
                        )
            else:
                delta_tokens = tokens - lease.estimated_tokens
                if delta_tokens != 0:
                    row = self._conn.execute(
                        """
                        SELECT tpm_tat
                        FROM gcra_state
                        WHERE provider = ? AND quota_group = ? AND model = ?
                        """,
                        (provider, qgroup, model),
                    ).fetchone()
                    if row is not None:
                        delta_tat = delta_tokens * (GCRA_PERIOD_SECONDS / max(1, lease.spec.tpm))
                        new_tpm_tat = max(now_ts, float(row["tpm_tat"]) + delta_tat)
                        self._conn.execute(
                            """
                            UPDATE gcra_state
                            SET tpm_tat = ?, updated_at = ?
                            WHERE provider = ? AND quota_group = ? AND model = ?
                            """,
                            (new_tpm_tat, now_ts, provider, qgroup, model),
                        )

            self._conn.execute(
                """
                INSERT INTO daily_usage (provider, quota_group, model, pt_date, requests, tokens, cost_usd)
                VALUES (?, ?, ?, ?, 1, ?, ?)
                ON CONFLICT(provider, quota_group, model, pt_date)
                DO UPDATE SET
                    requests = requests + 1,
                    tokens = tokens + excluded.tokens,
                    cost_usd = cost_usd + excluded.cost_usd
                """,
                (provider, qgroup, model, pt_date, tokens, safe_cost_usd),
            )

            cb_row = self._conn.execute(
                """
                SELECT state, consecutive_failures, half_open_successes
                FROM circuit_breakers
                WHERE provider = ? AND quota_group = ? AND model = ?
                """,
                (provider, qgroup, model),
            ).fetchone()
            if cb_row is not None:
                prev_state = str(cb_row["state"])
                half_open_succ = int(cb_row["half_open_successes"]) + (1 if prev_state == "HALF_OPEN" else 0)
                self._conn.execute(
                    """
                    UPDATE circuit_breakers
                    SET state = 'CLOSED',
                        consecutive_failures = 0,
                        open_until = 0.0,
                        reason = '',
                        probe_lease_id = NULL,
                        probe_expires_at = NULL,
                        half_open_successes = ?
                    WHERE provider = ? AND quota_group = ? AND model = ?
                    """,
                    (half_open_succ, provider, qgroup, model),
                )
                if prev_state == "HALF_OPEN":
                    self._refresh_probe_watermark_sync(self._conn)
                if prev_state != "CLOSED":
                    events.append(
                        (
                            "circuit_closed",
                            {
                                "provider": provider,
                                "account_id": lease.account.id,
                                "quota_group": qgroup,
                                "resolved_model": model,
                                "circuit_state": "CLOSED",
                                "reason": "probe_succeeded" if prev_state == "HALF_OPEN" else "recovered",
                            },
                        )
                    )

            if ttft_ms is not None and math.isfinite(ttft_ms) and ttft_ms >= 0:
                key = (provider, qgroup, model)
                prev = self._ttft_ewma_ms.get(key)
                if prev is None:
                    self._ttft_ewma_ms[key] = float(ttft_ms)
                else:
                    alpha = 0.5 if float(ttft_ms) >= prev else 0.2
                    self._ttft_ewma_ms[key] = alpha * float(ttft_ms) + (1.0 - alpha) * prev
            elif latency_ms is not None and math.isfinite(latency_ms) and latency_ms >= 0:
                key = (provider, qgroup, model)
                prev_ns = self._nonstream_latency_ewma_ms.get(key)
                if prev_ns is None:
                    self._nonstream_latency_ewma_ms[key] = float(latency_ms)
                else:
                    alpha = 0.5 if float(latency_ms) >= prev_ns else 0.2
                    self._nonstream_latency_ewma_ms[key] = alpha * float(latency_ms) + (1.0 - alpha) * prev_ns

            events.append(
                (
                    "lease_committed",
                    {
                        "provider": provider,
                        "account_id": lease.account.id,
                        "quota_group": qgroup,
                        "resolved_model": model,
                        "total_tokens": tokens,
                        "ttft_ms": ttft_ms,
                        "circuit_state": "CLOSED",
                    },
                )
            )
            return None, events

        await self._run_db(_op)

    def _compute_failure_cooldown(
        self,
        *,
        provider: str,
        status_code: int,
        error_text: str,
        retry_after_seconds: float | str | None,
        account_wide: bool,
        consecutive_failures: int,
        now_ts: float,
    ) -> tuple[float, str, bool]:
        lower = error_text.lower()
        parsed_ra = parse_retry_after(retry_after_seconds, now_ts=now_ts)
        has_valid_ra = parsed_ra is not None and math.isfinite(parsed_ra) and parsed_ra > 0

        if status_code == 403 and is_model_scoped_403(error_text):
            return MODEL_ACCESS_403_COOLDOWN_SECONDS, "model_access_403", False

        if status_code in (401, 403):
            return AUTH_COOLDOWN_SECONDS, f"auth_{status_code}", True

        if is_per_account_model_404(status_code, error_text):
            return MODEL_UNAVAILABLE_404_COOLDOWN_SECONDS, "model_unavailable_404", False

        if status_code == 429:
            is_gemini_daily = provider == "gemini" and (
                "perday" in lower
                or "daily" in lower
                or "rpd" in lower
                or ("quota" in lower and "limit: 0" in lower)
            )
            if is_gemini_daily:
                return _seconds_until_pacific_midnight(now_ts), "rpd_or_zero_quota", account_wide
            if has_valid_ra and parsed_ra is not None:
                if provider == "gemini":
                    duration = min(max(parsed_ra, MIN_RETRY_AFTER_SECONDS), _seconds_until_pacific_midnight(now_ts))
                else:
                    duration = min(max(parsed_ra, MIN_RETRY_AFTER_SECONDS), MAX_NON_GEMINI_RETRY_AFTER_SECONDS)
                return duration, "rate_limit_retry_after", account_wide
            duration = _full_jitter_backoff_seconds(
                consecutive_failures=consecutive_failures,
                base_seconds=15.0,
                cap_seconds=300.0,
                floor_seconds=MIN_RETRY_AFTER_SECONDS,
            )
            return duration, "rate_limit_429", account_wide

        if status_code >= 500 or status_code == 0:
            if status_code in (503, 529) and has_valid_ra and parsed_ra is not None:
                if provider == "gemini":
                    duration = min(max(parsed_ra, MIN_RETRY_AFTER_SECONDS), _seconds_until_pacific_midnight(now_ts))
                else:
                    duration = min(max(parsed_ra, MIN_RETRY_AFTER_SECONDS), MAX_NON_GEMINI_RETRY_AFTER_SECONDS)
                return duration, f"upstream_{status_code}_retry_after", account_wide
            duration = _full_jitter_backoff_seconds(
                consecutive_failures=consecutive_failures,
                base_seconds=5.0,
                cap_seconds=120.0,
                floor_seconds=2.0,
            )
            return duration, f"upstream_{status_code}", account_wide

        if account_wide:
            if has_valid_ra and parsed_ra is not None:
                duration = min(max(parsed_ra, MIN_RETRY_AFTER_SECONDS), MAX_NON_GEMINI_RETRY_AFTER_SECONDS)
            else:
                duration = AUTH_COOLDOWN_SECONDS
            return duration, f"account_{status_code}", True

        return 0.0, "", False

    async def mark_failure(
        self,
        lease: CandidateLease,
        *,
        status_code: int,
        error_text: str = "",
        retry_after_seconds: float | str | None = None,
        account_wide: bool = False,
    ) -> float:
        """Idempotently release lease, refund GCRA TAT, and transition circuit breaker / account cooldown."""

        def _op() -> tuple[float, list[tuple[str, dict[str, Any]]]]:
            now_ts = time.time()
            events: list[tuple[str, dict[str, Any]]] = []
            deleted = self._conn.execute(
                "DELETE FROM inflight_leases WHERE lease_id = ?",
                (lease.lease_id,),
            ).rowcount
            was_reaped = False
            if deleted == 0:
                reaped_deleted = self._conn.execute(
                    "DELETE FROM reaped_leases WHERE lease_id = ?",
                    (lease.lease_id,),
                ).rowcount
                if reaped_deleted == 0:
                    return 0.0, events
                was_reaped = True
                self._refresh_tombstone_watermark_sync(self._conn)
            elif lease.expires_at <= self._next_lease_expiry_ts + 1e-6:
                self._refresh_lease_watermark_sync(self._conn)

            provider = lease.account.provider
            qgroup = lease.account.quota_group
            model = lease.model

            if not was_reaped:
                self._refund_gcra_sync(
                    provider=provider,
                    quota_group=qgroup,
                    model=model,
                    spec=lease.spec,
                    estimated_tokens=lease.estimated_tokens,
                    now_ts=now_ts,
                )

            existing_cb = self._conn.execute(
                """
                SELECT state, consecutive_failures, opened_at
                FROM circuit_breakers
                WHERE provider = ? AND quota_group = ? AND model = ?
                """,
                (provider, qgroup, model),
            ).fetchone()
            prev_failures = int(existing_cb["consecutive_failures"]) if existing_cb is not None else 0
            new_failures = prev_failures + 1

            duration, reason, effective_account_wide = self._compute_failure_cooldown(
                provider=provider,
                status_code=status_code,
                error_text=error_text,
                retry_after_seconds=retry_after_seconds,
                account_wide=account_wide,
                consecutive_failures=new_failures,
                now_ts=now_ts,
            )

            if duration <= 0.0:
                if existing_cb is not None and str(existing_cb["state"]) == "HALF_OPEN":
                    self._conn.execute(
                        """
                        UPDATE circuit_breakers
                        SET state = 'OPEN', open_until = ?, probe_lease_id = NULL, probe_expires_at = NULL
                        WHERE provider = ? AND quota_group = ? AND model = ?
                          AND probe_lease_id = ?
                        """,
                        (now_ts, provider, qgroup, model, lease.lease_id),
                    )
                    self._refresh_probe_watermark_sync(self._conn)
                return 0.0, events

            until = now_ts + duration
            if existing_cb is not None and str(existing_cb["state"]) == "OPEN" and float(existing_cb["opened_at"]) > 0:
                opened_at = float(existing_cb["opened_at"])
            else:
                opened_at = now_ts

            self._conn.execute(
                """
                INSERT INTO circuit_breakers (
                    provider, quota_group, model, state, consecutive_failures,
                    open_until, opened_at, last_failure_at, last_status_code,
                    reason, probe_lease_id, probe_expires_at, half_open_successes
                )
                VALUES (?, ?, ?, 'OPEN', ?, ?, ?, ?, ?, ?, NULL, NULL, 0)
                ON CONFLICT(provider, quota_group, model)
                DO UPDATE SET
                    state = 'OPEN',
                    consecutive_failures = excluded.consecutive_failures,
                    open_until = excluded.open_until,
                    opened_at = excluded.opened_at,
                    last_failure_at = excluded.last_failure_at,
                    last_status_code = excluded.last_status_code,
                    reason = excluded.reason,
                    probe_lease_id = NULL,
                    probe_expires_at = NULL,
                    half_open_successes = 0
                """,
                (
                    provider,
                    qgroup,
                    model,
                    new_failures,
                    until,
                    opened_at,
                    now_ts,
                    status_code,
                    reason,
                ),
            )
            if existing_cb is not None and str(existing_cb["state"]) == "HALF_OPEN":
                self._refresh_probe_watermark_sync(self._conn)
            events.append(
                (
                    "circuit_opened",
                    {
                        "provider": provider,
                        "account_id": lease.account.id,
                        "quota_group": qgroup,
                        "resolved_model": model,
                        "status_code": status_code,
                        "cooldown_seconds": round(duration, 2),
                        "circuit_state": "OPEN",
                        "reason": reason,
                    },
                )
            )

            if effective_account_wide:
                self._conn.execute(
                    """
                    INSERT INTO account_cooldowns (provider, quota_group, open_until, reason)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(provider, quota_group)
                    DO UPDATE SET
                        open_until = MAX(open_until, excluded.open_until),
                        reason = excluded.reason
                    """,
                    (provider, qgroup, until, reason),
                )
                events.append(
                    (
                        "account_cooldown",
                        {
                            "provider": provider,
                            "account_id": lease.account.id,
                            "quota_group": qgroup,
                            "status_code": status_code,
                            "cooldown_seconds": round(duration, 2),
                            "reason": reason,
                        },
                    )
                )

            return duration, events

        return await self._run_db(_op)

    async def release_without_commit(self, lease: CandidateLease) -> None:
        """Idempotently release an in-flight lease and refund GCRA reservation."""

        def _op() -> tuple[None, list[tuple[str, dict[str, Any]]]]:
            now_ts = time.time()
            events: list[tuple[str, dict[str, Any]]] = []
            deleted = self._conn.execute(
                "DELETE FROM inflight_leases WHERE lease_id = ?",
                (lease.lease_id,),
            ).rowcount
            if deleted == 0:
                reaped_del = self._conn.execute(
                    "DELETE FROM reaped_leases WHERE lease_id = ?",
                    (lease.lease_id,),
                ).rowcount
                if reaped_del > 0:
                    self._refresh_tombstone_watermark_sync(self._conn)
                return None, events
            if lease.expires_at <= self._next_lease_expiry_ts + 1e-6:
                self._refresh_lease_watermark_sync(self._conn)

            provider = lease.account.provider
            qgroup = lease.account.quota_group
            model = lease.model
            self._refund_gcra_sync(
                provider=provider,
                quota_group=qgroup,
                model=model,
                spec=lease.spec,
                estimated_tokens=lease.estimated_tokens,
                now_ts=now_ts,
            )
            cb_released = self._conn.execute(
                """
                UPDATE circuit_breakers
                SET state = 'OPEN',
                    open_until = ?,
                    probe_lease_id = NULL,
                    probe_expires_at = NULL
                WHERE provider = ? AND quota_group = ? AND model = ?
                  AND state = 'HALF_OPEN' AND probe_lease_id = ?
                """,
                (now_ts, provider, qgroup, model, lease.lease_id),
            ).rowcount
            if cb_released > 0:
                self._refresh_probe_watermark_sync(self._conn)
            events.append(
                (
                    "lease_released",
                    {
                        "provider": provider,
                        "account_id": lease.account.id,
                        "quota_group": qgroup,
                        "resolved_model": model,
                        "reason": "released_without_commit",
                    },
                )
            )
            return None, events

        await self._run_db(_op)

    def _active_tracked_models_sync(
        self,
        config: GatewayConfig,
        pt_date: str,
        catalog: Any | None = None,
    ) -> list[tuple[str, str]]:
        available_providers = {acc.provider for acc in config.accounts}
        pairs: set[tuple[str, str]] = set()
        catalog_providers: dict[str, list[str]] = {}

        if catalog is not None and hasattr(catalog, "list_openai_payload"):
            payload = catalog.list_openai_payload(config.accounts, [])
            for item in payload.get("data", []):
                if not isinstance(item, dict):
                    continue
                mid = str(item.get("id") or "").strip()
                if not mid:
                    continue
                provs = [str(p) for p in item.get("providers", []) if p in available_providers]
                if provs:
                    catalog_providers[mid] = provs
                    for prov in provs:
                        pairs.add((prov, mid))

        for model_id in config.model_limits:
            inferred = _infer_provider_from_config(model_id, config, catalog_providers)
            if inferred and inferred in available_providers:
                pairs.add((inferred, model_id))

        for sql, params in (
            ("SELECT DISTINCT provider, model FROM daily_usage WHERE pt_date = ?", (pt_date,)),
            ("SELECT DISTINCT provider, model FROM gcra_state", ()),
            ("SELECT DISTINCT provider, model FROM circuit_breakers", ()),
            ("SELECT DISTINCT provider, model FROM inflight_leases", ()),
        ):
            for row in self._conn.execute(sql, params):
                prov = str(row["provider"])
                if prov in available_providers:
                    pairs.add((prov, str(row["model"])))

        return sorted(pairs)

    async def snapshot(self, config: GatewayConfig, catalog: Any | None = None) -> dict[str, Any]:
        """Return redacted per-account and deduplicated pooled capacity metrics."""
        available_providers = {acc.provider for acc in config.accounts}
        base_pairs: set[tuple[str, str]] = set()
        catalog_providers: dict[str, list[str]] = {}

        if catalog is not None and hasattr(catalog, "list_openai_payload"):
            payload = catalog.list_openai_payload(config.accounts, [])
            for item in payload.get("data", []):
                if not isinstance(item, dict):
                    continue
                mid = str(item.get("id") or "").strip()
                if not mid:
                    continue
                provs = [str(p) for p in item.get("providers", []) if p in available_providers]
                if provs:
                    catalog_providers[mid] = provs
                    for prov in provs:
                        base_pairs.add((prov, mid))

        for model_id in config.model_limits:
            inferred = _infer_provider_from_config(model_id, config, catalog_providers)
            if inferred and inferred in available_providers:
                base_pairs.add((inferred, model_id))

        if self._needs_reap(time.time()):
            def _reap_op() -> tuple[None, list[tuple[str, dict[str, Any]]]]:
                reap_events: list[tuple[str, dict[str, Any]]] = []
                self._reap_expired_sync(time.time(), config, reap_events)
                return None, reap_events

            await self._run_db(_reap_op)

        default_cb: dict[str, Any] = {
            "state": "CLOSED",
            "consecutive_failures": 0,
            "open_until": 0.0,
            "last_status_code": 0,
            "reason": "",
        }

        def _read_op(conn: sqlite3.Connection) -> dict[str, Any]:
            now_ts = time.time()
            pt_date = _pacific_date_str(now_ts)
            tracked_pairs = set(base_pairs)
            daily_map: dict[tuple[str, str, str], tuple[int, int]] = {}
            gcra_map: dict[tuple[str, str, str], tuple[float, float]] = {}
            cb_map: dict[tuple[str, str, str], dict[str, Any]] = {}
            inflight_map: dict[tuple[str, str, str], int] = {}
            acct_cd_map: dict[tuple[str, str], tuple[float, str]] = {}

            for row in conn.execute(
                "SELECT provider, quota_group, model, requests, tokens FROM daily_usage WHERE pt_date = ?",
                (pt_date,),
            ).fetchall():
                prov = str(row["provider"])
                model = str(row["model"])
                daily_map[(prov, str(row["quota_group"]), model)] = (
                    int(row["requests"]),
                    int(row["tokens"]),
                )
                if prov in available_providers:
                    tracked_pairs.add((prov, model))

            for row in conn.execute(
                "SELECT provider, quota_group, model, rpm_tat, tpm_tat FROM gcra_state"
            ).fetchall():
                prov = str(row["provider"])
                model = str(row["model"])
                gcra_map[(prov, str(row["quota_group"]), model)] = (
                    float(row["rpm_tat"]),
                    float(row["tpm_tat"]),
                )
                if prov in available_providers:
                    tracked_pairs.add((prov, model))

            for row in conn.execute(
                """
                SELECT provider, quota_group, model, state, consecutive_failures,
                       open_until, last_status_code, reason
                FROM circuit_breakers
                """
            ).fetchall():
                prov = str(row["provider"])
                model = str(row["model"])
                cb_map[(prov, str(row["quota_group"]), model)] = {
                    "state": str(row["state"]),
                    "consecutive_failures": int(row["consecutive_failures"]),
                    "open_until": float(row["open_until"]),
                    "last_status_code": int(row["last_status_code"] or 0),
                    "reason": str(row["reason"] or ""),
                }
                if prov in available_providers:
                    tracked_pairs.add((prov, model))

            for row in conn.execute(
                """
                SELECT provider, quota_group, model, COUNT(*) AS cnt
                FROM inflight_leases
                GROUP BY provider, quota_group, model
                """
            ).fetchall():
                prov = str(row["provider"])
                model = str(row["model"])
                inflight_map[(prov, str(row["quota_group"]), model)] = int(row["cnt"])
                if prov in available_providers:
                    tracked_pairs.add((prov, model))

            for row in conn.execute(
                "SELECT provider, quota_group, open_until, reason FROM account_cooldowns"
            ).fetchall():
                until = float(row["open_until"])
                if until > now_ts:
                    acct_cd_map[(str(row["provider"]), str(row["quota_group"]))] = (
                        until,
                        str(row["reason"]),
                    )

            tracked_models = sorted(tracked_pairs)
            enabled_groups = {(acc.provider, acc.quota_group) for acc in config.accounts if acc.enabled}
            seen_pool_buckets: set[tuple[str, str, str]] = set()
            account_views: list[dict[str, Any]] = []
            pool_totals: dict[str, dict[str, int]] = {}

            for acc in config.accounts:
                model_views: dict[str, Any] = {}
                acct_cd = acct_cd_map.get((acc.provider, acc.quota_group))

                for provider, model in tracked_models:
                    if provider != acc.provider:
                        continue
                    spec = config.spec_for(provider, model)
                    bucket_key = (provider, acc.quota_group, model)
                    rpm_tat, tpm_tat = gcra_map.get(bucket_key, (0.0, 0.0))
                    daily_reqs, daily_tokens = daily_map.get(bucket_key, (0, 0))
                    in_flight = inflight_map.get(bucket_key, 0)
                    cb = cb_map.get(bucket_key, default_cb)

                    rpm_debt_sec = max(0.0, rpm_tat - now_ts)
                    emission_rpm = GCRA_PERIOD_SECONDS / max(1, spec.rpm)
                    rpm_rem_sec = max(0.0, GCRA_BURST_TOLERANCE_SECONDS - rpm_debt_sec)
                    remaining_rpm = min(
                        spec.rpm,
                        max(0, int(math.floor((rpm_rem_sec + GCRA_EPSILON_SECONDS) / emission_rpm))),
                    )
                    rpm_used = max(0, spec.rpm - remaining_rpm)

                    tpm_debt_sec = max(0.0, tpm_tat - now_ts)
                    tpm_used = max(0, int(round(tpm_debt_sec * (spec.tpm / GCRA_PERIOD_SECONDS))))
                    tpm_rem_sec = max(0.0, GCRA_BURST_TOLERANCE_SECONDS - tpm_debt_sec)
                    remaining_tpm = min(
                        spec.tpm,
                        max(0, int(math.floor(tpm_rem_sec * (spec.tpm / GCRA_PERIOD_SECONDS) + GCRA_EPSILON_SECONDS))),
                    )

                    remaining_rpd = max(0, spec.rpd - daily_reqs - in_flight)

                    model_open_until = cb["open_until"] if cb["state"] == "OPEN" and cb["open_until"] > now_ts else 0.0
                    acct_open_until = acct_cd[0] if acct_cd is not None else 0.0
                    effective_until = max(model_open_until, acct_open_until)
                    if effective_until > now_ts:
                        cooldown_seconds = round(effective_until - now_ts, 1)
                        if model_open_until >= acct_open_until and cb["reason"]:
                            cooldown_reason: str | None = cb["reason"]
                        else:
                            cooldown_reason = acct_cd[1] if acct_cd is not None else cb["reason"] or None
                    else:
                        cooldown_seconds = 0.0
                        cooldown_reason = None

                    model_views[model] = {
                        "rpm_used": rpm_used,
                        "rpm_limit": spec.rpm,
                        "rpm_remaining": remaining_rpm,
                        "tpm_used": tpm_used,
                        "tpm_limit": spec.tpm,
                        "tpm_remaining": remaining_tpm,
                        "rpd_used": daily_reqs,
                        "rpd_limit": spec.rpd,
                        "rpd_remaining": remaining_rpd,
                        "daily_tokens_used": daily_tokens,
                        "in_flight": in_flight,
                        "cooldown_seconds": cooldown_seconds,
                        "cooldown_reason": cooldown_reason,
                        "circuit_state": cb["state"],
                        "consecutive_failures": cb["consecutive_failures"],
                        "last_status_code": int(cb["last_status_code"]),
                        "last_failure_reason": str(cb["reason"]),
                    }

                    if (provider, acc.quota_group) in enabled_groups and bucket_key not in seen_pool_buckets:
                        seen_pool_buckets.add(bucket_key)
                        agg = pool_totals.setdefault(
                            model,
                            {
                                "rpm_limit": 0,
                                "rpm_remaining": 0,
                                "tpm_limit": 0,
                                "tpm_remaining": 0,
                                "rpd_limit": 0,
                                "rpd_remaining": 0,
                            },
                        )
                        agg["rpm_limit"] += spec.rpm
                        agg["tpm_limit"] += spec.tpm
                        agg["rpd_limit"] += spec.rpd
                        if cooldown_seconds == 0.0 and cb["state"] != "HALF_OPEN":
                            agg["rpm_remaining"] += remaining_rpm
                            agg["tpm_remaining"] += remaining_tpm
                            agg["rpd_remaining"] += remaining_rpd

                account_views.append(
                    {
                        "id": acc.id,
                        "provider": acc.provider,
                        "quota_group": acc.quota_group,
                        "masked_key": acc.masked_key,
                        "key_fingerprint": acc.key_fingerprint,
                        "enabled": acc.enabled,
                        "priority": acc.priority,
                        "models": model_views,
                    }
                )

            return {
                "pt_date": pt_date,
                "account_count": len(config.accounts),
                "pooled_models": pool_totals,
                "accounts": account_views,
            }

        return await self._run_read(_read_op)

    async def create_api_token(
        self,
        *,
        name: str,
        role: str = "inference",
        lifetime_kind: str = "short",
        ttl_seconds: int | None = 3600,
        created_by: str = "admin",
        allowed_models: list[str] | tuple[str, ...] | None = None,
        allowed_providers: list[str] | tuple[str, ...] | None = None,
        allowed_mcp_tools: list[str] | tuple[str, ...] | None = None,
        dlp_enabled: bool = False,
        rpm_limit: int | None = None,
        rpd_limit: int | None = None,
        max_tokens_budget: int | None = None,
        max_usd_budget: float | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Persist a salted SHA-256 dynamic API token and return public metadata, plaintext, and auth record."""
        valid_name, valid_role, valid_lifetime, valid_ttl = _validate_token_request(
            name=name,
            role=role,
            lifetime_kind=lifetime_kind,
            ttl_seconds=ttl_seconds,
        )
        constraints = normalize_token_constraints(
            allowed_models=allowed_models,
            allowed_providers=allowed_providers,
            rpm_limit=rpm_limit,
            rpd_limit=rpd_limit,
            max_tokens_budget=max_tokens_budget,
        )
        normalized_mcp_tools = _normalize_constraint_strings(
            allowed_mcp_tools,
            field_name="allowed_mcp_tools",
            lowercase=False,
            max_len=128,
        )
        if not isinstance(dlp_enabled, bool):
            raise ValueError("dlp_enabled must be a boolean.")
        clean_max_usd_budget = _validate_max_usd_budget(max_usd_budget)
        clean_metadata: dict[str, Any] | None = None
        if metadata is not None:
            if not isinstance(metadata, dict):
                raise ValueError("Token metadata must be a JSON object or None.")
            clean_metadata = dict(metadata)

        clean_created_by = (created_by or "admin").strip() if isinstance(created_by, str) else "admin"
        if not clean_created_by:
            clean_created_by = "admin"

        allowed_models_json = (
            json.dumps(list(constraints["allowed_models"]))
            if constraints["allowed_models"] is not None
            else None
        )
        allowed_providers_json = (
            json.dumps(list(constraints["allowed_providers"]))
            if constraints["allowed_providers"] is not None
            else None
        )
        allowed_mcp_tools_json = (
            json.dumps(list(normalized_mcp_tools))
            if normalized_mcp_tools is not None
            else None
        )
        metadata_json = json.dumps(clean_metadata) if clean_metadata is not None else None

        token_id = f"tok_{secrets.token_hex(6)}"
        plaintext, token_prefix, salt = generate_gateway_token_secret(valid_lifetime, token_id)
        token_hash = hash_dynamic_token(plaintext, salt)

        def _op() -> tuple[dict[str, Any], list[tuple[str, dict[str, Any]]]]:
            now_ts = time.time()
            expires_at = (now_ts + valid_ttl) if valid_ttl is not None else None
            self._conn.execute(
                """
                INSERT INTO api_tokens (
                    token_id, name, role, lifetime_kind, token_prefix, salt, token_hash,
                    ttl_seconds, created_at, expires_at, revoked_at, last_used_at, created_by,
                    allowed_models_json, allowed_providers_json, allowed_mcp_tools_json, dlp_enabled,
                    rpm_limit, rpd_limit,
                    max_tokens_budget, max_usd_budget, cost_usd_used_total, cost_usd_reserved_total,
                    tokens_used_total, tokens_reserved_total, requests_used_total, metadata_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0.0, 0.0, 0, 0, 0, ?)
                """,
                (
                    token_id,
                    valid_name,
                    valid_role,
                    valid_lifetime,
                    token_prefix,
                    salt,
                    token_hash,
                    valid_ttl,
                    now_ts,
                    expires_at,
                    clean_created_by,
                    allowed_models_json,
                    allowed_providers_json,
                    allowed_mcp_tools_json,
                    1 if dlp_enabled else 0,
                    constraints["rpm_limit"],
                    constraints["rpd_limit"],
                    constraints["max_tokens_budget"],
                    clean_max_usd_budget,
                    metadata_json,
                ),
            )
            row_data = {
                "token_id": token_id,
                "name": valid_name,
                "role": valid_role,
                "lifetime": valid_lifetime,
                "lifetime_kind": valid_lifetime,
                "token_prefix": token_prefix,
                "ttl_seconds": valid_ttl,
                "created_at": now_ts,
                "expires_at": expires_at,
                "revoked_at": None,
                "last_used_at": None,
                "created_by": clean_created_by,
                "allowed_models_json": allowed_models_json,
                "allowed_providers_json": allowed_providers_json,
                "allowed_mcp_tools_json": allowed_mcp_tools_json,
                "dlp_enabled": 1 if dlp_enabled else 0,
                "rpm_limit": constraints["rpm_limit"],
                "rpd_limit": constraints["rpd_limit"],
                "max_tokens_budget": constraints["max_tokens_budget"],
                "max_usd_budget": clean_max_usd_budget,
                "cost_usd_used_total": 0.0,
                "cost_usd_reserved_total": 0.0,
                "tokens_used_total": 0,
                "tokens_reserved_total": 0,
                "requests_used_total": 0,
                "metadata_json": metadata_json,
            }
            result = serialize_token_row(row_data, now_ts=now_ts)
            result["token"] = plaintext
            result["_auth_record"] = {
                "token_id": token_id,
                "role": valid_role,
                "salt": salt,
                "token_hash": token_hash,
                "expires_at": expires_at,
                "revoked_at": None,
                **constraints,
                "max_usd_budget": clean_max_usd_budget,
                "allowed_mcp_tools": normalized_mcp_tools,
                "dlp_enabled": dlp_enabled,
            }
            events = [
                (
                    "token.created",
                    {"reason": f"id={token_id} role={valid_role} lifetime={valid_lifetime}"},
                )
            ]
            return result, events

        return await self._run_db(_op)

    def _get_api_token_row_sync(self, token_id: str) -> sqlite3.Row | None:
        return self._conn.execute(
            f"""
            SELECT {_API_TOKEN_PUBLIC_COLUMNS}
            FROM api_tokens
            WHERE token_id = ?
            """,
            (token_id,),
        ).fetchone()

    async def list_api_tokens(self, *, include_revoked: bool = True) -> list[dict[str, Any]]:
        """List stored API tokens ordered newest-first without exposing salts or hashes."""
        with self._touch_lock:
            pending_fut = self._last_touch_future
        if pending_fut is not None and not pending_fut.done():
            try:
                await asyncio.shield(asyncio.wrap_future(pending_fut))
            except Exception:
                pass

        def _op(conn: sqlite3.Connection) -> list[dict[str, Any]]:
            now_ts = time.time()
            where_clause = "" if include_revoked else "WHERE revoked_at IS NULL"
            rows = conn.execute(
                f"""
                SELECT {_API_TOKEN_PUBLIC_COLUMNS}
                FROM api_tokens
                {where_clause}
                ORDER BY created_at DESC, rowid DESC
                """
            ).fetchall()
            return [serialize_token_row(row, now_ts=now_ts) for row in rows]

        return await self._run_read(_op)

    async def revoke_api_token(
        self,
        token_id: str,
        *,
        revoked_by: str = "admin",
    ) -> dict[str, Any] | None:
        """Idempotently revoke an API token in SQLite and return its serialized metadata."""
        clean_token_id = token_id.strip()
        if not clean_token_id:
            return None
        clean_revoked_by = (revoked_by or "admin").strip() if isinstance(revoked_by, str) else "admin"
        if not clean_revoked_by:
            clean_revoked_by = "admin"

        def _op() -> tuple[dict[str, Any] | None, list[tuple[str, dict[str, Any]]]]:
            now_ts = time.time()
            existing = self._get_api_token_row_sync(clean_token_id)
            if existing is None:
                return None, []

            events: list[tuple[str, dict[str, Any]]] = []
            if existing["revoked_at"] is None:
                self._conn.execute(
                    "UPDATE api_tokens SET revoked_at = ? WHERE token_id = ? AND revoked_at IS NULL",
                    (now_ts, clean_token_id),
                )
                updated = self._get_api_token_row_sync(clean_token_id)
                events.append(
                    (
                        "token.revoked",
                        {"reason": f"id={clean_token_id} by={clean_revoked_by}"},
                    )
                )
                target_row = updated if updated is not None else existing
            else:
                target_row = existing

            return serialize_token_row(target_row, now_ts=now_ts), events

        return await self._run_db(_op)

    def load_active_tokens_sync(self) -> list[dict[str, Any]]:
        """Load all unrevoked API token verification records synchronously on the SQLite executor."""
        if self._closed:
            return []

        def _op() -> list[dict[str, Any]]:
            rows = self._conn.execute(
                """
                SELECT token_id, role, salt, token_hash, expires_at, revoked_at,
                       allowed_models_json, allowed_providers_json, allowed_mcp_tools_json,
                       dlp_enabled, rpm_limit, rpd_limit, max_tokens_budget, max_usd_budget
                FROM api_tokens
                WHERE revoked_at IS NULL
                ORDER BY created_at DESC, rowid DESC
                """
            ).fetchall()
            records: list[dict[str, Any]] = []
            for row in rows:
                allowed_models = _decode_json_str_list(row["allowed_models_json"])
                allowed_providers = _decode_json_str_list(row["allowed_providers_json"])
                allowed_mcp_tools = _decode_json_str_list(row["allowed_mcp_tools_json"])
                records.append(
                    {
                        "token_id": str(row["token_id"]),
                        "role": str(row["role"]),
                        "salt": str(row["salt"]),
                        "token_hash": str(row["token_hash"]),
                        "expires_at": float(row["expires_at"]) if row["expires_at"] is not None else None,
                        "revoked_at": float(row["revoked_at"]) if row["revoked_at"] is not None else None,
                        "allowed_models": tuple(allowed_models) if allowed_models is not None else None,
                        "allowed_providers": tuple(allowed_providers) if allowed_providers is not None else None,
                        "allowed_mcp_tools": tuple(allowed_mcp_tools) if allowed_mcp_tools is not None else None,
                        "dlp_enabled": bool(row["dlp_enabled"]),
                        "rpm_limit": int(row["rpm_limit"]) if row["rpm_limit"] is not None else None,
                        "rpd_limit": int(row["rpd_limit"]) if row["rpd_limit"] is not None else None,
                        "max_tokens_budget": (
                            int(row["max_tokens_budget"]) if row["max_tokens_budget"] is not None else None
                        ),
                        "max_usd_budget": (
                            float(row["max_usd_budget"]) if row["max_usd_budget"] is not None else None
                        ),
                    }
                )
            return records

        try:
            return self._executor.submit(_op).result()
        except RuntimeError:
            return []

    def verify_and_record_dynamic_token_sync(self, plaintext_token: str) -> ClientPrincipal | None:
        """Verify a dynamic token against SQLite in constant time and update last_used_at."""
        if self._closed or not plaintext_token:
            return None
        token_id = extract_dynamic_token_id(plaintext_token)
        if token_id is None:
            return None

        def _op() -> ClientPrincipal | None:
            now_ts = time.time()
            row = self._conn.execute(
                """
                SELECT token_id, role, salt, token_hash, expires_at, revoked_at,
                       allowed_models_json, allowed_providers_json, allowed_mcp_tools_json,
                       dlp_enabled, rpm_limit, rpd_limit, max_tokens_budget, max_usd_budget
                FROM api_tokens
                WHERE token_id = ?
                """,
                (token_id,),
            ).fetchone()
            if row is None:
                return None
            candidate_hash = hash_dynamic_token(plaintext_token, str(row["salt"]))
            if not hmac.compare_digest(candidate_hash, str(row["token_hash"])):
                return None
            if row["revoked_at"] is not None:
                return None
            expires_at = float(row["expires_at"]) if row["expires_at"] is not None else None
            if expires_at is not None and expires_at <= now_ts:
                return None
            self._conn.execute(
                "UPDATE api_tokens SET last_used_at = ? WHERE token_id = ?",
                (now_ts, token_id),
            )
            now_mono = time.monotonic()
            with self._touch_lock:
                self._last_token_touch[token_id] = (now_mono, now_ts)
                self._pending_token_touches.pop(token_id, None)
            allowed_models = _decode_json_str_list(row["allowed_models_json"])
            allowed_providers = _decode_json_str_list(row["allowed_providers_json"])
            allowed_mcp_tools = _decode_json_str_list(row["allowed_mcp_tools_json"])
            return ClientPrincipal(
                key_id=token_id,
                role=str(row["role"]),
                expires_at=expires_at,
                allowed_models=tuple(allowed_models) if allowed_models is not None else None,
                allowed_providers=tuple(allowed_providers) if allowed_providers is not None else None,
                allowed_mcp_tools=tuple(allowed_mcp_tools) if allowed_mcp_tools is not None else None,
                dlp_enabled=bool(row["dlp_enabled"]),
                rpm_limit=int(row["rpm_limit"]) if row["rpm_limit"] is not None else None,
                rpd_limit=int(row["rpd_limit"]) if row["rpd_limit"] is not None else None,
                max_tokens_budget=(
                    int(row["max_tokens_budget"]) if row["max_tokens_budget"] is not None else None
                ),
                max_usd_budget=(
                    float(row["max_usd_budget"]) if row["max_usd_budget"] is not None else None
                ),
            )

        try:
            return self._executor.submit(_op).result()
        except RuntimeError:
            return None

    def get_dynamic_token_state_sync(self, token_id: str) -> tuple[float | None, float | None] | None:
        """Read current (revoked_at, expires_at) from SQLite without touching the writer thread."""
        if self._closed or not token_id:
            return None

        def _op(conn: sqlite3.Connection) -> tuple[float | None, float | None] | None:
            row = conn.execute(
                "SELECT revoked_at, expires_at FROM api_tokens WHERE token_id = ?",
                (token_id,),
            ).fetchone()
            if row is None:
                return None
            revoked_at = float(row["revoked_at"]) if row["revoked_at"] is not None else None
            expires_at = float(row["expires_at"]) if row["expires_at"] is not None else None
            return revoked_at, expires_at

        try:
            if self._auth_ro_executor is None:
                return self._executor.submit(lambda: _op(self._conn)).result()
            return self._auth_ro_executor.submit(lambda: _op(self._get_auth_ro_conn_sync())).result()
        except RuntimeError:
            return None

    async def check_and_reserve_client_token(
        self,
        *,
        principal: ClientPrincipal,
        estimated_tokens: int = 0,
        reservation_ttl_seconds: float | None = None,
    ) -> tuple[bool, dict[str, Any] | None]:
        """Atomically enforce per-token RPM, RPD, token budget, and USD budget limits."""
        if not principal.key_id.startswith("tok_"):
            return True, None
        principal_max_usd_budget = getattr(principal, "max_usd_budget", None)
        all_principal_limits_none = (
            principal.rpm_limit is None
            and principal.rpd_limit is None
            and principal.max_tokens_budget is None
            and principal_max_usd_budget is None
        )

        effective_res_ttl = (
            max(0.01, float(reservation_ttl_seconds))
            if reservation_ttl_seconds is not None
            else self._lease_ttl_seconds
        )

        def _op() -> tuple[tuple[bool, dict[str, Any] | None], list[tuple[str, dict[str, Any]]]]:
            now_ts = time.time()
            pt_date = _pacific_date_str(now_ts)
            self._reap_client_token_reservations_sync(now_ts)
            tok_row = self._conn.execute(
                """
                SELECT rpm_limit, rpd_limit, max_tokens_budget, max_usd_budget,
                       cost_usd_used_total, tokens_used_total, tokens_reserved_total,
                       revoked_at, expires_at
                FROM api_tokens
                WHERE token_id = ?
                """,
                (principal.key_id,),
            ).fetchone()
            if tok_row is None:
                if all_principal_limits_none:
                    return (True, None), []
                return (
                    False,
                    {"code": "invalid_api_key", "message": "Token has been revoked.", "status": 401},
                ), []
            if tok_row["revoked_at"] is not None:
                res: tuple[bool, dict[str, Any] | None] = (
                    False,
                    {"code": "invalid_api_key", "message": "Token has been revoked.", "status": 401},
                )
                return res, []
            exp = float(tok_row["expires_at"]) if tok_row["expires_at"] is not None else None
            if exp is not None and exp <= now_ts:
                res = (
                    False,
                    {"code": "invalid_api_key", "message": "Token has expired.", "status": 401},
                )
                return res, []

            rpm_limit = int(tok_row["rpm_limit"]) if tok_row["rpm_limit"] is not None else principal.rpm_limit
            rpd_limit = int(tok_row["rpd_limit"]) if tok_row["rpd_limit"] is not None else principal.rpd_limit
            budget_limit = (
                int(tok_row["max_tokens_budget"])
                if tok_row["max_tokens_budget"] is not None
                else principal.max_tokens_budget
            )
            usd_budget_limit = (
                float(tok_row["max_usd_budget"])
                if tok_row["max_usd_budget"] is not None
                else (float(principal_max_usd_budget) if principal_max_usd_budget is not None else None)
            )
            cost_usd_used_total = float(tok_row["cost_usd_used_total"] or 0.0)
            if usd_budget_limit is not None and cost_usd_used_total >= usd_budget_limit:
                err_info: dict[str, Any] = {
                    "code": "budget_exhausted",
                    "message": (
                        f"API token USD budget exhausted "
                        f"(${cost_usd_used_total:.6f}/${usd_budget_limit:.6f} used)."
                    ),
                    "status": 429,
                }
                return (False, err_info), [
                    ("token.rate_limited", {"reason": f"id={principal.key_id} code=budget_exhausted"})
                ]

            tokens_used_total = int(tok_row["tokens_used_total"] or 0)
            tokens_reserved_total = max(0, int(tok_row["tokens_reserved_total"] or 0))
            effective_used = tokens_used_total + tokens_reserved_total

            if budget_limit is not None and effective_used >= budget_limit:
                msg = (
                    f"API token budget exhausted ({tokens_used_total}/{budget_limit} tokens used, "
                    f"{tokens_reserved_total} reserved)."
                    if tokens_reserved_total > 0
                    else f"API token budget exhausted ({tokens_used_total}/{budget_limit} tokens used)."
                )
                err_info = {
                    "code": "token_budget_exceeded",
                    "message": msg,
                    "status": 429,
                }
                return (False, err_info), [
                    ("token.rate_limited", {"reason": f"id={principal.key_id} code=token_budget_exceeded"})
                ]

            usage_row = self._conn.execute(
                "SELECT requests FROM client_token_usage WHERE token_id = ? AND pt_date = ?",
                (principal.key_id, pt_date),
            ).fetchone()
            daily_reqs = int(usage_row["requests"]) if usage_row is not None else 0
            if rpd_limit is not None and daily_reqs >= rpd_limit:
                err_info = {
                    "code": "token_rpd_exceeded",
                    "message": f"API token daily request limit exceeded ({daily_reqs}/{rpd_limit} RPD).",
                    "status": 429,
                }
                return (False, err_info), [
                    ("token.rate_limited", {"reason": f"id={principal.key_id} code=token_rpd_exceeded"})
                ]

            new_rpm_tat: float | None = None
            if rpm_limit is not None:
                gcra_row = self._conn.execute(
                    "SELECT rpm_tat FROM client_token_gcra WHERE token_id = ?",
                    (principal.key_id,),
                ).fetchone()
                cur_tat = float(gcra_row["rpm_tat"]) if gcra_row is not None else 0.0
                emission = GCRA_PERIOD_SECONDS / max(1, rpm_limit)
                new_rpm_tat = max(cur_tat, now_ts) + emission
                if (new_rpm_tat - now_ts) > (GCRA_BURST_TOLERANCE_SECONDS + GCRA_EPSILON_SECONDS):
                    retry_after = max(1, math.ceil((new_rpm_tat - now_ts) - GCRA_BURST_TOLERANCE_SECONDS))
                    err_info = {
                        "code": "token_rpm_exceeded",
                        "message": f"API token rate limit exceeded ({rpm_limit} RPM).",
                        "retry_after": retry_after,
                        "status": 429,
                    }
                    return (False, err_info), [
                        ("token.rate_limited", {"reason": f"id={principal.key_id} code=token_rpm_exceeded"})
                    ]

            if new_rpm_tat is not None:
                self._conn.execute(
                    """
                    INSERT INTO client_token_gcra (token_id, rpm_tat, updated_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(token_id) DO UPDATE SET
                        rpm_tat = excluded.rpm_tat,
                        updated_at = excluded.updated_at
                    """,
                    (principal.key_id, new_rpm_tat, now_ts),
                )
            self._conn.execute(
                """
                INSERT INTO client_token_usage (token_id, pt_date, requests, tokens)
                VALUES (?, ?, 1, 0)
                ON CONFLICT(token_id, pt_date) DO UPDATE SET
                    requests = requests + 1
                """,
                (principal.key_id, pt_date),
            )

            reservation_id: str | None = None
            reserved_tokens = 0
            if budget_limit is not None:
                remaining_budget = max(0, budget_limit - effective_used)
                reserved_tokens = min(remaining_budget, max(1, int(estimated_tokens)))
                if reserved_tokens > 0:
                    reservation_id = uuid.uuid4().hex
                    res_expires_at = now_ts + effective_res_ttl
                    self._conn.execute(
                        """
                        INSERT INTO client_token_reservations (
                            reservation_id, token_id, estimated_tokens, expires_at
                        )
                        VALUES (?, ?, ?, ?)
                        """,
                        (reservation_id, principal.key_id, reserved_tokens, res_expires_at),
                    )
                    self._next_res_expiry_ts = min(self._next_res_expiry_ts, res_expires_at)
                    self._conn.execute(
                        """
                        UPDATE api_tokens
                        SET requests_used_total = requests_used_total + 1,
                            tokens_reserved_total = tokens_reserved_total + ?
                        WHERE token_id = ?
                        """,
                        (reserved_tokens, principal.key_id),
                    )
                else:
                    self._conn.execute(
                        "UPDATE api_tokens SET requests_used_total = requests_used_total + 1 WHERE token_id = ?",
                        (principal.key_id,),
                    )
            else:
                self._conn.execute(
                    "UPDATE api_tokens SET requests_used_total = requests_used_total + 1 WHERE token_id = ?",
                    (principal.key_id,),
                )

            return (
                True,
                {
                    "pt_date": pt_date,
                    "reservation_id": reservation_id,
                    "reserved_tokens": reserved_tokens,
                },
            ), []

        return await self._run_db(_op)

    async def rollback_client_token_reservation(
        self,
        *,
        token_id: str,
        pt_date: str | None = None,
        reservation_id: str | None = None,
        rollback_request_count: bool = True,
    ) -> None:
        """Roll back a client token budget reservation and optionally the request count."""
        if not token_id.startswith("tok_"):
            return
        if not rollback_request_count and not reservation_id:
            return
        resolved_date = pt_date or _pacific_date_str(time.time())

        def _op() -> tuple[None, list[tuple[str, dict[str, Any]]]]:
            self._release_client_token_reservation_sync(
                token_id=token_id,
                reservation_id=reservation_id,
            )
            if rollback_request_count:
                self._conn.execute(
                    """
                    UPDATE client_token_usage
                    SET requests = MAX(0, requests - 1)
                    WHERE token_id = ? AND pt_date = ?
                    """,
                    (token_id, resolved_date),
                )
                self._conn.execute(
                    """
                    UPDATE api_tokens
                    SET requests_used_total = MAX(0, requests_used_total - 1)
                    WHERE token_id = ?
                    """,
                    (token_id,),
                )
            return None, []

        await self._run_db(_op)

    async def record_client_token_usage(
        self,
        *,
        token_id: str,
        total_tokens: int,
        reservation_id: str | None = None,
        cost_usd: float = 0.0,
    ) -> None:
        """Atomically release any pre-debit reservation and record actual tokens and USD cost."""
        if not token_id.startswith("tok_"):
            return
        safe_tokens = max(0, int(total_tokens))
        safe_cost_usd = _safe_nonneg_cost(cost_usd)
        if safe_tokens == 0 and safe_cost_usd == 0.0 and not reservation_id:
            return

        def _op() -> tuple[None, list[tuple[str, dict[str, Any]]]]:
            self._release_client_token_reservation_sync(
                token_id=token_id,
                reservation_id=reservation_id,
            )
            if safe_tokens > 0 or safe_cost_usd > 0.0:
                if safe_tokens > 0:
                    pt_date = _pacific_date_str(time.time())
                    self._conn.execute(
                        """
                        INSERT INTO client_token_usage (token_id, pt_date, requests, tokens)
                        VALUES (?, ?, 0, ?)
                        ON CONFLICT(token_id, pt_date) DO UPDATE SET
                            tokens = tokens + excluded.tokens
                        """,
                        (token_id, pt_date, safe_tokens),
                    )
                self._conn.execute(
                    """
                    UPDATE api_tokens
                    SET tokens_used_total = tokens_used_total + ?,
                        cost_usd_used_total = cost_usd_used_total + ?
                    WHERE token_id = ?
                    """,
                    (safe_tokens, safe_cost_usd, token_id),
                )
            return None, []

        await self._run_db(_op)

    def apply_runtime_overrides_sync(self, config: GatewayConfig) -> None:
        """Apply persisted SQLite slot and limit overrides onto live GatewayConfig."""
        if self._closed:
            return

        def _op() -> None:
            slot_rows = self._conn.execute(
                "SELECT account_id, enabled, priority FROM slot_overrides"
            ).fetchall()
            slot_map = {str(r["account_id"]): r for r in slot_rows}
            for acc in config.accounts:
                override = slot_map.get(acc.id)
                if override is None:
                    continue
                if override["enabled"] is not None:
                    acc.enabled = bool(int(override["enabled"]))
                if override["priority"] is not None:
                    acc.priority = int(override["priority"])

            active_registry = (
                ProviderRegistry(specs=config.providers)
                if config.providers
                else ProviderRegistry.builtin()
            )
            limit_rows = self._conn.execute(
                "SELECT provider, model, rpm, tpm, rpd FROM limit_overrides"
            ).fetchall()
            for r in limit_rows:
                raw_prov = str(r["provider"]).strip().lower()
                prov = resolve_provider_alias(raw_prov, active_registry.specs_dict().keys())
                raw_model = str(r["model"] or "").strip()
                norm_model = active_registry.normalize_model(prov, raw_model) if raw_model else ""
                base = (
                    config.spec_for(prov, norm_model)
                    if norm_model
                    else (
                        config.providers[prov].defaults
                        if prov in config.providers
                        else config.provider_defaults.get(prov, ModelQuotaSpec())
                    )
                )
                updated = ModelQuotaSpec(
                    rpm=int(r["rpm"]) if r["rpm"] is not None else base.rpm,
                    tpm=int(r["tpm"]) if r["tpm"] is not None else base.tpm,
                    rpd=int(r["rpd"]) if r["rpd"] is not None else base.rpd,
                    context_window=base.context_window,
                )
                if norm_model:
                    config.provider_model_limits[(prov, norm_model)] = updated
                else:
                    config.provider_defaults[prov] = updated
                    if prov in config.providers:
                        config.providers[prov].defaults = updated

        try:
            self._executor.submit(_op).result()
        except RuntimeError:
            pass

    async def set_slot_override(
        self,
        *,
        config: GatewayConfig,
        account_id: str,
        enabled: bool | None = None,
        priority: int | None = None,
    ) -> dict[str, Any] | None:
        """Persist and apply a live enable/disable or priority override for an account slot."""
        clean_id = account_id.strip()
        target_acc = next((acc for acc in config.accounts if acc.id == clean_id), None)
        if target_acc is None:
            return None
        if enabled is None and priority is None:
            raise ValueError("Provide at least one of enabled or priority.")
        if priority is not None:
            if isinstance(priority, bool) or not isinstance(priority, int) or not (1 <= priority <= 100):
                raise ValueError("priority must be an integer between 1 and 100.")
        if enabled is not None and not isinstance(enabled, bool):
            raise ValueError("enabled must be a boolean.")

        new_enabled = enabled if enabled is not None else target_acc.enabled
        new_priority = priority if priority is not None else target_acc.priority

        def _op() -> tuple[dict[str, Any], list[tuple[str, dict[str, Any]]]]:
            now_ts = time.time()
            self._conn.execute(
                """
                INSERT INTO slot_overrides (account_id, enabled, priority, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(account_id) DO UPDATE SET
                    enabled = excluded.enabled,
                    priority = excluded.priority,
                    updated_at = excluded.updated_at
                """,
                (target_acc.id, 1 if new_enabled else 0, new_priority, now_ts),
            )
            target_acc.enabled = new_enabled
            target_acc.priority = new_priority
            payload = {
                "id": target_acc.id,
                "provider": target_acc.provider,
                "quota_group": target_acc.quota_group,
                "masked_key": target_acc.masked_key,
                "enabled": target_acc.enabled,
                "priority": target_acc.priority,
            }
            events = [
                (
                    "slot.updated",
                    {"provider": target_acc.provider, "account_id": target_acc.id, "reason": f"enabled={new_enabled} priority={new_priority}"},
                )
            ]
            return payload, events

        return await self._run_db(_op)

    async def set_limit_override(
        self,
        *,
        config: GatewayConfig,
        provider: str,
        model: str | None = None,
        rpm: int | None = None,
        tpm: int | None = None,
        rpd: int | None = None,
    ) -> dict[str, Any]:
        """Persist and apply a runtime RPM/TPM/RPD override for a provider or model."""
        if not isinstance(provider, str) or not provider.strip():
            raise ValueError("provider is required.")
        prov = resolve_provider_alias(provider, config.providers.keys())
        known_providers = set(config.providers.keys()) | set(config.provider_defaults.keys()) | {
            acc.provider for acc in config.accounts
        }
        if prov not in known_providers:
            raise ValueError(f"Unknown provider '{provider}'.")

        active_registry = (
            ProviderRegistry(specs=config.providers)
            if config.providers
            else ProviderRegistry.builtin()
        )
        raw_model = model.strip() if isinstance(model, str) and model.strip() else ""
        clean_model = active_registry.normalize_model(prov, raw_model) if raw_model else ""
        if rpm is None and tpm is None and rpd is None:
            raise ValueError("Provide at least one positive limit among rpm, tpm, or rpd.")
        for field_name, val in (("rpm", rpm), ("tpm", tpm), ("rpd", rpd)):
            if val is not None and (isinstance(val, bool) or not isinstance(val, int) or val < 1 or val > 100_000_000):
                raise ValueError(f"{field_name} must be an integer between 1 and 100000000.")

        base = (
            config.spec_for(prov, clean_model)
            if clean_model
            else (
                config.providers[prov].defaults
                if prov in config.providers
                else config.provider_defaults.get(prov, ModelQuotaSpec())
            )
        )
        new_rpm = rpm if rpm is not None else base.rpm
        new_tpm = tpm if tpm is not None else base.tpm
        new_rpd = rpd if rpd is not None else base.rpd
        updated_spec = ModelQuotaSpec(
            rpm=new_rpm,
            tpm=new_tpm,
            rpd=new_rpd,
            context_window=base.context_window,
        )
        scope_key = f"{prov}:{clean_model}"

        def _op() -> tuple[dict[str, Any], list[tuple[str, dict[str, Any]]]]:
            now_ts = time.time()
            self._conn.execute(
                """
                INSERT INTO limit_overrides (scope_key, provider, model, rpm, tpm, rpd, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(scope_key) DO UPDATE SET
                    rpm = excluded.rpm,
                    tpm = excluded.tpm,
                    rpd = excluded.rpd,
                    updated_at = excluded.updated_at
                """,
                (scope_key, prov, clean_model, new_rpm, new_tpm, new_rpd, now_ts),
            )
            if clean_model:
                config.provider_model_limits[(prov, clean_model)] = updated_spec
            else:
                config.provider_defaults[prov] = updated_spec
                if prov in config.providers:
                    config.providers[prov].defaults = updated_spec
            payload = {
                "provider": prov,
                "model": clean_model or None,
                "rpm": new_rpm,
                "tpm": new_tpm,
                "rpd": new_rpd,
                "context_window": updated_spec.context_window,
            }
            events = [
                (
                    "limits.updated",
                    {"provider": prov, "resolved_model": clean_model or None, "reason": f"rpm={new_rpm} tpm={new_tpm} rpd={new_rpd}"},
                )
            ]
            return payload, events

        return await self._run_db(_op)

    async def reset_circuit_breakers(
        self,
        *,
        provider: str | None = None,
        quota_group: str | None = None,
        model: str | None = None,
        known_providers: Iterable[str] | None = None,
    ) -> dict[str, int]:
        """Manually reset open/half-open circuit breakers and optional account cooldowns."""
        alias_scope = known_providers if known_providers is not None else BUILTIN_PROVIDER_SPECS.keys()
        clean_prov = resolve_provider_alias(provider, alias_scope) if provider and provider.strip() else None
        clean_group = quota_group.strip() if isinstance(quota_group, str) and quota_group.strip() else None
        clean_model = model.strip() if isinstance(model, str) and model.strip() else None

        clauses: list[str] = []
        params: list[Any] = []
        if clean_prov is not None:
            clauses.append("provider = ?")
            params.append(clean_prov)
        if clean_group is not None:
            clauses.append("quota_group = ?")
            params.append(clean_group)
        if clean_model is not None:
            clauses.append("model = ?")
            params.append(clean_model)

        where_cb = f"WHERE {' AND '.join(clauses)}" if clauses else ""

        acct_clauses: list[str] = []
        acct_params: list[Any] = []
        if clean_prov is not None:
            acct_clauses.append("provider = ?")
            acct_params.append(clean_prov)
        if clean_group is not None:
            acct_clauses.append("quota_group = ?")
            acct_params.append(clean_group)
        where_acct = f"WHERE {' AND '.join(acct_clauses)}" if acct_clauses else ""

        def _op() -> tuple[dict[str, int], list[tuple[str, dict[str, Any]]]]:
            cb_cursor = self._conn.execute(
                f"""
                UPDATE circuit_breakers
                SET state = 'CLOSED',
                    consecutive_failures = 0,
                    open_until = 0.0,
                    opened_at = 0.0,
                    last_failure_at = 0.0,
                    last_status_code = 0,
                    reason = '',
                    probe_lease_id = NULL,
                    probe_expires_at = NULL,
                    half_open_successes = 0
                {where_cb}
                """,
                tuple(params),
            )
            cleared_cooldowns = 0
            if clean_model is None:
                acct_cursor = self._conn.execute(
                    f"DELETE FROM account_cooldowns {where_acct}",
                    tuple(acct_params),
                )
                cleared_cooldowns = int(acct_cursor.rowcount or 0)
            reset_count = int(cb_cursor.rowcount or 0)
            if reset_count > 0:
                self._refresh_probe_watermark_sync(self._conn)
            events = [
                (
                    "circuit_closed",
                    {
                        "provider": clean_prov,
                        "quota_group": clean_group,
                        "resolved_model": clean_model,
                        "circuit_state": "CLOSED",
                        "reason": f"manual_reset circuits={reset_count} cooldowns={cleared_cooldowns}",
                    },
                )
            ]
            return {"reset_circuits": reset_count, "cleared_account_cooldowns": cleared_cooldowns}, events

        return await self._run_db(_op)

    def _flush_pending_token_touches_tx_sync(self) -> None:
        with self._touch_lock:
            if not self._pending_token_touches:
                return
            items = [(wall_ts, tok_id) for tok_id, wall_ts in self._pending_token_touches.items()]
            self._pending_token_touches.clear()

        def _write() -> None:
            self._conn.executemany(
                "UPDATE api_tokens SET last_used_at = ? WHERE token_id = ? AND revoked_at IS NULL",
                items,
            )

        try:
            self._tx_sync(_write)
        except sqlite3.Error:
            pass

    def touch_api_token_last_used(self, token_id: str, used_at: float | None = None) -> None:
        """Debounced best-effort update of last_used_at after cached token verification."""
        if self._closed or not token_id:
            return
        now_mono = time.monotonic()
        wall_ts = time.time() if used_at is None else float(used_at)
        should_flush = False
        with self._touch_lock:
            prev = self._last_token_touch.get(token_id)
            self._pending_token_touches[token_id] = wall_ts
            if prev is None or (now_mono - prev[0]) >= TOUCH_DEBOUNCE_SECONDS:
                self._last_token_touch[token_id] = (now_mono, wall_ts)
                should_flush = True
        if not should_flush:
            return
        try:
            fut = self._executor.submit(self._flush_pending_token_touches_tx_sync)
            with self._touch_lock:
                self._last_touch_future = fut
        except RuntimeError:
            pass

    async def record_admin_audit(
        self,
        *,
        actor: str,
        action: str,
        target: str,
        detail: dict[str, Any] | None = None,
        known_secrets: Iterable[str] = (),
        hmac_key: bytes | None = None,
    ) -> dict[str, Any]:
        """Append a secret-scrubbed, hash-chained entry to admin_audit_log."""
        secrets_tuple = tuple(known_secrets)

        def _op() -> tuple[dict[str, Any], list[tuple[str, dict[str, Any]]]]:
            last_row = self._conn.execute(
                "SELECT entry_hash FROM admin_audit_log ORDER BY id DESC LIMIT 1"
            ).fetchone()
            prev_hash = str(last_row["entry_hash"]) if last_row is not None else GENESIS_HASH
            record = prepare_audit_record(
                prev_hash=prev_hash,
                actor=actor,
                action=action,
                target=target,
                detail=detail,
                known_secrets=secrets_tuple,
                hmac_key=hmac_key,
            )
            cursor = self._conn.execute(
                """
                INSERT INTO admin_audit_log (
                    ts, actor, action, target, detail_json, prev_hash, entry_hash
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["ts"],
                    record["actor"],
                    record["action"],
                    record["target"],
                    record["detail_json"],
                    record["prev_hash"],
                    record["entry_hash"],
                ),
            )
            entry_id = int(cursor.lastrowid) if cursor.lastrowid is not None else 0
            return (
                {
                    "id": entry_id,
                    "ts": record["ts"],
                    "actor": record["actor"],
                    "action": record["action"],
                    "target": record["target"],
                    "detail_json": record["detail_json"],
                    "detail": _decode_json_dict(record["detail_json"]) or {},
                    "prev_hash": record["prev_hash"],
                    "entry_hash": record["entry_hash"],
                },
                [],
            )

        return await self._run_db(_op)

    async def list_admin_audit(self, *, limit: int = 100) -> list[dict[str, Any]]:
        """Return recent admin_audit_log entries ordered newest first."""
        safe_limit = max(1, min(1000, int(limit)))

        def _op(conn: sqlite3.Connection) -> list[dict[str, Any]]:
            rows = conn.execute(
                """
                SELECT id, ts, actor, action, target, detail_json, prev_hash, entry_hash
                FROM admin_audit_log
                ORDER BY id DESC
                LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()
            return [
                {
                    "id": int(row["id"]),
                    "ts": float(row["ts"]),
                    "actor": str(row["actor"]),
                    "action": str(row["action"]),
                    "target": str(row["target"]),
                    "detail_json": str(row["detail_json"]),
                    "detail": _decode_json_dict(row["detail_json"]) or {},
                    "prev_hash": str(row["prev_hash"]),
                    "entry_hash": str(row["entry_hash"]),
                }
                for row in rows
            ]

        return await self._run_read(_op)

    async def verify_admin_audit_chain(self, *, hmac_key: bytes | None = None) -> dict[str, Any]:
        """Verify hash-chain continuity across admin_audit_log in ascending id order."""

        def _op(conn: sqlite3.Connection) -> dict[str, Any]:
            rows = conn.execute(
                """
                SELECT id, ts, actor, action, target, detail_json, prev_hash, entry_hash
                FROM admin_audit_log
                ORDER BY id ASC
                """
            ).fetchall()
            entries = [
                {
                    "id": int(row["id"]),
                    "ts": float(row["ts"]),
                    "actor": str(row["actor"]),
                    "action": str(row["action"]),
                    "target": str(row["target"]),
                    "detail_json": str(row["detail_json"]),
                    "prev_hash": str(row["prev_hash"]),
                    "entry_hash": str(row["entry_hash"]),
                }
                for row in rows
            ]
            valid, failing_index = verify_audit_chain(entries, hmac_key=hmac_key)
            return {
                "valid": valid,
                "checked": len(entries),
                "failing_index": failing_index,
            }

        return await self._run_read(_op)

    async def create_batch_job(
        self,
        *,
        batch_id: str,
        endpoint: str,
        model: str,
        requests: list[dict[str, Any]],
        created_by: str = "",
    ) -> dict[str, Any]:
        """Persist a new queued batch job row and return its serialized representation."""
        clean_batch_id = batch_id.strip() if isinstance(batch_id, str) else ""
        clean_endpoint = endpoint.strip() if isinstance(endpoint, str) else ""
        clean_model = model.strip() if isinstance(model, str) else ""
        if not clean_batch_id:
            raise ValueError("batch_id must be a non-empty string.")
        if not clean_endpoint:
            raise ValueError("endpoint must be a non-empty string.")
        if not clean_model:
            raise ValueError("model must be a non-empty string.")
        requests_json = json.dumps(requests)
        total_requests = len(requests)
        clean_created_by = created_by.strip() if isinstance(created_by, str) else ""

        def _op() -> tuple[dict[str, Any], list[tuple[str, dict[str, Any]]]]:
            now_ts = time.time()
            self._conn.execute(
                """
                INSERT INTO batch_jobs (
                    batch_id, endpoint, model, status, requests_json, results_json,
                    error_text, created_by, created_at, updated_at, completed_at,
                    total_requests, completed_requests, failed_requests
                )
                VALUES (?, ?, ?, 'queued', ?, '[]', '', ?, ?, ?, NULL, ?, 0, 0)
                """,
                (
                    clean_batch_id,
                    clean_endpoint,
                    clean_model,
                    requests_json,
                    clean_created_by,
                    now_ts,
                    now_ts,
                    total_requests,
                ),
            )
            row = self._conn.execute(
                "SELECT * FROM batch_jobs WHERE batch_id = ?",
                (clean_batch_id,),
            ).fetchone()
            assert row is not None
            return _serialize_batch_job_row(row), []

        return await self._run_db(_op)

    async def get_batch_job(self, batch_id: str) -> dict[str, Any] | None:
        """Fetch a single batch job by batch_id, or None when absent."""
        clean_batch_id = batch_id.strip() if isinstance(batch_id, str) else ""
        if not clean_batch_id:
            return None

        def _op(conn: sqlite3.Connection) -> dict[str, Any] | None:
            row = conn.execute(
                "SELECT * FROM batch_jobs WHERE batch_id = ?",
                (clean_batch_id,),
            ).fetchone()
            if row is None:
                return None
            return _serialize_batch_job_row(row)

        return await self._run_read(_op)

    async def list_batch_jobs(self, *, limit: int = 50) -> list[dict[str, Any]]:
        """List recent batch jobs ordered newest first."""
        safe_limit = max(1, min(500, int(limit)))

        def _op(conn: sqlite3.Connection) -> list[dict[str, Any]]:
            rows = conn.execute(
                """
                SELECT * FROM batch_jobs
                ORDER BY created_at DESC, rowid DESC
                LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()
            return [_serialize_batch_job_row(row) for row in rows]

        return await self._run_read(_op)

    async def update_batch_job(
        self,
        batch_id: str,
        *,
        status: str,
        results: list[dict[str, Any]] | None = None,
        completed_requests: int | None = None,
        failed_requests: int | None = None,
        error_text: str | None = None,
        completed: bool = False,
    ) -> dict[str, Any] | None:
        """Update a batch job's status, progress counters, results, and optional completion time."""
        clean_batch_id = batch_id.strip() if isinstance(batch_id, str) else ""
        clean_status = status.strip() if isinstance(status, str) else ""
        if not clean_batch_id:
            return None
        if not clean_status:
            raise ValueError("status must be a non-empty string.")
        results_json = json.dumps(results) if results is not None else None

        def _op() -> tuple[dict[str, Any] | None, list[tuple[str, dict[str, Any]]]]:
            existing = self._conn.execute(
                "SELECT batch_id FROM batch_jobs WHERE batch_id = ?",
                (clean_batch_id,),
            ).fetchone()
            if existing is None:
                return None, []
            now_ts = time.time()
            assignments = ["status = ?", "updated_at = ?"]
            params: list[Any] = [clean_status, now_ts]
            if results_json is not None:
                assignments.append("results_json = ?")
                params.append(results_json)
            if completed_requests is not None:
                assignments.append("completed_requests = ?")
                params.append(max(0, int(completed_requests)))
            if failed_requests is not None:
                assignments.append("failed_requests = ?")
                params.append(max(0, int(failed_requests)))
            if error_text is not None:
                assignments.append("error_text = ?")
                params.append(str(error_text))
            if completed:
                assignments.append("completed_at = ?")
                params.append(now_ts)
            params.append(clean_batch_id)
            self._conn.execute(
                f"UPDATE batch_jobs SET {', '.join(assignments)} WHERE batch_id = ?",
                tuple(params),
            )
            updated = self._conn.execute(
                "SELECT * FROM batch_jobs WHERE batch_id = ?",
                (clean_batch_id,),
            ).fetchone()
            return (_serialize_batch_job_row(updated) if updated is not None else None), []

        return await self._run_db(_op)
