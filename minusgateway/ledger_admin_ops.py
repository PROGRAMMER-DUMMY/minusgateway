"""Pure admin, token serialization, batch job, and audit log helpers for QuotaLedger."""

from __future__ import annotations

import json
import math
import sqlite3
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Any
from urllib.parse import quote

from minusgateway.audit_log import (
    GENESIS_HASH,
    prepare_audit_record,
    verify_audit_chain,
)
from minusgateway.security import (
    LONG_TOKEN_MAX_TTL_SECONDS,
    SHORT_TOKEN_MAX_TTL_SECONDS,
    SHORT_TOKEN_MIN_TTL_SECONDS,
)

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


def _row_value(row: sqlite3.Row | dict[str, Any], key: str, default: Any = None) -> Any:
    if isinstance(row, dict):
        return row.get(key, default)
    return row[key] if key in row.keys() else default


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


def record_admin_audit_sync(
    conn: sqlite3.Connection,
    *,
    actor: str,
    action: str,
    target: str,
    detail: dict[str, Any] | None = None,
    known_secrets: Iterable[str] = (),
    hmac_key: bytes | None = None,
) -> dict[str, Any]:
    """Append a secret-scrubbed, hash-chained entry to admin_audit_log."""
    last_row = conn.execute(
        "SELECT entry_hash FROM admin_audit_log ORDER BY id DESC LIMIT 1"
    ).fetchone()
    prev_hash = str(last_row["entry_hash"]) if last_row is not None else GENESIS_HASH
    record = prepare_audit_record(
        prev_hash=prev_hash,
        actor=actor,
        action=action,
        target=target,
        detail=detail,
        known_secrets=tuple(known_secrets),
        hmac_key=hmac_key,
    )
    cursor = conn.execute(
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
    return {
        "id": entry_id,
        "ts": record["ts"],
        "actor": record["actor"],
        "action": record["action"],
        "target": record["target"],
        "detail_json": record["detail_json"],
        "detail": _decode_json_dict(record["detail_json"]) or {},
        "prev_hash": record["prev_hash"],
        "entry_hash": record["entry_hash"],
    }


def list_admin_audit_sync(
    conn: sqlite3.Connection,
    *,
    limit: int = 100,
) -> list[dict[str, Any]]:
    """Return recent admin_audit_log entries ordered newest first."""
    safe_limit = max(1, min(1000, int(limit)))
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


def verify_admin_audit_chain_sync(
    conn: sqlite3.Connection,
    *,
    hmac_key: bytes | None = None,
) -> dict[str, Any]:
    """Verify hash-chain continuity across admin_audit_log in ascending id order."""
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


def get_api_token_public_sync(
    conn: sqlite3.Connection,
    token_id: str,
) -> dict[str, Any] | None:
    """Fetch a single public (secret-free) api_tokens record by token_id."""
    clean_id = token_id.strip() if isinstance(token_id, str) else ""
    if not clean_id:
        return None
    cols = ", ".join(_API_TOKEN_PUBLIC_COLUMN_NAMES)
    row = conn.execute(
        f"SELECT {cols} FROM api_tokens WHERE token_id = ?",
        (clean_id,),
    ).fetchone()
    if row is None:
        return None
    return serialize_token_row(row)


def create_batch_job_sync(
    conn: sqlite3.Connection,
    *,
    batch_id: str,
    endpoint: str,
    model: str,
    requests_json: str,
    total_requests: int,
    created_by: str = "",
    org_id: str = "00000000-0000-0000-0000-000000000000",
    idempotency_key: str | None = None,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """Insert a queued batch job row and return its serialized representation."""
    ts = time.time() if now_ts is None else now_ts
    if idempotency_key:
        existing = conn.execute(
            "SELECT * FROM batch_jobs WHERE org_id = ? AND idempotency_key = ?",
            (org_id, idempotency_key),
        ).fetchone()
        if existing is not None:
            return _serialize_batch_job_row(existing)
    conn.execute(
        """
        INSERT INTO batch_jobs (
            batch_id, endpoint, model, status, requests_json, results_json,
            error_text, created_by, org_id, idempotency_key,
            created_at, updated_at, completed_at,
            total_requests, completed_requests, failed_requests
        )
        VALUES (?, ?, ?, 'queued', ?, '[]', '', ?, ?, ?, ?, ?, NULL, ?, 0, 0)
        """,
        (
            batch_id,
            endpoint,
            model,
            requests_json,
            created_by,
            org_id,
            idempotency_key,
            ts,
            ts,
            total_requests,
        ),
    )
    row = conn.execute(
        "SELECT * FROM batch_jobs WHERE batch_id = ?",
        (batch_id,),
    ).fetchone()
    assert row is not None
    return _serialize_batch_job_row(row)


def get_batch_job_sync(
    conn: sqlite3.Connection,
    batch_id: str,
    *,
    org_id: str | None = None,
    created_by: str | None = None,
) -> dict[str, Any] | None:
    """Fetch a single batch job by batch_id with optional tenant/owner scoping."""
    clean_batch_id = batch_id.strip() if isinstance(batch_id, str) else ""
    if not clean_batch_id:
        return None
    clauses = ["batch_id = ?"]
    params: list[Any] = [clean_batch_id]
    if org_id is not None:
        clauses.append("org_id = ?")
        params.append(org_id)
    if created_by is not None:
        clauses.append("created_by = ?")
        params.append(created_by)
    row = conn.execute(
        f"SELECT * FROM batch_jobs WHERE {' AND '.join(clauses)}",
        tuple(params),
    ).fetchone()
    if row is None:
        return None
    return _serialize_batch_job_row(row)


def list_batch_jobs_sync(
    conn: sqlite3.Connection,
    *,
    limit: int = 50,
    org_id: str | None = None,
    created_by: str | None = None,
) -> list[dict[str, Any]]:
    """List recent batch jobs ordered newest first with optional tenant/owner scoping."""
    safe_limit = max(1, min(500, int(limit)))
    clauses: list[str] = []
    params: list[Any] = []
    if org_id is not None:
        clauses.append("org_id = ?")
        params.append(org_id)
    if created_by is not None:
        clauses.append("created_by = ?")
        params.append(created_by)
    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(safe_limit)
    rows = conn.execute(
        f"""
        SELECT * FROM batch_jobs
        {where_sql}
        ORDER BY created_at DESC, rowid DESC
        LIMIT ?
        """,
        tuple(params),
    ).fetchall()
    return [_serialize_batch_job_row(row) for row in rows]


def update_batch_job_sync(
    conn: sqlite3.Connection,
    batch_id: str,
    *,
    status: str,
    results_json: str | None = None,
    completed_requests: int | None = None,
    failed_requests: int | None = None,
    error_text: str | None = None,
    completed: bool = False,
    now_ts: float | None = None,
) -> dict[str, Any] | None:
    """Update a batch job row and return the updated serialized record, or None if missing."""
    existing = conn.execute(
        "SELECT batch_id FROM batch_jobs WHERE batch_id = ?",
        (batch_id,),
    ).fetchone()
    if existing is None:
        return None
    ts = time.time() if now_ts is None else now_ts
    assignments = ["status = ?", "updated_at = ?"]
    params: list[Any] = [status, ts]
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
        params.append(ts)
    params.append(batch_id)
    conn.execute(
        f"UPDATE batch_jobs SET {', '.join(assignments)} WHERE batch_id = ?",
        tuple(params),
    )
    updated = conn.execute(
        "SELECT * FROM batch_jobs WHERE batch_id = ?",
        (batch_id,),
    ).fetchone()
    return _serialize_batch_job_row(updated) if updated is not None else None
