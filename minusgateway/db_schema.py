"""SQLite schema DDL and idempotent v1-to-v5 migrations for QuotaLedger."""

from __future__ import annotations

import re
import sqlite3
import time
from typing import Any

from minusgateway.providers.registry import NVIDIA_MODEL_PREFIXES

SCHEMA_VERSION = 6

_PROJECT_GROUP_RE = re.compile(r"^([a-z0-9_-]+?)-proj-\d+$", re.IGNORECASE)


def _infer_legacy_provider(quota_group: str, model: str) -> str:
    lower_model = model.lower()
    lower_group = quota_group.lower()
    if lower_model.startswith("models/") or lower_model.startswith(("gemini-", "gemma-")):
        return "gemini"
    if lower_model.startswith(NVIDIA_MODEL_PREFIXES):
        return "nvidia"
    if lower_model.endswith(":free"):
        return "openrouter"
    match = _PROJECT_GROUP_RE.match(lower_group)
    if match:
        return match.group(1)
    if lower_group.startswith("gemini"):
        return "gemini"
    if lower_group.startswith("nvidia"):
        return "nvidia"
    if lower_group.startswith("opencode"):
        return "opencode"
    if lower_group.startswith("openrouter"):
        return "openrouter"
    return "unknown"


def _parse_legacy_cooldown_status(reason: str) -> int:
    if reason.startswith("auth_"):
        suffix = reason[5:]
        if suffix.isdigit():
            return int(suffix)
    if reason.startswith("upstream_"):
        suffix = reason[9:]
        if suffix.isdigit():
            return int(suffix)
    return 429


def table_exists(conn: sqlite3.Connection, table_name: str) -> bool:
    """Return True when the given table exists in sqlite_master."""
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
        (table_name,),
    ).fetchone()
    return row is not None


def table_columns(conn: sqlite3.Connection, table_name: str) -> set[str]:
    """Return the set of column names for the given SQLite table."""
    rows = conn.execute(f"PRAGMA table_info({table_name})").fetchall()
    return {str(row[1]) for row in rows}


def _fetchall_dicts(conn: sqlite3.Connection, sql: str) -> list[dict[str, Any]]:
    cursor = conn.execute(sql)
    col_names = [str(desc[0]) for desc in (cursor.description or ())]
    return [dict(zip(col_names, row)) for row in cursor.fetchall()]


def create_v2_tables_sync(conn: sqlite3.Connection) -> None:
    """Create core schema v2 STRICT tables and indexes if missing."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS gcra_state (
            provider TEXT NOT NULL,
            quota_group TEXT NOT NULL,
            model TEXT NOT NULL,
            rpm_tat REAL NOT NULL DEFAULT 0.0,
            tpm_tat REAL NOT NULL DEFAULT 0.0,
            last_used_at REAL NOT NULL DEFAULT 0.0,
            updated_at REAL NOT NULL DEFAULT 0.0,
            PRIMARY KEY (provider, quota_group, model)
        ) STRICT
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS daily_usage (
            provider TEXT NOT NULL,
            quota_group TEXT NOT NULL,
            model TEXT NOT NULL,
            pt_date TEXT NOT NULL,
            requests INTEGER NOT NULL DEFAULT 0,
            tokens INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (provider, quota_group, model, pt_date)
        ) STRICT
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS inflight_leases (
            lease_id TEXT PRIMARY KEY,
            provider TEXT NOT NULL,
            quota_group TEXT NOT NULL,
            model TEXT NOT NULL,
            account_id TEXT NOT NULL,
            worker_id TEXT NOT NULL,
            pid INTEGER NOT NULL,
            estimated_tokens INTEGER NOT NULL,
            acquired_at REAL NOT NULL,
            heartbeat_at REAL NOT NULL,
            expires_at REAL NOT NULL
        ) STRICT
        """
    )
    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_inflight_bucket
        ON inflight_leases (provider, quota_group, model)
        """
    )
    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_inflight_expires
        ON inflight_leases (expires_at)
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS circuit_breakers (
            provider TEXT NOT NULL,
            quota_group TEXT NOT NULL,
            model TEXT NOT NULL,
            state TEXT NOT NULL CHECK(state IN ('CLOSED', 'OPEN', 'HALF_OPEN')),
            consecutive_failures INTEGER NOT NULL DEFAULT 0,
            open_until REAL NOT NULL DEFAULT 0.0,
            opened_at REAL NOT NULL DEFAULT 0.0,
            last_failure_at REAL NOT NULL DEFAULT 0.0,
            last_status_code INTEGER NOT NULL DEFAULT 0,
            reason TEXT NOT NULL DEFAULT '',
            probe_lease_id TEXT,
            probe_expires_at REAL,
            half_open_successes INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (provider, quota_group, model)
        ) STRICT
        """
    )
    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_circuit_breakers_half_open
        ON circuit_breakers (probe_expires_at)
        WHERE state = 'HALF_OPEN'
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS account_cooldowns (
            provider TEXT NOT NULL,
            quota_group TEXT NOT NULL,
            open_until REAL NOT NULL,
            reason TEXT NOT NULL,
            PRIMARY KEY (provider, quota_group)
        ) STRICT
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS api_tokens (
            token_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('inference', 'admin')),
            lifetime_kind TEXT NOT NULL CHECK(lifetime_kind IN ('short', 'long')),
            token_prefix TEXT NOT NULL,
            salt TEXT NOT NULL,
            token_hash TEXT NOT NULL,
            ttl_seconds INTEGER,
            created_at REAL NOT NULL,
            expires_at REAL,
            revoked_at REAL,
            last_used_at REAL,
            created_by TEXT NOT NULL,
            allowed_models_json TEXT,
            allowed_providers_json TEXT,
            allowed_mcp_tools_json TEXT,
            dlp_enabled INTEGER NOT NULL DEFAULT 0,
            rpm_limit INTEGER,
            rpd_limit INTEGER,
            max_tokens_budget INTEGER,
            tokens_used_total INTEGER NOT NULL DEFAULT 0,
            tokens_reserved_total INTEGER NOT NULL DEFAULT 0,
            requests_used_total INTEGER NOT NULL DEFAULT 0,
            metadata_json TEXT
        ) STRICT
        """
    )
    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_api_tokens_created
        ON api_tokens (created_at DESC)
        """
    )


def create_v3_tables_and_columns_sync(conn: sqlite3.Connection) -> None:
    """Add schema v3 api_tokens columns and token/override tables if missing."""
    token_cols = table_columns(conn, "api_tokens")
    alter_defs = (
        ("allowed_models_json", "TEXT"),
        ("allowed_providers_json", "TEXT"),
        ("rpm_limit", "INTEGER"),
        ("rpd_limit", "INTEGER"),
        ("max_tokens_budget", "INTEGER"),
        ("tokens_used_total", "INTEGER NOT NULL DEFAULT 0"),
        ("requests_used_total", "INTEGER NOT NULL DEFAULT 0"),
        ("metadata_json", "TEXT"),
    )
    for col_name, col_def in alter_defs:
        if col_name not in token_cols:
            conn.execute(f"ALTER TABLE api_tokens ADD COLUMN {col_name} {col_def}")

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS client_token_usage (
            token_id TEXT NOT NULL,
            pt_date TEXT NOT NULL,
            requests INTEGER NOT NULL DEFAULT 0,
            tokens INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (token_id, pt_date)
        ) STRICT
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS client_token_gcra (
            token_id TEXT PRIMARY KEY,
            rpm_tat REAL NOT NULL DEFAULT 0.0,
            updated_at REAL NOT NULL DEFAULT 0.0
        ) STRICT
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS slot_overrides (
            account_id TEXT PRIMARY KEY,
            enabled INTEGER,
            priority INTEGER,
            updated_at REAL NOT NULL DEFAULT 0.0
        ) STRICT
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS limit_overrides (
            scope_key TEXT PRIMARY KEY,
            provider TEXT NOT NULL,
            model TEXT NOT NULL DEFAULT '',
            rpm INTEGER,
            tpm INTEGER,
            rpd INTEGER,
            updated_at REAL NOT NULL DEFAULT 0.0
        ) STRICT
        """
    )


def create_v4_tables_and_columns_sync(conn: sqlite3.Connection) -> None:
    """Add schema v4 reservation and lease tombstone tables and columns if missing."""
    token_cols = table_columns(conn, "api_tokens")
    if "tokens_reserved_total" not in token_cols:
        conn.execute(
            "ALTER TABLE api_tokens ADD COLUMN tokens_reserved_total INTEGER NOT NULL DEFAULT 0"
        )

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS client_token_reservations (
            reservation_id TEXT PRIMARY KEY,
            token_id TEXT NOT NULL,
            estimated_tokens INTEGER NOT NULL,
            expires_at REAL NOT NULL
        ) STRICT
        """
    )
    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_client_token_res_expires
        ON client_token_reservations (expires_at)
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS reaped_leases (
            lease_id TEXT PRIMARY KEY,
            reaped_at REAL NOT NULL
        ) STRICT
        """
    )
    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_reaped_leases_at
        ON reaped_leases (reaped_at)
        """
    )


def create_v5_tables_and_columns_sync(conn: sqlite3.Connection) -> None:
    """Add schema v5 USD budget columns, daily cost tracking, audit log, and batch jobs."""
    token_cols = table_columns(conn, "api_tokens")
    token_alter_defs = (
        ("max_usd_budget", "REAL"),
        ("cost_usd_used_total", "REAL NOT NULL DEFAULT 0.0"),
        ("cost_usd_reserved_total", "REAL NOT NULL DEFAULT 0.0"),
    )
    for col_name, col_def in token_alter_defs:
        if col_name not in token_cols:
            conn.execute(f"ALTER TABLE api_tokens ADD COLUMN {col_name} {col_def}")

    daily_cols = table_columns(conn, "daily_usage")
    if "cost_usd" not in daily_cols:
        conn.execute("ALTER TABLE daily_usage ADD COLUMN cost_usd REAL NOT NULL DEFAULT 0.0")

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS admin_audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts REAL NOT NULL,
            actor TEXT NOT NULL,
            action TEXT NOT NULL,
            target TEXT NOT NULL,
            detail_json TEXT NOT NULL DEFAULT '{}',
            prev_hash TEXT NOT NULL,
            entry_hash TEXT NOT NULL
        ) STRICT
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS batch_jobs (
            batch_id TEXT PRIMARY KEY,
            endpoint TEXT NOT NULL,
            model TEXT NOT NULL,
            status TEXT NOT NULL,
            requests_json TEXT NOT NULL,
            results_json TEXT NOT NULL DEFAULT '[]',
            error_text TEXT NOT NULL DEFAULT '',
            created_by TEXT NOT NULL DEFAULT '',
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL,
            completed_at REAL,
            total_requests INTEGER NOT NULL DEFAULT 0,
            completed_requests INTEGER NOT NULL DEFAULT 0,
            failed_requests INTEGER NOT NULL DEFAULT 0
        ) STRICT
        """
    )
    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_batch_jobs_created
        ON batch_jobs (created_at DESC)
        """
    )


def create_v6_tables_and_columns_sync(conn: sqlite3.Connection) -> None:
    """Add schema v6 per-token MCP tool ACL and DLP policy columns if missing."""
    token_cols = table_columns(conn, "api_tokens")
    token_alter_defs = (
        ("allowed_mcp_tools_json", "TEXT"),
        ("dlp_enabled", "INTEGER NOT NULL DEFAULT 0"),
    )
    for col_name, col_def in token_alter_defs:
        if col_name not in token_cols:
            conn.execute(f"ALTER TABLE api_tokens ADD COLUMN {col_name} {col_def}")


def migrate_and_create_schema_sync(conn: sqlite3.Connection) -> None:
    """Create missing tables and atomically migrate schema through SCHEMA_VERSION."""
    user_version = int(conn.execute("PRAGMA user_version").fetchone()[0])
    if user_version >= SCHEMA_VERSION:
        create_v2_tables_sync(conn)
        create_v3_tables_and_columns_sync(conn)
        create_v4_tables_and_columns_sync(conn)
        create_v5_tables_and_columns_sync(conn)
        create_v6_tables_and_columns_sync(conn)
        return

    now_ts = time.time()
    conn.execute("BEGIN IMMEDIATE")
    try:
        legacy_daily_rows: list[tuple[str, str, str, str, int, int]] = []
        legacy_cooldowns: list[tuple[str, str, str, float, str]] = []
        if user_version < 2:
            if table_exists(conn, "daily_usage"):
                cols = table_columns(conn, "daily_usage")
                has_provider = "provider" in cols
                rows = _fetchall_dicts(conn, "SELECT * FROM daily_usage")
                for row in rows:
                    qgroup = str(row["quota_group"])
                    model = str(row["model"])
                    prov = (
                        str(row["provider"])
                        if has_provider
                        else _infer_legacy_provider(qgroup, model)
                    )
                    legacy_daily_rows.append(
                        (
                            prov,
                            qgroup,
                            model,
                            str(row["pt_date"]),
                            int(row["requests"] or 0),
                            int(row["tokens"] or 0),
                        )
                    )
                conn.execute("DROP TABLE daily_usage")

            if table_exists(conn, "cooldowns"):
                cols = table_columns(conn, "cooldowns")
                has_provider = "provider" in cols
                rows = _fetchall_dicts(conn, "SELECT * FROM cooldowns")
                for row in rows:
                    qgroup = str(row["quota_group"])
                    model = str(row["model"])
                    prov = (
                        str(row["provider"])
                        if has_provider
                        else _infer_legacy_provider(qgroup, model)
                    )
                    until = float(row["cooldown_until"])
                    if until > now_ts:
                        legacy_cooldowns.append((prov, qgroup, model, until, str(row["reason"])))
                conn.execute("DROP TABLE cooldowns")

        create_v2_tables_sync(conn)
        create_v3_tables_and_columns_sync(conn)
        create_v4_tables_and_columns_sync(conn)
        create_v5_tables_and_columns_sync(conn)
        create_v6_tables_and_columns_sync(conn)

        for prov, qgroup, model, pt_date, reqs, toks in legacy_daily_rows:
            conn.execute(
                """
                INSERT INTO daily_usage (provider, quota_group, model, pt_date, requests, tokens)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(provider, quota_group, model, pt_date)
                DO UPDATE SET
                    requests = requests + excluded.requests,
                    tokens = tokens + excluded.tokens
                """,
                (prov, qgroup, model, pt_date, reqs, toks),
            )

        for prov, qgroup, model, until, reason in legacy_cooldowns:
            status_code = _parse_legacy_cooldown_status(reason)
            conn.execute(
                """
                INSERT INTO circuit_breakers (
                    provider, quota_group, model, state, consecutive_failures,
                    open_until, opened_at, last_failure_at, last_status_code,
                    reason, probe_lease_id, probe_expires_at, half_open_successes
                )
                VALUES (?, ?, ?, 'OPEN', 1, ?, ?, ?, ?, ?, NULL, NULL, 0)
                ON CONFLICT(provider, quota_group, model)
                DO UPDATE SET
                    state = 'OPEN',
                    open_until = MAX(open_until, excluded.open_until),
                    reason = excluded.reason
                """,
                (prov, qgroup, model, until, now_ts, now_ts, status_code, reason),
            )
            if reason.startswith("auth_"):
                conn.execute(
                    """
                    INSERT INTO account_cooldowns (provider, quota_group, open_until, reason)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(provider, quota_group)
                    DO UPDATE SET open_until = MAX(open_until, excluded.open_until), reason = excluded.reason
                    """,
                    (prov, qgroup, until, reason),
                )

        conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    if conn.in_transaction:
        conn.execute("COMMIT")
