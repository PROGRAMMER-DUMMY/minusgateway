"""SQLite schema DDL and idempotent v1-to-v7 migrations for QuotaLedger."""

from __future__ import annotations

import re
import sqlite3
import time
from typing import Any

from minusgateway.providers.registry import NVIDIA_MODEL_PREFIXES

SCHEMA_VERSION = 7
DEFAULT_ORG_ID = "00000000-0000-0000-0000-000000000000"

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


def create_v7_tables_and_columns_sync(conn: sqlite3.Connection) -> None:
    """Add schema v7 multi-tenant, billing, outbox, audit, and batch claim tables and columns."""
    now_ts = time.time()

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS organizations (
            org_id TEXT PRIMARY KEY,
            slug TEXT NOT NULL UNIQUE,
            name TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'suspended', 'deleted')),
            metadata_json TEXT NOT NULL DEFAULT '{}',
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL
        ) STRICT
        """
    )
    conn.execute(
        """
        INSERT OR IGNORE INTO organizations (org_id, slug, name, status, metadata_json, created_at, updated_at)
        VALUES (?, 'default', 'Default Organization', 'active', '{}', ?, ?)
        """,
        (DEFAULT_ORG_ID, now_ts, now_ts),
    )

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS teams (
            team_id TEXT PRIMARY KEY,
            org_id TEXT NOT NULL,
            slug TEXT NOT NULL,
            name TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'suspended', 'deleted')),
            max_usd_budget_nanodollars INTEGER,
            metadata_json TEXT NOT NULL DEFAULT '{}',
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL,
            UNIQUE (org_id, slug),
            UNIQUE (org_id, team_id),
            FOREIGN KEY (org_id) REFERENCES organizations(org_id)
        ) STRICT
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS projects (
            project_id TEXT PRIMARY KEY,
            org_id TEXT NOT NULL,
            team_id TEXT NOT NULL,
            slug TEXT NOT NULL,
            name TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'suspended', 'deleted')),
            max_usd_budget_nanodollars INTEGER,
            metadata_json TEXT NOT NULL DEFAULT '{}',
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL,
            UNIQUE (org_id, slug),
            UNIQUE (org_id, project_id),
            FOREIGN KEY (org_id) REFERENCES organizations(org_id),
            FOREIGN KEY (org_id, team_id) REFERENCES teams(org_id, team_id)
        ) STRICT
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS budget_windows (
            window_id TEXT PRIMARY KEY,
            org_id TEXT NOT NULL,
            scope_type TEXT NOT NULL CHECK(scope_type IN ('org', 'team', 'project', 'token')),
            scope_id TEXT NOT NULL,
            window_kind TEXT NOT NULL CHECK(window_kind IN ('hourly', 'daily', 'weekly', 'monthly', 'total')),
            window_start REAL NOT NULL,
            window_end REAL NOT NULL,
            limit_nanodollars INTEGER,
            used_nanodollars INTEGER NOT NULL DEFAULT 0,
            reserved_nanodollars INTEGER NOT NULL DEFAULT 0,
            reset_policy TEXT NOT NULL DEFAULT 'calendar',
            updated_at REAL NOT NULL,
            UNIQUE (org_id, scope_type, scope_id, window_kind, window_start),
            FOREIGN KEY (org_id) REFERENCES organizations(org_id)
        ) STRICT
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS usage_ledger (
            entry_id TEXT PRIMARY KEY,
            org_id TEXT NOT NULL,
            team_id TEXT,
            project_id TEXT,
            token_id TEXT,
            request_id TEXT NOT NULL DEFAULT '',
            idempotency_key TEXT NOT NULL,
            provider TEXT NOT NULL,
            account_id TEXT NOT NULL DEFAULT '',
            model TEXT NOT NULL,
            prompt_tokens INTEGER NOT NULL DEFAULT 0,
            completion_tokens INTEGER NOT NULL DEFAULT 0,
            cached_tokens INTEGER NOT NULL DEFAULT 0,
            total_tokens INTEGER NOT NULL DEFAULT 0,
            cost_nanodollars INTEGER NOT NULL DEFAULT 0,
            billing_source TEXT NOT NULL DEFAULT 'upstream_pooled' CHECK(
                billing_source IN (
                    'upstream_pooled',
                    'upstream_byok',
                    'gateway_exact_cache',
                    'gateway_semantic_cache',
                    'batch_discount'
                )
            ),
            created_at REAL NOT NULL,
            UNIQUE (org_id, idempotency_key),
            FOREIGN KEY (org_id) REFERENCES organizations(org_id)
        ) STRICT
        """
    )
    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_usage_ledger_org_created
        ON usage_ledger (org_id, created_at DESC)
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS billing_events (
            event_id TEXT PRIMARY KEY,
            org_id TEXT NOT NULL,
            team_id TEXT,
            project_id TEXT,
            token_id TEXT,
            idempotency_key TEXT NOT NULL,
            event_type TEXT NOT NULL DEFAULT 'llm.usage',
            provider TEXT NOT NULL DEFAULT '',
            model TEXT NOT NULL DEFAULT '',
            input_tokens INTEGER NOT NULL DEFAULT 0,
            output_tokens INTEGER NOT NULL DEFAULT 0,
            cached_tokens INTEGER NOT NULL DEFAULT 0,
            cost_nanodollars INTEGER NOT NULL CHECK(cost_nanodollars >= 0),
            currency TEXT NOT NULL DEFAULT 'USD',
            billing_source TEXT NOT NULL CHECK(
                billing_source IN (
                    'upstream_pooled',
                    'upstream_byok',
                    'gateway_exact_cache',
                    'gateway_semantic_cache',
                    'batch_discount'
                )
            ),
            event_ts REAL NOT NULL,
            payload_json TEXT NOT NULL DEFAULT '{}',
            created_at REAL NOT NULL,
            UNIQUE (org_id, idempotency_key),
            FOREIGN KEY (org_id) REFERENCES organizations(org_id)
        ) STRICT
        """
    )
    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_billing_events_org_ts
        ON billing_events (org_id, event_ts DESC)
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS billing_outbox (
            outbox_id TEXT PRIMARY KEY,
            org_id TEXT NOT NULL,
            event_id TEXT NOT NULL,
            sink_name TEXT NOT NULL,
            idempotency_key TEXT NOT NULL,
            state TEXT NOT NULL DEFAULT 'PENDING' CHECK(
                state IN (
                    'PENDING',
                    'LEASED',
                    'RETRY_WAIT',
                    'DELIVERED_ACKED',
                    'DEAD_LETTER_MANUAL_REVIEW',
                    'EXPIRED_WINDOW'
                )
            ),
            attempt_count INTEGER NOT NULL DEFAULT 0,
            max_attempts INTEGER NOT NULL DEFAULT 10,
            next_attempt_at REAL NOT NULL,
            lease_owner TEXT,
            lease_expires_at REAL,
            event_ts REAL NOT NULL,
            payload_json TEXT NOT NULL DEFAULT '{}',
            last_error TEXT NOT NULL DEFAULT '',
            acked_at REAL,
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL,
            UNIQUE (sink_name, idempotency_key),
            FOREIGN KEY (org_id) REFERENCES organizations(org_id),
            FOREIGN KEY (event_id) REFERENCES billing_events(event_id)
        ) STRICT
        """
    )
    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_billing_outbox_claim
        ON billing_outbox (state, next_attempt_at, lease_expires_at)
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS batch_item_receipts (
            batch_id TEXT NOT NULL,
            custom_id TEXT NOT NULL,
            org_id TEXT NOT NULL,
            status TEXT NOT NULL CHECK(
                status IN ('pending', 'in_progress', 'completed', 'failed', 'cancelled')
            ),
            attempt_count INTEGER NOT NULL DEFAULT 0,
            result_json TEXT,
            error_text TEXT NOT NULL DEFAULT '',
            cost_nanodollars INTEGER NOT NULL DEFAULT 0,
            updated_at REAL NOT NULL,
            PRIMARY KEY (batch_id, custom_id),
            FOREIGN KEY (batch_id) REFERENCES batch_jobs(batch_id),
            FOREIGN KEY (org_id) REFERENCES organizations(org_id)
        ) STRICT
        """
    )

    token_cols = table_columns(conn, "api_tokens")
    token_alter_defs = (
        ("org_id", f"TEXT NOT NULL DEFAULT '{DEFAULT_ORG_ID}'"),
        ("team_id", "TEXT"),
        ("project_id", "TEXT"),
        ("scope_role", "TEXT NOT NULL DEFAULT 'member'"),
        ("cost_nanodollars_used_total", "INTEGER NOT NULL DEFAULT 0"),
        ("cost_nanodollars_reserved_total", "INTEGER NOT NULL DEFAULT 0"),
        ("rotated_from", "TEXT"),
        ("policy_version", "INTEGER NOT NULL DEFAULT 1"),
        ("idempotency_key", "TEXT"),
        ("allowed_mcp_servers_json", "TEXT"),
        ("mcp_server_tools_json", "TEXT"),
    )
    for col_name, col_def in token_alter_defs:
        if col_name not in token_cols:
            conn.execute(f"ALTER TABLE api_tokens ADD COLUMN {col_name} {col_def}")

    batch_cols = table_columns(conn, "batch_jobs")
    batch_alter_defs = (
        ("org_id", f"TEXT NOT NULL DEFAULT '{DEFAULT_ORG_ID}'"),
        ("team_id", "TEXT"),
        ("project_id", "TEXT"),
        ("idempotency_key", "TEXT"),
        ("upstream_batch_id", "TEXT"),
        ("storage_prefix", "TEXT NOT NULL DEFAULT ''"),
        ("lease_owner", "TEXT"),
        ("heartbeat_at", "REAL"),
        ("lease_expires_at", "REAL"),
        ("attempt_count", "INTEGER NOT NULL DEFAULT 0"),
        ("max_attempts", "INTEGER NOT NULL DEFAULT 3"),
        ("next_attempt_at", "REAL"),
    )
    for col_name, col_def in batch_alter_defs:
        if col_name not in batch_cols:
            conn.execute(f"ALTER TABLE batch_jobs ADD COLUMN {col_name} {col_def}")

    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_batch_jobs_org_created
        ON batch_jobs (org_id, created_at DESC)
        """
    )
    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_batch_jobs_claim
        ON batch_jobs (status, next_attempt_at, lease_expires_at)
        """
    )
    conn.execute(
        """
        CREATE UNIQUE INDEX IF NOT EXISTS idx_batch_jobs_org_idem
        ON batch_jobs (org_id, idempotency_key)
        WHERE idempotency_key IS NOT NULL
        """
    )

    audit_cols = table_columns(conn, "admin_audit_log")
    audit_alter_defs = (
        ("org_id", f"TEXT NOT NULL DEFAULT '{DEFAULT_ORG_ID}'"),
        ("request_id", "TEXT NOT NULL DEFAULT ''"),
        ("seq_no", "INTEGER"),
    )
    for col_name, col_def in audit_alter_defs:
        if col_name not in audit_cols:
            conn.execute(f"ALTER TABLE admin_audit_log ADD COLUMN {col_name} {col_def}")


def migrate_and_create_schema_sync(conn: sqlite3.Connection) -> None:
    """Create missing tables and atomically migrate schema through SCHEMA_VERSION."""
    user_version = int(conn.execute("PRAGMA user_version").fetchone()[0])
    if user_version >= SCHEMA_VERSION:
        create_v2_tables_sync(conn)
        create_v3_tables_and_columns_sync(conn)
        create_v4_tables_and_columns_sync(conn)
        create_v5_tables_and_columns_sync(conn)
        create_v6_tables_and_columns_sync(conn)
        create_v7_tables_and_columns_sync(conn)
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
        create_v7_tables_and_columns_sync(conn)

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
