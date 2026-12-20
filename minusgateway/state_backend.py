"""Pluggable distributed state backend protocol, SQLite adapter, Redis adapter, and Postgres v7 DDL."""

from __future__ import annotations

import asyncio
import dataclasses
import inspect
import json
import math
import random
import re
import time
from collections import OrderedDict, deque
from collections.abc import Callable
from typing import Any, Protocol, runtime_checkable

from minusgateway.events import GatewayEvent, GatewayEventBus
from minusgateway.quota_ledger import (
    GCRA_EPSILON_SECONDS,
    GCRA_PERIOD_SECONDS,
    QuotaLedger,
)

DEFAULT_MAX_ENTRIES = 10_000
DEFAULT_REDIS_KEY_PREFIX = "mgw:"
DEFAULT_ORG_ID = "00000000-0000-0000-0000-000000000000"
REVOCATION_STREAM_KEY = "revocations"
REVOCATION_PUBSUB_CHANNEL = "revocations:invalidate"

_REDIS_KEY_PREFIX_RE = re.compile(r"^[a-zA-Z0-9._-]+:$")
_REDIS_TAG_SEGMENT_RE = re.compile(r"^[a-zA-Z0-9._-]+$")

_GATEWAY_EVENT_FIELDS = frozenset(
    field.name
    for field in dataclasses.fields(GatewayEvent)
    if field.name not in ("seq_id", "ts", "event_type")
)

# Atomic GCRA Lua script for Redis using server-side TIME.
# KEYS[1]: key storing TAT as epoch seconds.
# ARGV[1]: emission_interval (seconds per unit, 60.0 / limit_per_minute).
# ARGV[2]: burst_tolerance (seconds, burst * emission_interval).
# ARGV[3]: cost (integer/float units consumed by this request).
# Returns {allowed_int, retry_after_ms_str}.
REDIS_GCRA_LUA_SCRIPT = """
if redis.replicate_commands then
    redis.replicate_commands()
end
local key = KEYS[1]
local emission_interval = tonumber(ARGV[1])
local burst_tolerance = tonumber(ARGV[2])
local cost = tonumber(ARGV[3])

if not emission_interval or not burst_tolerance or not cost then
    return redis.error_reply("invalid GCRA arguments")
end
if cost <= 0 then
    return {1, "0"}
end

local t = redis.call("TIME")
local now_ts = tonumber(t[1]) + (tonumber(t[2]) / 1000000.0)
local eps = 1e-6
local raw_tat = redis.call("GET", key)
local tat = tonumber(raw_tat)
if not tat or tat < now_ts then
    tat = now_ts
end

local increment = cost * emission_interval
local new_tat = tat + increment
local allow_at = new_tat - burst_tolerance

if now_ts + eps < allow_at then
    local retry_after_ms = math.ceil((allow_at - now_ts) * 1000.0)
    if retry_after_ms < 0 then
        retry_after_ms = 0
    end
    return {0, tostring(retry_after_ms)}
end

local ttl_ms = math.ceil((new_tat - now_ts) * 1000.0)
if ttl_ms < 1 then
    ttl_ms = 1
end
redis.call("SET", key, string.format("%.6f", new_tat), "PX", ttl_ms)
return {1, "0"}
""".strip()

# Atomic semaphore acquire Lua script using Redis TIME, lazy cleanup, and monotonic fencing.
# KEYS[1]: semaphore ZSET key.
# KEYS[2]: monotonic fencing sequence key (never given a TTL).
# ARGV[1]: max_concurrency (positive integer).
# ARGV[2]: lease_ttl_ms (positive integer).
# ARGV[3]: holder_id (non-empty string).
# Returns {acquired_int, fence_token_str}.
REDIS_SEM_ACQUIRE_LUA_SCRIPT = """
if redis.replicate_commands then
    redis.replicate_commands()
end
local sem_key = KEYS[1]
local seq_key = KEYS[2]
local max_concurrency = tonumber(ARGV[1])
local lease_ttl_ms = tonumber(ARGV[2])
local holder_id = ARGV[3]

if not max_concurrency or max_concurrency < 1 or not lease_ttl_ms or lease_ttl_ms < 1 or not holder_id or holder_id == "" then
    return redis.error_reply("invalid semaphore acquire arguments")
end

local t = redis.call("TIME")
local now_ms = math.floor(tonumber(t[1]) * 1000 + tonumber(t[2]) / 1000)
local expired = redis.call("ZRANGEBYSCORE", sem_key, "-inf", now_ms, "LIMIT", 0, 128)
if #expired > 0 then
    redis.call("ZREM", sem_key, unpack(expired))
end

if redis.call("ZCARD", sem_key) >= max_concurrency then
    return {0, "0"}
end

local fence = redis.call("INCR", seq_key)
local member = holder_id .. ":" .. tostring(fence)
local expires_at_ms = now_ms + lease_ttl_ms
redis.call("ZADD", sem_key, expires_at_ms, member)
local cur_ttl = redis.call("PTTL", sem_key)
if cur_ttl < lease_ttl_ms then
    redis.call("PEXPIRE", sem_key, lease_ttl_ms + 1000)
end
return {1, tostring(fence)}
""".strip()

# Atomic semaphore heartbeat Lua script using XX to avoid resurrecting expired leases.
# KEYS[1]: semaphore ZSET key.
# ARGV[1]: lease_ttl_ms (positive integer).
# ARGV[2]: fenced member string (holder_id:fence).
# Returns 1 when extended, 0 when missing or expired.
REDIS_SEM_HEARTBEAT_LUA_SCRIPT = """
if redis.replicate_commands then
    redis.replicate_commands()
end
local sem_key = KEYS[1]
local lease_ttl_ms = tonumber(ARGV[1])
local member = ARGV[2]

if not lease_ttl_ms or lease_ttl_ms < 1 or not member or member == "" then
    return redis.error_reply("invalid semaphore heartbeat arguments")
end

local t = redis.call("TIME")
local now_ms = math.floor(tonumber(t[1]) * 1000 + tonumber(t[2]) / 1000)
local existing = redis.call("ZSCORE", sem_key, member)
if not existing or tonumber(existing) <= now_ms then
    if existing then
        redis.call("ZREM", sem_key, member)
    end
    return 0
end

local expires_at_ms = now_ms + lease_ttl_ms
redis.call("ZADD", sem_key, "XX", expires_at_ms, member)
local cur_ttl = redis.call("PTTL", sem_key)
if cur_ttl < lease_ttl_ms then
    redis.call("PEXPIRE", sem_key, lease_ttl_ms + 1000)
end
return 1
""".strip()

# Atomic semaphore release Lua script with lazy expired member cleanup.
# KEYS[1]: semaphore ZSET key.
# ARGV[1]: fenced member string (holder_id:fence).
# Returns ZREM count (1 if released, 0 if absent).
REDIS_SEM_RELEASE_LUA_SCRIPT = """
if redis.replicate_commands then
    redis.replicate_commands()
end
local sem_key = KEYS[1]
local member = ARGV[1]

if not member or member == "" then
    return redis.error_reply("invalid semaphore release arguments")
end

local t = redis.call("TIME")
local now_ms = math.floor(tonumber(t[1]) * 1000 + tonumber(t[2]) / 1000)
local expired = redis.call("ZRANGEBYSCORE", sem_key, "-inf", now_ms, "LIMIT", 0, 128)
if #expired > 0 then
    redis.call("ZREM", sem_key, unpack(expired))
end

return redis.call("ZREM", sem_key, member)
""".strip()

PG_SET_TENANT_SQL = "SELECT set_config('app.tenant_id', $1, true)"

PG_OUTBOX_CLAIM_SQL = """
WITH candidates AS (
    SELECT outbox_id
    FROM billing_outbox
    WHERE (
        state IN ('PENDING', 'RETRY_WAIT') AND next_attempt_at <= NOW()
    ) OR (
        state = 'LEASED' AND lease_expires_at <= NOW()
    )
    ORDER BY next_attempt_at ASC
    LIMIT $1
    FOR UPDATE SKIP LOCKED
)
UPDATE billing_outbox AS o
SET state = 'LEASED',
    lease_owner = $2,
    lease_expires_at = NOW() + make_interval(secs => $3),
    attempt_count = o.attempt_count + 1,
    updated_at = NOW()
FROM candidates
WHERE o.outbox_id = candidates.outbox_id
RETURNING o.*;
""".strip()

PG_AUDIT_LOCK_SQL = "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))"

POSTGRES_SCHEMA_DDL = """
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mgw_app') THEN
        CREATE ROLE mgw_app NOLOGIN NOBYPASSRLS;
    END IF;
END
$$;

CREATE TABLE IF NOT EXISTS organizations (
    org_id UUID PRIMARY KEY,
    slug TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'deleted')),
    metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS teams (
    team_id UUID PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES organizations(org_id),
    slug TEXT NOT NULL,
    name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'deleted')),
    max_usd_budget_nanodollars BIGINT,
    metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (org_id, slug),
    UNIQUE (org_id, team_id)
);

CREATE TABLE IF NOT EXISTS projects (
    project_id UUID PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES organizations(org_id),
    team_id UUID NOT NULL,
    slug TEXT NOT NULL,
    name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'deleted')),
    max_usd_budget_nanodollars BIGINT,
    metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (org_id, slug),
    UNIQUE (org_id, project_id),
    FOREIGN KEY (org_id, team_id) REFERENCES teams(org_id, team_id)
);

CREATE TABLE IF NOT EXISTS gcra_state (
    provider TEXT NOT NULL,
    quota_group TEXT NOT NULL,
    model TEXT NOT NULL,
    rpm_tat DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    tpm_tat DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    last_used_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (provider, quota_group, model)
);

CREATE TABLE IF NOT EXISTS daily_usage (
    provider TEXT NOT NULL,
    quota_group TEXT NOT NULL,
    model TEXT NOT NULL,
    pt_date TEXT NOT NULL,
    requests BIGINT NOT NULL DEFAULT 0,
    tokens BIGINT NOT NULL DEFAULT 0,
    cost_usd DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    PRIMARY KEY (provider, quota_group, model, pt_date)
);

CREATE TABLE IF NOT EXISTS inflight_leases (
    lease_id TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    quota_group TEXT NOT NULL,
    model TEXT NOT NULL,
    account_id TEXT NOT NULL,
    worker_id TEXT NOT NULL,
    pid INTEGER NOT NULL,
    estimated_tokens BIGINT NOT NULL,
    acquired_at TIMESTAMPTZ NOT NULL,
    heartbeat_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_inflight_bucket
ON inflight_leases (provider, quota_group, model);

CREATE INDEX IF NOT EXISTS idx_inflight_expires
ON inflight_leases (expires_at);

CREATE TABLE IF NOT EXISTS circuit_breakers (
    provider TEXT NOT NULL,
    quota_group TEXT NOT NULL,
    model TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('CLOSED', 'OPEN', 'HALF_OPEN')),
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    open_until DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    opened_at TIMESTAMPTZ,
    last_failure_at TIMESTAMPTZ,
    last_status_code INTEGER NOT NULL DEFAULT 0,
    reason TEXT NOT NULL DEFAULT '',
    probe_lease_id TEXT,
    probe_expires_at TIMESTAMPTZ,
    half_open_successes INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (provider, quota_group, model)
);

CREATE INDEX IF NOT EXISTS idx_circuit_breakers_half_open
ON circuit_breakers (probe_expires_at)
WHERE state = 'HALF_OPEN';

CREATE TABLE IF NOT EXISTS account_cooldowns (
    provider TEXT NOT NULL,
    quota_group TEXT NOT NULL,
    open_until DOUBLE PRECISION NOT NULL,
    reason TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (provider, quota_group)
);

CREATE TABLE IF NOT EXISTS api_tokens (
    token_id TEXT PRIMARY KEY,
    org_id UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000'::uuid REFERENCES organizations(org_id),
    team_id UUID,
    project_id UUID,
    scope_role TEXT NOT NULL DEFAULT 'member',
    name TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('inference', 'admin')),
    lifetime_kind TEXT NOT NULL CHECK (lifetime_kind IN ('short', 'long')),
    token_prefix TEXT NOT NULL,
    salt TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    ttl_seconds INTEGER,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    created_by TEXT NOT NULL,
    allowed_models_json JSONB,
    allowed_providers_json JSONB,
    allowed_mcp_tools_json JSONB,
    allowed_mcp_servers_json JSONB,
    mcp_server_tools_json JSONB,
    dlp_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    rpm_limit INTEGER,
    rpd_limit INTEGER,
    max_tokens_budget BIGINT,
    max_usd_budget DOUBLE PRECISION,
    cost_usd_used_total DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    cost_usd_reserved_total DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    cost_nanodollars_used_total BIGINT NOT NULL DEFAULT 0,
    cost_nanodollars_reserved_total BIGINT NOT NULL DEFAULT 0,
    tokens_used_total BIGINT NOT NULL DEFAULT 0,
    tokens_reserved_total BIGINT NOT NULL DEFAULT 0,
    requests_used_total BIGINT NOT NULL DEFAULT 0,
    rotated_from TEXT,
    policy_version INTEGER NOT NULL DEFAULT 1,
    idempotency_key TEXT,
    metadata_json JSONB
);

CREATE INDEX IF NOT EXISTS idx_api_tokens_created
ON api_tokens (created_at DESC);

CREATE TABLE IF NOT EXISTS budget_windows (
    window_id TEXT PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES organizations(org_id),
    scope_type TEXT NOT NULL CHECK (scope_type IN ('org', 'team', 'project', 'token')),
    scope_id TEXT NOT NULL,
    window_kind TEXT NOT NULL CHECK (window_kind IN ('hourly', 'daily', 'weekly', 'monthly', 'total')),
    window_start TIMESTAMPTZ NOT NULL,
    window_end TIMESTAMPTZ NOT NULL,
    limit_nanodollars BIGINT,
    used_nanodollars BIGINT NOT NULL DEFAULT 0,
    reserved_nanodollars BIGINT NOT NULL DEFAULT 0,
    reset_policy TEXT NOT NULL DEFAULT 'calendar',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (org_id, scope_type, scope_id, window_kind, window_start)
);

CREATE TABLE IF NOT EXISTS usage_ledger (
    entry_id TEXT NOT NULL,
    org_id UUID NOT NULL REFERENCES organizations(org_id),
    team_id UUID,
    project_id UUID,
    token_id TEXT,
    request_id TEXT NOT NULL DEFAULT '',
    idempotency_key TEXT NOT NULL,
    provider TEXT NOT NULL,
    account_id TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL,
    prompt_tokens BIGINT NOT NULL DEFAULT 0,
    completion_tokens BIGINT NOT NULL DEFAULT 0,
    cached_tokens BIGINT NOT NULL DEFAULT 0,
    total_tokens BIGINT NOT NULL DEFAULT 0,
    cost_nanodollars BIGINT NOT NULL DEFAULT 0,
    billing_source TEXT NOT NULL DEFAULT 'upstream_pooled' CHECK (
        billing_source IN (
            'upstream_pooled',
            'upstream_byok',
            'gateway_exact_cache',
            'gateway_semantic_cache',
            'batch_discount'
        )
    ),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (entry_id, created_at)
) PARTITION BY RANGE (created_at);

CREATE TABLE IF NOT EXISTS usage_idempotency (
    org_id UUID NOT NULL REFERENCES organizations(org_id),
    idempotency_key TEXT NOT NULL,
    entry_id TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (org_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS billing_events (
    event_id TEXT PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES organizations(org_id),
    team_id UUID,
    project_id UUID,
    token_id TEXT,
    idempotency_key TEXT NOT NULL,
    event_type TEXT NOT NULL DEFAULT 'llm.usage',
    provider TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    input_tokens BIGINT NOT NULL DEFAULT 0,
    output_tokens BIGINT NOT NULL DEFAULT 0,
    cached_tokens BIGINT NOT NULL DEFAULT 0,
    cost_nanodollars BIGINT NOT NULL CHECK (cost_nanodollars >= 0),
    currency TEXT NOT NULL DEFAULT 'USD',
    billing_source TEXT NOT NULL CHECK (
        billing_source IN (
            'upstream_pooled',
            'upstream_byok',
            'gateway_exact_cache',
            'gateway_semantic_cache',
            'batch_discount'
        )
    ),
    event_ts TIMESTAMPTZ NOT NULL,
    payload_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (org_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_billing_events_org_ts
ON billing_events (org_id, event_ts DESC);

CREATE TABLE IF NOT EXISTS billing_outbox (
    outbox_id TEXT PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES organizations(org_id),
    event_id TEXT NOT NULL REFERENCES billing_events(event_id),
    sink_name TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'PENDING' CHECK (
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
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    lease_owner TEXT,
    lease_expires_at TIMESTAMPTZ,
    event_ts TIMESTAMPTZ NOT NULL,
    payload_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    last_error TEXT NOT NULL DEFAULT '',
    acked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (sink_name, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_billing_outbox_claim
ON billing_outbox (state, next_attempt_at, lease_expires_at);

CREATE TABLE IF NOT EXISTS client_token_usage (
    token_id TEXT NOT NULL,
    pt_date TEXT NOT NULL,
    requests BIGINT NOT NULL DEFAULT 0,
    tokens BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (token_id, pt_date)
);

CREATE TABLE IF NOT EXISTS client_token_gcra (
    token_id TEXT PRIMARY KEY,
    rpm_tat DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS slot_overrides (
    account_id TEXT PRIMARY KEY,
    enabled BOOLEAN,
    priority INTEGER,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS limit_overrides (
    scope_key TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    model TEXT NOT NULL DEFAULT '',
    rpm INTEGER,
    tpm INTEGER,
    rpd INTEGER,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS client_token_reservations (
    reservation_id TEXT PRIMARY KEY,
    token_id TEXT NOT NULL,
    estimated_tokens BIGINT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_client_token_res_expires
ON client_token_reservations (expires_at);

CREATE TABLE IF NOT EXISTS reaped_leases (
    lease_id TEXT PRIMARY KEY,
    reaped_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_reaped_leases_at
ON reaped_leases (reaped_at);

CREATE TABLE IF NOT EXISTS admin_audit_log (
    id BIGSERIAL PRIMARY KEY,
    org_id UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000'::uuid REFERENCES organizations(org_id),
    request_id TEXT NOT NULL DEFAULT '',
    seq_no BIGINT,
    ts TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    detail_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_chain_head (
    org_id UUID PRIMARY KEY REFERENCES organizations(org_id),
    last_seq_no BIGINT NOT NULL DEFAULT 0,
    last_entry_hash TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS batch_jobs (
    batch_id TEXT PRIMARY KEY,
    org_id UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000'::uuid REFERENCES organizations(org_id),
    team_id UUID,
    project_id UUID,
    idempotency_key TEXT,
    upstream_batch_id TEXT,
    storage_prefix TEXT NOT NULL DEFAULT '',
    endpoint TEXT NOT NULL,
    model TEXT NOT NULL,
    status TEXT NOT NULL,
    requests_json JSONB NOT NULL,
    results_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    error_text TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ,
    total_requests INTEGER NOT NULL DEFAULT 0,
    completed_requests INTEGER NOT NULL DEFAULT 0,
    failed_requests INTEGER NOT NULL DEFAULT 0,
    lease_owner TEXT,
    heartbeat_at TIMESTAMPTZ,
    lease_expires_at TIMESTAMPTZ,
    attempt_count INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3,
    next_attempt_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_batch_jobs_created
ON batch_jobs (created_at DESC);

CREATE INDEX IF NOT EXISTS idx_batch_jobs_org_created
ON batch_jobs (org_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_batch_jobs_claim
ON batch_jobs (status, next_attempt_at, lease_expires_at);

CREATE UNIQUE INDEX IF NOT EXISTS idx_batch_jobs_org_idem
ON batch_jobs (org_id, idempotency_key)
WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS batch_item_receipts (
    batch_id TEXT NOT NULL REFERENCES batch_jobs(batch_id),
    custom_id TEXT NOT NULL,
    org_id UUID NOT NULL REFERENCES organizations(org_id),
    status TEXT NOT NULL CHECK (status IN ('pending', 'in_progress', 'completed', 'failed', 'cancelled')),
    attempt_count INTEGER NOT NULL DEFAULT 0,
    result_json JSONB,
    error_text TEXT NOT NULL DEFAULT '',
    cost_nanodollars BIGINT NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (batch_id, custom_id)
);

ALTER TABLE teams ENABLE ROW LEVEL SECURITY;
ALTER TABLE teams FORCE ROW LEVEL SECURITY;
CREATE POLICY teams_tenant_guard ON teams AS RESTRICTIVE FOR ALL TO mgw_app
    USING (org_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (org_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY teams_app_access ON teams AS PERMISSIVE FOR ALL TO mgw_app
    USING (true) WITH CHECK (true);

ALTER TABLE projects ENABLE ROW LEVEL SECURITY;
ALTER TABLE projects FORCE ROW LEVEL SECURITY;
CREATE POLICY projects_tenant_guard ON projects AS RESTRICTIVE FOR ALL TO mgw_app
    USING (org_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (org_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY projects_app_access ON projects AS PERMISSIVE FOR ALL TO mgw_app
    USING (true) WITH CHECK (true);

ALTER TABLE api_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE api_tokens FORCE ROW LEVEL SECURITY;
CREATE POLICY api_tokens_tenant_guard ON api_tokens AS RESTRICTIVE FOR ALL TO mgw_app
    USING (org_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (org_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY api_tokens_app_access ON api_tokens AS PERMISSIVE FOR ALL TO mgw_app
    USING (true) WITH CHECK (true);

ALTER TABLE budget_windows ENABLE ROW LEVEL SECURITY;
ALTER TABLE budget_windows FORCE ROW LEVEL SECURITY;
CREATE POLICY budget_windows_tenant_guard ON budget_windows AS RESTRICTIVE FOR ALL TO mgw_app
    USING (org_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (org_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY budget_windows_app_access ON budget_windows AS PERMISSIVE FOR ALL TO mgw_app
    USING (true) WITH CHECK (true);

ALTER TABLE usage_ledger ENABLE ROW LEVEL SECURITY;
ALTER TABLE usage_ledger FORCE ROW LEVEL SECURITY;
CREATE POLICY usage_ledger_tenant_guard ON usage_ledger AS RESTRICTIVE FOR ALL TO mgw_app
    USING (org_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (org_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY usage_ledger_app_access ON usage_ledger AS PERMISSIVE FOR ALL TO mgw_app
    USING (true) WITH CHECK (true);

ALTER TABLE usage_idempotency ENABLE ROW LEVEL SECURITY;
ALTER TABLE usage_idempotency FORCE ROW LEVEL SECURITY;
CREATE POLICY usage_idempotency_tenant_guard ON usage_idempotency AS RESTRICTIVE FOR ALL TO mgw_app
    USING (org_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (org_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY usage_idempotency_app_access ON usage_idempotency AS PERMISSIVE FOR ALL TO mgw_app
    USING (true) WITH CHECK (true);

ALTER TABLE billing_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE billing_events FORCE ROW LEVEL SECURITY;
CREATE POLICY billing_events_tenant_guard ON billing_events AS RESTRICTIVE FOR ALL TO mgw_app
    USING (org_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (org_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY billing_events_app_access ON billing_events AS PERMISSIVE FOR ALL TO mgw_app
    USING (true) WITH CHECK (true);

ALTER TABLE billing_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE billing_outbox FORCE ROW LEVEL SECURITY;
CREATE POLICY billing_outbox_tenant_guard ON billing_outbox AS RESTRICTIVE FOR ALL TO mgw_app
    USING (org_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (org_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY billing_outbox_app_access ON billing_outbox AS PERMISSIVE FOR ALL TO mgw_app
    USING (true) WITH CHECK (true);

ALTER TABLE admin_audit_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE admin_audit_log FORCE ROW LEVEL SECURITY;
CREATE POLICY admin_audit_log_tenant_guard ON admin_audit_log AS RESTRICTIVE FOR ALL TO mgw_app
    USING (org_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (org_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY admin_audit_log_app_access ON admin_audit_log AS PERMISSIVE FOR ALL TO mgw_app
    USING (true) WITH CHECK (true);

ALTER TABLE audit_chain_head ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_chain_head FORCE ROW LEVEL SECURITY;
CREATE POLICY audit_chain_head_tenant_guard ON audit_chain_head AS RESTRICTIVE FOR ALL TO mgw_app
    USING (org_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (org_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY audit_chain_head_app_access ON audit_chain_head AS PERMISSIVE FOR ALL TO mgw_app
    USING (true) WITH CHECK (true);

ALTER TABLE batch_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE batch_jobs FORCE ROW LEVEL SECURITY;
CREATE POLICY batch_jobs_tenant_guard ON batch_jobs AS RESTRICTIVE FOR ALL TO mgw_app
    USING (org_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (org_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY batch_jobs_app_access ON batch_jobs AS PERMISSIVE FOR ALL TO mgw_app
    USING (true) WITH CHECK (true);

ALTER TABLE organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE organizations FORCE ROW LEVEL SECURITY;
CREATE POLICY organizations_tenant_guard ON organizations AS RESTRICTIVE FOR ALL TO mgw_app
    USING (org_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (org_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY organizations_app_access ON organizations AS PERMISSIVE FOR SELECT TO mgw_app
    USING (true);

ALTER TABLE batch_item_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE batch_item_receipts FORCE ROW LEVEL SECURITY;
CREATE POLICY batch_item_receipts_tenant_guard ON batch_item_receipts AS RESTRICTIVE FOR ALL TO mgw_app
    USING (org_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (org_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY batch_item_receipts_app_access ON batch_item_receipts AS PERMISSIVE FOR ALL TO mgw_app
    USING (true) WITH CHECK (true);

GRANT USAGE ON SCHEMA public TO mgw_app;
GRANT SELECT ON organizations TO mgw_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON
    teams,
    projects,
    api_tokens,
    budget_windows,
    usage_ledger,
    usage_idempotency,
    billing_events,
    billing_outbox,
    admin_audit_log,
    audit_chain_head,
    batch_jobs,
    batch_item_receipts,
    gcra_state,
    daily_usage,
    inflight_leases,
    circuit_breakers,
    account_cooldowns,
    client_token_usage,
    client_token_gcra,
    client_token_reservations,
    reaped_leases,
    slot_overrides,
    limit_overrides
TO mgw_app;
GRANT USAGE, SELECT ON SEQUENCE admin_audit_log_id_seq TO mgw_app;
""".strip()


@runtime_checkable
class StateBackend(Protocol):
    """Protocol for single-node and distributed gateway state backends."""

    backend_name: str

    async def check_gcra(
        self,
        *,
        key: str,
        limit_per_minute: int,
        burst: int = 1,
        cost: int = 1,
        now_ts: float | None = None,
    ) -> tuple[bool, float]:
        """Apply a GCRA rate-limit check and return (allowed, retry_after_seconds)."""
        ...

    async def set_cooldown(
        self,
        *,
        key: str,
        seconds: float,
        reason: str = "",
    ) -> None:
        """Set or clear a cooldown entry for key."""
        ...

    async def is_cooling_down(
        self,
        *,
        key: str,
        now_ts: float | None = None,
    ) -> bool:
        """Return True when key is currently inside an active cooldown window."""
        ...

    async def cache_get(self, key: str) -> str | None:
        """Return cached string value for key, or None when missing or expired."""
        ...

    async def cache_set(
        self,
        key: str,
        value: str,
        *,
        ttl_seconds: float,
    ) -> None:
        """Store a cached string value under key with a TTL in seconds."""
        ...

    async def publish_event(
        self,
        channel: str,
        payload: dict[str, Any],
    ) -> None:
        """Publish a structured event dictionary to channel."""
        ...

    async def close(self) -> None:
        """Release resources owned by this backend."""
        ...


def _validate_gcra_args(
    *,
    limit_per_minute: int,
    burst: int,
    cost: int,
    now_ts: float | None,
) -> tuple[float, float, float]:
    if isinstance(limit_per_minute, bool) or limit_per_minute <= 0:
        raise ValueError("limit_per_minute must be a positive integer.")
    if isinstance(burst, bool) or burst < 1:
        raise ValueError("burst must be an integer >= 1.")
    if isinstance(cost, bool) or cost < 0:
        raise ValueError("cost must be an integer >= 0.")
    current = time.time() if now_ts is None else float(now_ts)
    if not math.isfinite(current):
        raise ValueError("now_ts must be a finite timestamp.")
    emission_interval = GCRA_PERIOD_SECONDS / float(limit_per_minute)
    burst_tolerance = float(burst) * emission_interval
    return current, emission_interval, burst_tolerance


def _normalize_key_prefix(key_prefix: str) -> str:
    if not isinstance(key_prefix, str) or not key_prefix:
        raise ValueError("key_prefix must be a non-empty string matching ^[a-zA-Z0-9._-]+:$.")
    if "{" in key_prefix or "}" in key_prefix:
        raise ValueError("key_prefix must not contain Redis Cluster hash-tag braces.")
    candidate = key_prefix if key_prefix.endswith(":") else f"{key_prefix}:"
    if not _REDIS_KEY_PREFIX_RE.match(candidate):
        raise ValueError(
            f"Invalid Redis key_prefix {key_prefix!r}; expected pattern ^[a-zA-Z0-9._-]+:$."
        )
    return candidate


def _validate_tag_segment(value: str, *, field_name: str) -> str:
    if not isinstance(value, str) or not _REDIS_TAG_SEGMENT_RE.match(value):
        raise ValueError(
            f"{field_name} must be non-empty and match ^[a-zA-Z0-9._-]+$ (no braces or colons)."
        )
    return value


def _validate_key_suffix(key: str) -> str:
    if not isinstance(key, str) or not key or "{" in key or "}" in key:
        raise ValueError("key must be non-empty and must not contain Redis hash-tag braces.")
    if any(ord(ch) < 32 or ch.isspace() for ch in key):
        raise ValueError("key must not contain whitespace or control characters.")
    return key


def tenant_namespaced_key(prefix: str, tenant_id: str, category: str, key: str) -> str:
    """Build a Redis Cluster hash-tag key co-locating all keys for a tenant in one slot."""
    norm_prefix = _normalize_key_prefix(prefix)
    safe_tenant = _validate_tag_segment(tenant_id, field_name="tenant_id")
    safe_category = _validate_tag_segment(category, field_name="category")
    safe_key = _validate_key_suffix(key)
    return f"{norm_prefix}{{{safe_tenant}}}:{safe_category}:{safe_key}"


def sharded_scope_key(prefix: str, scope: str, identifier: str, shard_idx: int, key: str) -> str:
    """Build a sharded Redis Cluster hash-tag key to distribute hot scopes across slots."""
    norm_prefix = _normalize_key_prefix(prefix)
    safe_scope = _validate_tag_segment(scope, field_name="scope")
    safe_id = _validate_tag_segment(identifier, field_name="identifier")
    if isinstance(shard_idx, bool) or not isinstance(shard_idx, int) or shard_idx < 0:
        raise ValueError("shard_idx must be a non-negative integer.")
    safe_key = _validate_key_suffix(key)
    return f"{norm_prefix}{{{safe_scope}:{safe_id}:s{shard_idx}}}:{safe_key}"


@dataclasses.dataclass(frozen=True)
class RedisResilienceConfig:
    """Latency bounds, circuit breaker thresholds, and reconnect backoff for Redis."""

    socket_connect_timeout_ms: float = 15.0
    socket_timeout_ms: float = 15.0
    outer_timeout_ms: float = 20.0
    retry_on_timeout: bool = False
    failure_count_threshold: int = 5
    failure_rate_threshold: float = 0.5
    min_sample_size: int = 5
    window_size: int = 20
    open_cooldown_seconds: float = 10.0
    backoff_base_seconds: float = 0.1
    backoff_max_seconds: float = 5.0

    def __post_init__(self) -> None:
        for name, value in (
            ("socket_connect_timeout_ms", self.socket_connect_timeout_ms),
            ("socket_timeout_ms", self.socket_timeout_ms),
            ("outer_timeout_ms", self.outer_timeout_ms),
            ("open_cooldown_seconds", self.open_cooldown_seconds),
            ("backoff_base_seconds", self.backoff_base_seconds),
            ("backoff_max_seconds", self.backoff_max_seconds),
        ):
            if not math.isfinite(value) or value <= 0.0:
                raise ValueError(f"{name} must be finite and > 0.")
        if self.backoff_max_seconds < self.backoff_base_seconds:
            raise ValueError("backoff_max_seconds must be >= backoff_base_seconds.")
        if self.failure_count_threshold < 1:
            raise ValueError("failure_count_threshold must be >= 1.")
        if not (0.0 < self.failure_rate_threshold <= 1.0):
            raise ValueError("failure_rate_threshold must be in (0, 1].")
        if self.min_sample_size < 1 or self.window_size < self.min_sample_size:
            raise ValueError("window_size must be >= min_sample_size >= 1.")

    def to_client_kwargs(self) -> dict[str, Any]:
        """Return redis-py compatible timeout kwargs with retry_on_timeout disabled."""
        return {
            "socket_connect_timeout": self.socket_connect_timeout_ms / 1000.0,
            "socket_timeout": self.socket_timeout_ms / 1000.0,
            "retry_on_timeout": self.retry_on_timeout,
        }


class RedisCircuitBreaker:
    """Rolling failure-count / failure-rate circuit breaker with full-jitter reconnect backoff."""

    def __init__(
        self,
        config: RedisResilienceConfig | None = None,
        *,
        rng: Callable[[], float] | None = None,
    ) -> None:
        self._config = config or RedisResilienceConfig()
        self._rng = rng if rng is not None else random.random
        self._outcomes: deque[bool] = deque(maxlen=self._config.window_size)
        self._consecutive_failures = 0
        self._reconnect_attempt = 0
        self._state = "CLOSED"
        self._open_until = 0.0
        self._probe_inflight = False

    @property
    def config(self) -> RedisResilienceConfig:
        """Return the immutable RedisResilienceConfig."""
        return self._config

    @property
    def state(self) -> str:
        """Return current breaker state: CLOSED, OPEN, or HALF_OPEN."""
        return self._state

    @property
    def consecutive_failures(self) -> int:
        """Return consecutive failure count since the last success."""
        return self._consecutive_failures

    def next_reconnect_delay(self, attempt: int | None = None) -> float:
        """Compute full-jitter exponential reconnect delay in seconds."""
        idx = self._reconnect_attempt if attempt is None else max(0, int(attempt))
        cap = min(
            self._config.backoff_max_seconds,
            self._config.backoff_base_seconds * (2 ** idx),
        )
        return max(0.0, min(cap, float(self._rng()) * cap))

    def allow_request(self, *, now_ts: float | None = None) -> bool:
        """Return True when a Redis operation is permitted under current breaker state."""
        current = time.time() if now_ts is None else float(now_ts)
        if self._state == "CLOSED":
            return True
        if self._state == "OPEN":
            if current >= self._open_until:
                self._state = "HALF_OPEN"
                self._probe_inflight = True
                return True
            return False
        if not self._probe_inflight:
            self._probe_inflight = True
            return True
        return False

    def record_success(self) -> None:
        """Record a successful Redis call and close the breaker."""
        self._outcomes.append(True)
        self._consecutive_failures = 0
        self._reconnect_attempt = 0
        self._probe_inflight = False
        self._state = "CLOSED"
        self._open_until = 0.0

    def record_failure(self, *, now_ts: float | None = None) -> float:
        """Record a failed Redis call, opening the breaker when thresholds trip."""
        current = time.time() if now_ts is None else float(now_ts)
        self._outcomes.append(False)
        self._consecutive_failures += 1
        self._probe_inflight = False

        failures = sum(1 for ok in self._outcomes if not ok)
        sample_count = len(self._outcomes)
        rate_tripped = (
            sample_count >= self._config.min_sample_size
            and (failures / float(sample_count)) >= self._config.failure_rate_threshold
        )
        count_tripped = self._consecutive_failures >= self._config.failure_count_threshold

        if self._state == "HALF_OPEN" or count_tripped or rate_tripped:
            delay = self.next_reconnect_delay(self._reconnect_attempt)
            self._reconnect_attempt += 1
            self._state = "OPEN"
            self._open_until = current + self._config.open_cooldown_seconds
            return delay
        return 0.0


class PartitionedLocalFallback:
    """In-process degraded-mode rate-limit, semaphore, and bounded USD grace fallback."""

    def __init__(
        self,
        *,
        replicas: int = 1,
        grace_fraction: float = 0.05,
        grace_max_usd: float = 5.0,
        grace_window_seconds: float = 30.0,
    ) -> None:
        if isinstance(replicas, bool) or not isinstance(replicas, int):
            raise ValueError("replicas must be an integer.")
        if not (0.0 <= grace_fraction <= 1.0) or not math.isfinite(grace_fraction):
            raise ValueError("grace_fraction must be in [0, 1].")
        if not math.isfinite(grace_max_usd) or grace_max_usd < 0.0:
            raise ValueError("grace_max_usd must be finite and >= 0.")
        if not math.isfinite(grace_window_seconds) or grace_window_seconds <= 0.0:
            raise ValueError("grace_window_seconds must be finite and > 0.")
        self._replicas = max(1, replicas)
        self._grace_fraction = grace_fraction
        self._grace_max_usd = grace_max_usd
        self._grace_window_seconds = grace_window_seconds
        self._local_tat: dict[str, float] = {}
        self._local_semaphores: dict[str, int] = {}
        self._degraded_since: float | None = None
        self._grace_spent_usd: dict[str, float] = {}

    @property
    def replicas(self) -> int:
        """Return effective replica divisor (minimum 1)."""
        return self._replicas

    def partitioned_limit(self, global_limit: int) -> int:
        """Compute per-replica fallback quota ceil(global_limit / max(1, replicas))."""
        if isinstance(global_limit, bool) or not isinstance(global_limit, int) or global_limit < 0:
            raise ValueError("global_limit must be a non-negative integer.")
        if global_limit == 0:
            return 0
        return math.ceil(global_limit / float(self._replicas))

    def check_local_token_bucket(
        self,
        *,
        key: str,
        global_limit_per_minute: int,
        burst: int = 1,
        cost: int = 1,
        now_ts: float | None = None,
    ) -> tuple[bool, float]:
        """Apply partitioned local GCRA rate limiting during Redis outages."""
        local_limit = self.partitioned_limit(global_limit_per_minute)
        if local_limit <= 0:
            return False, GCRA_PERIOD_SECONDS
        current, emission_interval, burst_tolerance = _validate_gcra_args(
            limit_per_minute=local_limit,
            burst=burst,
            cost=cost,
            now_ts=now_ts,
        )
        if cost == 0:
            return True, 0.0
        prev_tat = self._local_tat.get(key, 0.0)
        tat = prev_tat if prev_tat > current else current
        new_tat = tat + (cost * emission_interval)
        allow_at = new_tat - burst_tolerance
        if current + GCRA_EPSILON_SECONDS < allow_at:
            return False, max(0.0, allow_at - current)
        self._local_tat[key] = new_tat
        return True, 0.0

    def acquire_local_semaphore(self, *, key: str, global_max_concurrency: int) -> bool:
        """Acquire a slot from the partitioned local concurrency semaphore."""
        local_cap = self.partitioned_limit(global_max_concurrency)
        current = self._local_semaphores.get(key, 0)
        if current >= local_cap:
            return False
        self._local_semaphores[key] = current + 1
        return True

    def release_local_semaphore(self, *, key: str) -> None:
        """Release one slot from the partitioned local concurrency semaphore."""
        current = self._local_semaphores.get(key, 0)
        if current <= 1:
            self._local_semaphores.pop(key, None)
        else:
            self._local_semaphores[key] = current - 1

    def enter_degraded(self, *, now_ts: float | None = None) -> None:
        """Start the outage grace timer if not already degraded."""
        if self._degraded_since is None:
            self._degraded_since = time.time() if now_ts is None else float(now_ts)

    def exit_degraded(self) -> None:
        """Reset outage grace state once Redis recovers."""
        self._degraded_since = None
        self._grace_spent_usd.clear()

    def grace_budget_usd(self, limit_usd: float) -> float:
        """Compute bounded USD grace allowance min(grace_fraction * limit_usd, grace_max_usd)."""
        if not math.isfinite(limit_usd) or limit_usd <= 0.0:
            return 0.0
        return max(0.0, min(limit_usd * self._grace_fraction, self._grace_max_usd))

    def allow_usd_grace(
        self,
        *,
        scope_key: str,
        limit_usd: float,
        estimated_cost_usd: float,
        now_ts: float | None = None,
    ) -> bool:
        """Allow bounded USD spend within the grace window, then fail closed."""
        if not math.isfinite(estimated_cost_usd) or estimated_cost_usd < 0.0:
            return False
        current = time.time() if now_ts is None else float(now_ts)
        if self._degraded_since is None:
            self._degraded_since = current
        if (current - self._degraded_since) > self._grace_window_seconds:
            return False
        allowed = self.grace_budget_usd(limit_usd)
        spent = self._grace_spent_usd.get(scope_key, 0.0)
        if spent + estimated_cost_usd > allowed:
            return False
        self._grace_spent_usd[scope_key] = spent + estimated_cost_usd
        return True


def _decode_redis_text(value: Any) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8")
    return str(value)


def _format_event_kwargs(channel: str, payload: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    event_type = str(payload.get("event_type") or channel)
    kwargs: dict[str, Any] = {}
    extras: dict[str, Any] = {}
    for key, value in payload.items():
        if key == "event_type":
            continue
        if key in _GATEWAY_EVENT_FIELDS:
            kwargs[key] = value
        else:
            extras[key] = value
    if extras and not kwargs.get("reason"):
        kwargs["reason"] = json.dumps(extras, separators=(",", ":"), sort_keys=True)
    return event_type, kwargs


class SqliteStateBackend:
    """Single-node StateBackend wrapping an optional QuotaLedger and bounded in-memory maps."""

    backend_name: str = "sqlite"

    def __init__(
        self,
        ledger: QuotaLedger | None = None,
        *,
        owns_ledger: bool = False,
        event_bus: GatewayEventBus | None = None,
        max_cache_entries: int = DEFAULT_MAX_ENTRIES,
        max_gcra_entries: int = DEFAULT_MAX_ENTRIES,
        max_cooldown_entries: int = DEFAULT_MAX_ENTRIES,
    ) -> None:
        if max_cache_entries < 1 or max_gcra_entries < 1 or max_cooldown_entries < 1:
            raise ValueError("max entry limits must be >= 1.")
        self._ledger = ledger
        self._owns_ledger = owns_ledger
        self._event_bus = event_bus
        self._max_cache_entries = max_cache_entries
        self._max_gcra_entries = max_gcra_entries
        self._max_cooldown_entries = max_cooldown_entries
        self._gcra_tat: OrderedDict[str, float] = OrderedDict()
        self._cooldowns: OrderedDict[str, tuple[float, str]] = OrderedDict()
        self._cache: OrderedDict[str, tuple[str, float]] = OrderedDict()
        self._closed = False

    @property
    def ledger(self) -> QuotaLedger | None:
        """Return the optional underlying QuotaLedger instance."""
        return self._ledger

    def _evict_gcra(self, now_ts: float) -> None:
        if len(self._gcra_tat) <= self._max_gcra_entries:
            return
        expired = [key for key, tat in self._gcra_tat.items() if tat <= now_ts]
        for key in expired:
            self._gcra_tat.pop(key, None)
        while len(self._gcra_tat) > self._max_gcra_entries:
            self._gcra_tat.popitem(last=False)

    def _evict_cooldowns(self, now_ts: float) -> None:
        if len(self._cooldowns) <= self._max_cooldown_entries:
            return
        expired = [key for key, (open_until, _) in self._cooldowns.items() if open_until <= now_ts]
        for key in expired:
            self._cooldowns.pop(key, None)
        while len(self._cooldowns) > self._max_cooldown_entries:
            self._cooldowns.popitem(last=False)

    def _evict_cache(self, now_ts: float) -> None:
        if len(self._cache) <= self._max_cache_entries:
            return
        expired = [key for key, (_, expires_at) in self._cache.items() if expires_at <= now_ts]
        for key in expired:
            self._cache.pop(key, None)
        while len(self._cache) > self._max_cache_entries:
            self._cache.popitem(last=False)

    async def check_gcra(
        self,
        *,
        key: str,
        limit_per_minute: int,
        burst: int = 1,
        cost: int = 1,
        now_ts: float | None = None,
    ) -> tuple[bool, float]:
        """Apply an in-memory GCRA check and return (allowed, retry_after_seconds)."""
        current, emission_interval, burst_tolerance = _validate_gcra_args(
            limit_per_minute=limit_per_minute,
            burst=burst,
            cost=cost,
            now_ts=now_ts,
        )
        if cost == 0:
            return True, 0.0

        prev_tat = self._gcra_tat.get(key, 0.0)
        tat = prev_tat if prev_tat > current else current
        new_tat = tat + (cost * emission_interval)
        allow_at = new_tat - burst_tolerance
        if current + GCRA_EPSILON_SECONDS < allow_at:
            return False, max(0.0, allow_at - current)

        self._gcra_tat[key] = new_tat
        self._gcra_tat.move_to_end(key)
        self._evict_gcra(current)
        return True, 0.0

    async def set_cooldown(
        self,
        *,
        key: str,
        seconds: float,
        reason: str = "",
    ) -> None:
        """Set a cooldown expiring after seconds, or clear it when seconds <= 0."""
        if not math.isfinite(seconds):
            raise ValueError("seconds must be finite.")
        if seconds <= 0.0:
            self._cooldowns.pop(key, None)
            return
        now_ts = time.time()
        self._cooldowns[key] = (now_ts + float(seconds), reason)
        self._cooldowns.move_to_end(key)
        self._evict_cooldowns(now_ts)

    async def is_cooling_down(
        self,
        *,
        key: str,
        now_ts: float | None = None,
    ) -> bool:
        """Return True while key has an unexpired cooldown entry."""
        entry = self._cooldowns.get(key)
        if entry is None:
            return False
        current = time.time() if now_ts is None else float(now_ts)
        open_until, _ = entry
        if open_until <= current:
            self._cooldowns.pop(key, None)
            return False
        return True

    async def cache_get(self, key: str) -> str | None:
        """Return cached value for key if present and unexpired."""
        entry = self._cache.get(key)
        if entry is None:
            return None
        value, expires_at = entry
        if expires_at <= time.time():
            self._cache.pop(key, None)
            return None
        self._cache.move_to_end(key)
        return value

    async def cache_set(
        self,
        key: str,
        value: str,
        *,
        ttl_seconds: float,
    ) -> None:
        """Store value in the bounded TTL cache, or delete when ttl_seconds <= 0."""
        if not math.isfinite(ttl_seconds):
            raise ValueError("ttl_seconds must be finite.")
        if ttl_seconds <= 0.0:
            self._cache.pop(key, None)
            return
        now_ts = time.time()
        self._cache[key] = (value, now_ts + float(ttl_seconds))
        self._cache.move_to_end(key)
        self._evict_cache(now_ts)

    async def publish_event(
        self,
        channel: str,
        payload: dict[str, Any],
    ) -> None:
        """Forward event payload to the configured or ledger-attached GatewayEventBus."""
        bus = self._event_bus
        if bus is None and self._ledger is not None:
            bus = self._ledger._event_bus
        if bus is None:
            return
        event_type, kwargs = _format_event_kwargs(channel, payload)
        bus.publish(event_type, **kwargs)

    async def close(self) -> None:
        """Close the wrapped QuotaLedger only when owns_ledger=True."""
        if self._closed:
            return
        self._closed = True
        if self._owns_ledger and self._ledger is not None:
            await asyncio.to_thread(self._ledger.close)


class RedisStateBackend:
    """Async Redis-like StateBackend with zero hard redis-py dependency."""

    backend_name: str = "redis"

    def __init__(
        self,
        client: Any,
        *,
        key_prefix: str = DEFAULT_REDIS_KEY_PREFIX,
        resilience_config: RedisResilienceConfig | None = None,
        circuit_breaker: RedisCircuitBreaker | None = None,
        fallback: PartitionedLocalFallback | None = None,
    ) -> None:
        self._client = client
        self._key_prefix = _normalize_key_prefix(key_prefix)
        self._resilience_config = resilience_config or RedisResilienceConfig()
        self._circuit_breaker = circuit_breaker or RedisCircuitBreaker(self._resilience_config)
        self._fallback = fallback
        self._script_shas: dict[str, str] = {}
        self._closed = False

    @property
    def circuit_breaker(self) -> RedisCircuitBreaker:
        """Return the RedisCircuitBreaker guarding remote operations."""
        return self._circuit_breaker

    @property
    def resilience_config(self) -> RedisResilienceConfig:
        """Return the configured RedisResilienceConfig."""
        return self._resilience_config

    @property
    def fallback(self) -> PartitionedLocalFallback | None:
        """Return the optional PartitionedLocalFallback instance."""
        return self._fallback

    def _namespaced(self, category: str, key: str) -> str:
        return f"{self._key_prefix}{category}:{key}"

    def _semaphore_keys(self, key: str) -> tuple[str, str]:
        safe_key = _validate_key_suffix(key)
        return (
            f"{self._key_prefix}{{{safe_key}}}:sem",
            f"{self._key_prefix}{{{safe_key}}}:sem:seq",
        )

    async def _eval_lua(self, script: str, numkeys: int, *keys_and_args: Any) -> Any:
        evalsha_fn = getattr(self._client, "evalsha", None)
        script_load_fn = getattr(self._client, "script_load", None)
        if callable(evalsha_fn) and callable(script_load_fn):
            sha = self._script_shas.get(script)
            if sha is None:
                loaded = await script_load_fn(script)
                sha = _decode_redis_text(loaded)
                self._script_shas[script] = sha
            try:
                return await evalsha_fn(sha, numkeys, *keys_and_args)
            except Exception as exc:
                if "NOSCRIPT" not in str(exc).upper():
                    raise
                loaded = await script_load_fn(script)
                sha = _decode_redis_text(loaded)
                self._script_shas[script] = sha
                return await evalsha_fn(sha, numkeys, *keys_and_args)
        return await self._client.eval(script, numkeys, *keys_and_args)

    async def check_gcra(
        self,
        *,
        key: str,
        limit_per_minute: int,
        burst: int = 1,
        cost: int = 1,
        now_ts: float | None = None,
    ) -> tuple[bool, float]:
        """Run REDIS_GCRA_LUA_SCRIPT using server TIME via EVALSHA with NOSCRIPT fallback."""
        _, emission_interval, burst_tolerance = _validate_gcra_args(
            limit_per_minute=limit_per_minute,
            burst=burst,
            cost=cost,
            now_ts=now_ts,
        )
        if cost == 0:
            return True, 0.0

        namespaced_key = self._namespaced("gcra", key)
        raw = await self._eval_lua(
            REDIS_GCRA_LUA_SCRIPT,
            1,
            namespaced_key,
            emission_interval,
            burst_tolerance,
            cost,
        )
        if not isinstance(raw, (list, tuple)) or len(raw) != 2:
            raise RuntimeError(f"Unexpected Redis GCRA script result: {raw!r}")
        allowed = bool(int(_decode_redis_text(raw[0])))
        retry_after_ms = float(_decode_redis_text(raw[1]))
        retry_after_seconds = 0.0 if allowed else max(0.0, retry_after_ms / 1000.0)
        return allowed, retry_after_seconds

    async def acquire_semaphore(
        self,
        *,
        key: str,
        max_concurrency: int,
        lease_ttl_seconds: float,
        holder_id: str,
    ) -> tuple[bool, int]:
        """Acquire a fenced semaphore lease via REDIS_SEM_ACQUIRE_LUA_SCRIPT."""
        if isinstance(max_concurrency, bool) or max_concurrency < 1:
            raise ValueError("max_concurrency must be a positive integer.")
        if not math.isfinite(lease_ttl_seconds) or lease_ttl_seconds <= 0.0:
            raise ValueError("lease_ttl_seconds must be finite and > 0.")
        if not isinstance(holder_id, str) or not holder_id:
            raise ValueError("holder_id must be a non-empty string.")
        sem_key, seq_key = self._semaphore_keys(key)
        lease_ttl_ms = max(1, math.ceil(lease_ttl_seconds * 1000.0))
        raw = await self._eval_lua(
            REDIS_SEM_ACQUIRE_LUA_SCRIPT,
            2,
            sem_key,
            seq_key,
            max_concurrency,
            lease_ttl_ms,
            holder_id,
        )
        if not isinstance(raw, (list, tuple)) or len(raw) != 2:
            raise RuntimeError(f"Unexpected Redis semaphore acquire result: {raw!r}")
        acquired = bool(int(_decode_redis_text(raw[0])))
        fence_token = int(_decode_redis_text(raw[1]))
        return acquired, fence_token

    async def heartbeat_semaphore(
        self,
        *,
        key: str,
        holder_id: str,
        fence_token: int,
        lease_ttl_seconds: float,
    ) -> bool:
        """Extend an active fenced semaphore lease using ZADD XX."""
        if not math.isfinite(lease_ttl_seconds) or lease_ttl_seconds <= 0.0:
            raise ValueError("lease_ttl_seconds must be finite and > 0.")
        if not isinstance(holder_id, str) or not holder_id:
            raise ValueError("holder_id must be a non-empty string.")
        if isinstance(fence_token, bool) or fence_token < 1:
            raise ValueError("fence_token must be a positive integer.")
        sem_key, _ = self._semaphore_keys(key)
        lease_ttl_ms = max(1, math.ceil(lease_ttl_seconds * 1000.0))
        member = f"{holder_id}:{fence_token}"
        raw = await self._eval_lua(
            REDIS_SEM_HEARTBEAT_LUA_SCRIPT,
            1,
            sem_key,
            lease_ttl_ms,
            member,
        )
        return bool(int(_decode_redis_text(raw)))

    async def release_semaphore(
        self,
        *,
        key: str,
        holder_id: str,
        fence_token: int,
    ) -> bool:
        """Release a fenced semaphore lease and lazily prune expired entries."""
        if not isinstance(holder_id, str) or not holder_id:
            raise ValueError("holder_id must be a non-empty string.")
        if isinstance(fence_token, bool) or fence_token < 1:
            raise ValueError("fence_token must be a positive integer.")
        sem_key, _ = self._semaphore_keys(key)
        member = f"{holder_id}:{fence_token}"
        raw = await self._eval_lua(
            REDIS_SEM_RELEASE_LUA_SCRIPT,
            1,
            sem_key,
            member,
        )
        return bool(int(_decode_redis_text(raw)))

    async def publish_revocation_event(
        self,
        payload: dict[str, Any],
        *,
        stream_key: str = REVOCATION_STREAM_KEY,
        pubsub_channel: str = REVOCATION_PUBSUB_CHANNEL,
        maxlen: int = 10_000,
    ) -> str:
        """Append a durable revocation event to a Redis Stream and fan out Pub/Sub invalidation."""
        if maxlen < 1:
            raise ValueError("maxlen must be >= 1.")
        namespaced_stream = self._namespaced("stream", stream_key)
        namespaced_channel = self._namespaced("events", pubsub_channel)
        encoded = json.dumps(payload, separators=(",", ":"), sort_keys=True)
        entry_id = ""
        xadd_fn = getattr(self._client, "xadd", None)
        if callable(xadd_fn):
            raw_id = await xadd_fn(
                namespaced_stream,
                {"payload": encoded},
                maxlen=maxlen,
                approximate=True,
            )
            entry_id = _decode_redis_text(raw_id)
        await self._client.publish(namespaced_channel, encoded)
        return entry_id

    async def set_cooldown(
        self,
        *,
        key: str,
        seconds: float,
        reason: str = "",
    ) -> None:
        """Store a cooldown key with integer EX TTL, or delete when seconds <= 0."""
        if not math.isfinite(seconds):
            raise ValueError("seconds must be finite.")
        namespaced_key = self._namespaced("cooldown", key)
        if seconds <= 0.0:
            delete_fn = getattr(self._client, "delete", None)
            if callable(delete_fn):
                result = delete_fn(namespaced_key)
                if inspect.isawaitable(result):
                    await result
            return
        ttl_seconds = max(1, math.ceil(seconds))
        value = reason if reason else "1"
        await self._client.set(namespaced_key, value, ex=ttl_seconds)

    async def is_cooling_down(
        self,
        *,
        key: str,
        now_ts: float | None = None,
    ) -> bool:
        """Check whether the cooldown key exists in Redis (TTL is enforced server-side)."""
        del now_ts
        namespaced_key = self._namespaced("cooldown", key)
        result = await self._client.exists(namespaced_key)
        return bool(int(result))

    async def cache_get(self, key: str) -> str | None:
        """Fetch a cached string value from Redis."""
        namespaced_key = self._namespaced("cache", key)
        value = await self._client.get(namespaced_key)
        if value is None:
            return None
        return _decode_redis_text(value)

    async def cache_set(
        self,
        key: str,
        value: str,
        *,
        ttl_seconds: float,
    ) -> None:
        """Store a cached string value in Redis with integer EX TTL."""
        if not math.isfinite(ttl_seconds):
            raise ValueError("ttl_seconds must be finite.")
        namespaced_key = self._namespaced("cache", key)
        if ttl_seconds <= 0.0:
            delete_fn = getattr(self._client, "delete", None)
            if callable(delete_fn):
                result = delete_fn(namespaced_key)
                if inspect.isawaitable(result):
                    await result
            return
        ttl_int = max(1, math.ceil(ttl_seconds))
        await self._client.set(namespaced_key, value, ex=ttl_int)

    async def publish_event(
        self,
        channel: str,
        payload: dict[str, Any],
    ) -> None:
        """Publish JSON-encoded event payload to the namespaced Redis channel."""
        namespaced_channel = self._namespaced("events", channel)
        encoded = json.dumps(payload, separators=(",", ":"), sort_keys=True)
        await self._client.publish(namespaced_channel, encoded)

    async def close(self) -> None:
        """Close the injected Redis-like client using aclose() or close()."""
        if self._closed:
            return
        self._closed = True
        aclose_fn = getattr(self._client, "aclose", None)
        if callable(aclose_fn):
            result = aclose_fn()
            if inspect.isawaitable(result):
                await result
            return
        close_fn = getattr(self._client, "close", None)
        if callable(close_fn):
            result = close_fn()
            if inspect.isawaitable(result):
                await result


__all__ = [
    "DEFAULT_MAX_ENTRIES",
    "DEFAULT_ORG_ID",
    "DEFAULT_REDIS_KEY_PREFIX",
    "PG_AUDIT_LOCK_SQL",
    "PG_OUTBOX_CLAIM_SQL",
    "PG_SET_TENANT_SQL",
    "POSTGRES_SCHEMA_DDL",
    "PartitionedLocalFallback",
    "REDIS_GCRA_LUA_SCRIPT",
    "REDIS_SEM_ACQUIRE_LUA_SCRIPT",
    "REDIS_SEM_HEARTBEAT_LUA_SCRIPT",
    "REDIS_SEM_RELEASE_LUA_SCRIPT",
    "REVOCATION_PUBSUB_CHANNEL",
    "REVOCATION_STREAM_KEY",
    "RedisCircuitBreaker",
    "RedisResilienceConfig",
    "RedisStateBackend",
    "SqliteStateBackend",
    "StateBackend",
    "sharded_scope_key",
    "tenant_namespaced_key",
]
