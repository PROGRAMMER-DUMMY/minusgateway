# Changelog

All notable changes to `minusgateway` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project uses Semantic Versioning. Commit hashes refer to the repository Git history.

## [1.0.0] - 2026-12-20

This release consolidates the Phase 1-3 gateway upgrades, SQLite schema v6, Cloudflare Workers AI tool-call support, and Waves 1-3 on top of the hardened `0.2.0` baseline.

### Added

- **Multi-protocol translation and extended API routes** (`498c1ca`):
  - Added Anthropic Messages (`POST /v1/messages`, `minusgateway/protocols/anthropic_messages.py`) and OpenAI Responses (`POST /v1/responses`, `minusgateway/protocols/openai_responses.py`) request, response, and streaming translators.
  - Added `POST /v1/rerank`, `POST /v1/images/generations`, `POST /v1/audio/transcriptions`, and batch endpoints (`POST /v1/batches`, `GET /v1/batches`, `GET /v1/batches/{batch_id}`, `POST /v1/batches/{batch_id}/cancel`).
- **Governance, DLP, audit, cache, and pricing** (`498c1ca`):
  - Added HTTP/HTTPS-only remote MCP proxy (`minusgateway/mcp_proxy.py`, `POST /v1/mcp/{server_slug}`) with SSRF validation and per-token tool ACLs.
  - Added deterministic DLP and PII redaction (`minusgateway/dlp.py`) covering Luhn-validated payment cards, SSNs, US and international phone numbers, emails, AWS access key prefixes, and configured secrets.
  - Added tamper-evident SHA-256 and HMAC-SHA256 hash-chained audit logging (`minusgateway/audit_log.py`, `GET /v1/audit`).
  - Added exact response cache (`minusgateway/response_cache.py`, `GET /v1/cache/stats`, `POST /v1/cache/clear`).
  - Added pricing and USD budget tracking (`minusgateway/pricing.py`) and SQLite schema v5 tables and columns (`admin_audit_log`, `batch_jobs`, `max_usd_budget`, `cost_usd_used_total`, `cost_usd_reserved_total`, `daily_usage.cost_usd`).
  - Added Amazon Bedrock OpenAI-compatible runtime adapter (`minusgateway/providers/adapters/bedrock.py`), disabled by default in `gateway.yaml`.
  - Added GitHub Actions CI workflow (`.github/workflows/ci.yml`).
- **Cloudflare Workers AI adapter and pricing defaults** (`d2fd822`):
  - Added `minusgateway/providers/adapters/cloudflare.py` with function tool-call parsing and bounded streaming tool-call buffering.
  - Added `model_pricing` configuration entries in `gateway.yaml`.
  - Documented separation of `GATEWAY_ADMIN_KEY` / `GATEWAY_ADMIN_KEYS` from client `inference` tokens for production deployments (supported by `minusgateway/env_parser.py`).
- **Wave 1: tracing, routing policy, pricing catalog, and benchmarks** (`26980d8`):
  - Added pure-Python W3C Trace Context parsing, validation, formatting, and optional OpenTelemetry bridge (`minusgateway/trace_context.py`), wired into `minusgateway/router.py` and `minusgateway/telemetry.py`.
  - Added routing strategies (`headroom`, `strict_priority`, `free_then_paid`, `cheapest_within_slo`, `lowest_ewma_ttft`), affinity key hashing, session loop detection, and complexity hints (`minusgateway/routing_policy.py`).
  - Added opt-in bundled reference pricing catalog and strict offline JSON feed parser (`minusgateway/pricing_catalog.py`).
  - Added reproducible zero-cost local benchmark harness (`bench/run_benchmarks.py`, `bench/README.md`, `tests/test_bench_smoke.py`).
- **Wave 2: batch worker, DB lock, deploy stack, and opt-in ops modules** (`4391a37`):
  - Added startup recovery for interrupted batch jobs, deterministic SHA-256 idempotency keys, cooperative cancellation, and bounded worker concurrency (`minusgateway/batch_worker.py`, wired in `minusgateway/app.py`).
  - Added cross-platform advisory SQLite process locking (`minusgateway/db_lock.py`, wired in `minusgateway/app.py`) to fail fast on duplicate writer processes.
  - Added production deployment artifacts: `deploy/Dockerfile`, `deploy/docker-compose.yml`, `deploy/prometheus.yml`, `deploy/otel-collector.yaml`, `deploy/grafana/minusgateway-dashboard.json`, `deploy/systemd/minusgateway.service`, and `deploy/README.md`.
  - Added opt-in library modules (not auto-wired into default `app.py` request handling): SSRF-validated HMAC-SHA256 budget threshold webhooks (`minusgateway/webhooks.py`), DLP-redacted trace replay recorder (`minusgateway/trace_replay.py`), and declarative zero-eval request/response guardrails (`minusgateway/guardrails.py`).
- **Wave 3: opt-in HA, RBAC, secrets, compliance, semantic cache, and cascade modules** (`392f653`):
  - Added opt-in library seams requiring external infrastructure or explicit host wiring (not enabled by default in `app.py`):
    - `minusgateway/state_backend.py`: `StateBackend` protocol, `SqliteStateBackend`, `RedisStateBackend` (atomic GCRA Lua script), and `POSTGRES_SCHEMA_DDL`.
    - `minusgateway/tenant_rbac.py`: `Organization`, `Team`, `Project`, `TenantScopePolicy`, `EffectiveTenantPolicy` resolution, and pure-stdlib HS256 JWT verification.
    - `minusgateway/secrets_provider.py`: `SecretProvider` protocol, `EnvSecretProvider`, `VaultHttpSecretProvider`, and `AwsSecretsManagerProvider` without mandatory cloud SDK dependencies.
    - `minusgateway/compliance.py`: fail-closed `AccountComplianceTags`, `CompliancePolicy`, and `X-MinusGateway-Compliance` header parsing.
    - `minusgateway/semantic_cache.py`: pure-Python thread-safe semantic response cache with DLP redaction.
    - `minusgateway/complexity_router.py`: deterministic `simple -> standard -> complex` `CascadingModelRouter`.

### Changed

- **Schema migration to v6** (`4221803`):
  - Advanced `SCHEMA_VERSION` to `6` in `minusgateway/db_schema.py`, adding `allowed_mcp_tools_json` and `dlp_enabled` columns to `api_tokens` for persistent per-token MCP tool ACL and DLP policy storage.
- **Modularization** (`4391a37`):
  - Extracted `minusgateway/token_http.py` and `minusgateway/web_assets.py` from `minusgateway/app.py`.
- **Release documentation** (`v1.0.0`):
  - Added `CHANGELOG.md` and `docs/ENTERPRISE_V1.md` with deployment profiles, production checklist, Wave 1-3 wiring matrix, mock benchmark receipts, and non-goals.

### Fixed

- **Unlimited token request accounting** (`4221803`): Dynamic API tokens without explicit request or token caps now still increment request counters accurately.
- **Streaming SSE usage reporting** (`4221803`, `d2fd822`): Streaming chat completions emit a final usage chunk before `data: [DONE]` and track cumulative SSE usage accurately.

### Verification

- Pre-v1.0.0-wiring pytest suite receipt: `547 passed, 2 warnings in 42.77s`.
- Synthetic mock benchmark receipts (commit `4391a37`, `seed=42`, Python `3.13.14`, Windows 11) are recorded with full mock-upstream caveats in [docs/ENTERPRISE_V1.md](docs/ENTERPRISE_V1.md).
- No formal SOC 2, HIPAA, ISO 27001, or PCI-DSS certification is claimed.

## [0.2.0] - 2026-12-19

### Added

- **Hardened multi-key routing and controls** (`b69c236`, `ed4ded7`, 2026-11-29):
  - Multi-key balancing, scoped token ACLs, runtime controls, and Web UI updates (`b69c236`).
  - Hardened security defaults, lease heartbeats, SQLite contention handling, PeakEWMA routing, and Apache-2.0 `LICENSE` (`ed4ded7`).
- **Phase 0 extractions and audit regression tests** (`2ffbf10`):
  - Extracted `minusgateway/sse.py` and `minusgateway/token_estimation.py` from `minusgateway/router.py` and `minusgateway/quota_ledger.py`.
  - Added regression coverage in `tests/test_audit_fixes.py`.

### Changed

- Bumped package version from `0.1.0` to `0.2.0` in `minusgateway/__init__.py` and raised `fastapi` minimum dependency to `>=0.135.0` in `pyproject.toml` (`2ffbf10`).
- Updated CLI, TUI client/state, and Web UI (`minusgateway/web/app.js`) to align with hardened token, limit, and SSE contracts (`2ffbf10`).

### Fixed

- **Phase 0 security and reliability fixes** (`2ffbf10`): Hardened configuration validation, offline token revocation via CLI, provider-scoped rate limits, SSE `boot_id` tracking, and heterogeneous upstream `403`/`404` failover handling.
