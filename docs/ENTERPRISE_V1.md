# minusgateway v1.0.0 Enterprise Operator Guide

Practical deployment and operations reference for `minusgateway` `v1.0.0` (Apache-2.0). This guide documents only verified repository behavior, committed deployment artifacts, and explicitly labeled synthetic benchmark receipts.

## Deployment Profiles

Choose the profile matching your hosting environment. Every profile runs a single gateway writer process per SQLite database file.

### 1. Single-Node Zero-Infra (Default)

Use `minusgateway serve` directly with the default SQLite WAL ledger (`GATEWAY_SQLITE_PATH`, default `data/gateway_quotas.db`).

- Requires Python `>=3.11` and the base package dependencies in `pyproject.toml`.
- Automatically creates or migrates the SQLite schema through `SCHEMA_VERSION = 6`.
- Acquires an advisory process lock (`minusgateway/db_lock.py`, `SqliteProcessLock`) so a second writer targeting the same database file fails fast.
- Binds to `127.0.0.1:8000` by default. Non-loopback binds are rejected unless `GATEWAY_API_KEY` or `GATEWAY_API_KEYS` is configured.

### 2. Container and Observability Stack (`deploy/docker-compose.yml`)

Use the Compose stack for containerized staging or single-host production with Prometheus, Grafana, and an OpenTelemetry Collector.

- `deploy/Dockerfile` builds a multi-stage `python:3.13-slim` image, installs the package without `.env` or `data/`, runs as non-root UID/GID `10001` (`minusgateway`), and health-checks `http://127.0.0.1:8000/readyz`.
- All published host ports bind to `127.0.0.1`:
  - `minusgateway`: `127.0.0.1:8000` (`/livez`, `/readyz`, `/health`, `/metrics`)
  - `otel-collector`: `127.0.0.1:4318` (OTLP HTTP)
  - `prometheus`: `127.0.0.1:9090`
  - `grafana`: `127.0.0.1:3000`
- Required operator setup (see `deploy/README.md`):
  - Create `deploy/data` and grant ownership to `10001:10001` on Linux.
  - Export `GF_SECURITY_ADMIN_PASSWORD` before starting Compose.
  - Ensure repository-root `gateway.yaml` exists (mounted read-only at `/app/gateway.yaml`).
  - Leave `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` empty unless `gateway.yaml` allows the collector target via `allow_local_providers: true` or `allowed_local_cidrs`.
  - Mount a read-only bearer token file and uncomment the `authorization` block in `deploy/prometheus.yml` to scrape `GET /metrics`.

### 3. Hardened systemd (`deploy/systemd/minusgateway.service`)

Use the systemd unit for bare-metal or VM Linux deployments without containers.

- Runs as dedicated unprivileged user/group `minusgateway` with `WorkingDirectory=/var/lib/minusgateway`.
- Reads `/etc/minusgateway/gateway.yaml` and `/etc/minusgateway/gateway.env` under `ReadOnlyPaths=/etc/minusgateway`.
- Restricts writes strictly to `ReadWritePaths=/var/lib/minusgateway/data` with `UMask=0077`.
- Enables `NoNewPrivileges=true`, `ProtectSystem=strict`, `ProtectHome=true`, `PrivateTmp=true`, `PrivateDevices=true`, `ProtectKernelTunables=true`, `ProtectKernelModules=true`, `ProtectControlGroups=true`, `LockPersonality=true`, and `RestrictSUIDSGID=true`.
- Executes `minusgateway serve --host 127.0.0.1 --port 8000 --config /etc/minusgateway/gateway.yaml --env /etc/minusgateway/gateway.env`.

## Production Deployment Checklist

Complete these checks before routing production traffic through `minusgateway v1.0.0`:

- [ ] **TLS reverse proxy**: Terminate TLS in a reverse proxy (for example Nginx, Caddy, or a load balancer) in front of `127.0.0.1:8000`. Do not expose the plain HTTP listener directly to untrusted networks.
- [ ] **Separate admin credential**: Set `GATEWAY_ADMIN_KEY` (or `GATEWAY_ADMIN_KEYS`) separately from client keys. Keep admin keys off client workloads.
- [ ] **Least-privilege `inference` tokens**: Issue scoped dynamic tokens via `minusgateway tokens create` or `POST /v1/tokens` with `inference` role, explicit model/provider allowlists, RPM/RPD limits, optional `allowed_mcp_tools` (schema v6), and optional `max_usd_budget`.
- [ ] **Protect telemetry**: Set `strict_admin_telemetry: true` in `gateway.yaml` (or `GATEWAY_STRICT_ADMIN_TELEMETRY=true`) so `GET /metrics` and administrative fields on `GET /health` require an admin token.
- [ ] **Enable DLP where required**: Set `dlp_enabled: true` in `gateway.yaml` (or `GATEWAY_DLP_ENABLED=true`) for global deterministic redaction, or enable `dlp_enabled` per dynamic API token (persisted in SQLite schema v6).
- [ ] **Tight SSRF policy and `allowed_local_cidrs`**: Keep `allow_local_providers: false` unless intentionally calling a local upstream. Prefer explicit CIDR entries in `allowed_local_cidrs` (for example `127.0.0.1/32` or a dedicated collector subnet) when enabling local OTLP or self-hosted endpoints.
- [ ] **Single-writer SQLite rule**: Attach exactly one running `minusgateway` process to each `GATEWAY_SQLITE_PATH` volume. Do not share the SQLite file across multiple replicas or mount it on NFS/SMB. Back up the DB file before schema upgrades.
- [ ] **Configure `model_pricing`**: Populate `model_pricing` in `gateway.yaml` for every billed model before relying on `max_usd_budget` enforcement or `daily_usage.cost_usd` reporting.
- [ ] **Disable unused providers**: Keep unused adapters (such as Bedrock, disabled by default in `gateway.yaml`) turned off and avoid exporting unneeded provider credentials into the runtime environment.
- [ ] **Wire probes and audit monitoring**: Point orchestrator liveness and readiness probes at `/livez` and `/readyz`, and review `GET /v1/audit` periodically for admin mutations.

## Built-In Features vs Opt-In Wave 1-3 Capabilities

`minusgateway v1.0.0` distinguishes features already wired into the default server request path (`app.py`, `router.py`, `quota_ledger.py`, `telemetry.py`, `config.py`) from opt-in library seams that require custom host integration or customer-operated infrastructure.

| Capability | Module | Origin | Status in v1.0.0 | External Infra / Wiring Required |
| --- | --- | --- | --- | --- |
| W3C Trace Context and OTel bridge | `minusgateway/trace_context.py` | Wave 1 | Built-in live | Optional OTLP collector endpoint via `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` |
| Routing strategies, affinity, loop guard | `minusgateway/routing_policy.py` | Wave 1 | Built-in live | Configure `routing_strategy`, `affinity_routing_enabled`, `loop_guard_enabled` |
| Pricing ledger and USD budgets | `minusgateway/pricing.py` | Phase 1-3 / Wave 1 | Built-in live | Configure `model_pricing` in `gateway.yaml` |
| Deterministic DLP / PII redaction | `minusgateway/dlp.py` | Phase 1-3 / v6 | Built-in live | Enable globally or per token (`dlp_enabled`) |
| Hash-chained audit log | `minusgateway/audit_log.py` | Phase 1-3 | Built-in live | Read via `GET /v1/audit` (admin key required) |
| Exact response cache | `minusgateway/response_cache.py` | Phase 1-3 | Built-in live | Enable via `response_cache_enabled` or `GATEWAY_RESPONSE_CACHE_ENABLED` |
| HTTP/HTTPS remote MCP proxy | `minusgateway/mcp_proxy.py` | Phase 1-3 / v6 | Built-in live | Configure remote `mcp_servers` and per-token tool ACLs |
| Batch recovery, idempotency, cancel | `minusgateway/batch_worker.py` | Wave 2 | Built-in live | Uses local SQLite `batch_jobs` table |
| Advisory SQLite process lock | `minusgateway/db_lock.py` | Wave 2 | Built-in live | Automatic on file-backed `GATEWAY_SQLITE_PATH` |
| Deploy stack (Docker, Prometheus, Grafana, systemd) | `deploy/` | Wave 2 | Ready to deploy | Supply secrets, reverse proxy TLS, and scrape bearer token |
| Offline reference pricing catalog | `minusgateway/pricing_catalog.py` | Wave 1 | Opt-in library seam | Caller imports and loads curated rates or offline JSON feed |
| Outbound budget webhooks (HMAC-SHA256) | `minusgateway/webhooks.py` | Wave 2 | Opt-in library seam | Host integration plus target HTTPS webhook endpoint |
| DLP-redacted trace replay recorder | `minusgateway/trace_replay.py` | Wave 2 | Opt-in library seam | Host integration and bounded storage wiring |
| Declarative zero-eval guardrails | `minusgateway/guardrails.py` | Wave 2 | Opt-in library seam | Host integration with `GuardrailPolicy` definitions |
| HA state backends and Postgres v6 DDL | `minusgateway/state_backend.py` | Wave 3 | Opt-in library seam | Customer Redis and/or Postgres HA infra plus adapter wiring |
| Multi-tenant RBAC and HS256 JWT | `minusgateway/tenant_rbac.py` | Wave 3 | Opt-in library seam | Host wiring; external OIDC IdP / RS256 JWKS requires external verification layer |
| Pluggable secret providers | `minusgateway/secrets_provider.py` | Wave 3 | Opt-in library seam | Customer Vault or AWS Secrets Manager / KMS infra plus wiring (no mandatory cloud SDKs) |
| Fail-closed compliance / ZDR filtering | `minusgateway/compliance.py` | Wave 3 | Opt-in library seam | Operator-supplied `AccountComplianceTags` and router integration |
| Semantic response cache | `minusgateway/semantic_cache.py` | Wave 3 | Opt-in library seam | Caller-supplied embedding vectors and host wiring |
| Cascading complexity model router | `minusgateway/complexity_router.py` | Wave 3 | Opt-in library seam | Caller-configured tier models and host wiring |

## Verified Benchmark Receipt

All numbers below come directly from this release session's verification receipts:

- **Pre-v1.0.0-wiring pytest suite**: `547 passed, 2 warnings in 42.77s`.
- **Quick synthetic mock benchmark**: `seed=42`, Python `3.13.14`, Windows 11, commit `4391a37` (`bench/run_benchmarks.py --quick --mode mock`).

| Measurement | p50 | p95 | p99 | Throughput / Notes |
| --- | --- | --- | --- | --- |
| Non-stream baseline (`MockTransport`) | `0.153 ms` | `0.209 ms` | `0.243 ms` | Direct upstream baseline |
| Gateway ASGI non-stream | `1.502 ms` | `1.942 ms` | `2.190 ms` | Full middleware, auth, WAL acquire+commit, routing |
| Overhead delta (gateway - baseline) | `1.349 ms` | `1.734 ms` | `1.947 ms` | Local control-plane delta |
| Streaming TTFT (direct ASGI) | `1.268 ms` | `1.505 ms` | `1.582 ms` | Bypasses `httpx.ASGITransport` buffering |
| Concurrent SSE throughput | N/A | N/A | N/A | `149.83 streams/s` (`8/8`, `0 leaked`) |
| `QuotaLedger` WAL RPS | N/A | N/A | N/A | `1589.82 ops/s` (`80 ops`, `0 leaked`) |
| Failover `503` recovery | N/A | N/A | N/A | 1st `3.453 ms`, 2nd post-OPEN `1.581 ms` (`cb=OPEN`, `skipped=True`, `0 leaked`) |

> [!WARNING]
> These benchmark figures were collected against a local, single-host synthetic mock upstream on Windows 11. They measure local ASGI framework, SSE parsing, SQLite WAL, and failover control-plane overhead only. They do not represent live WAN latency, DNS or TLS handshake time, remote LLM generation speed, Linux container performance, or multi-node HA throughput. Run `python bench/run_benchmarks.py --quick` (or `--mode loopback`) on your target host to collect local baselines.

## Honest Non-Goals and Boundaries

- **No dynamic Python code evaluation**: Guardrails (`minusgateway/guardrails.py`), routing policies, and config loading do not execute arbitrary Python via `eval` or `exec`.
- **No stdio MCP subprocess execution**: `minusgateway/mcp_proxy.py` supports HTTP and HTTPS remote MCP servers only, subject to SSRF validation and per-token tool ACLs.
- **No open pass-through proxy URLs**: Upstream provider endpoints, remote MCP targets, outbound webhook URLs, Vault URLs, and OTLP collector endpoints are validated via `validate_provider_url` to block SSRF.
- **No formal compliance certification claimed**: `minusgateway` does not claim SOC 2, HIPAA, ISO 27001, or PCI-DSS certification. Features such as DLP redaction, hash-chained audit logs, compliance tags, and hardened systemd units are technical building blocks only; operators remain responsible for regulatory assessment, contractual controls, and independent audits.
- **No multi-writer SQLite clustering**: The default SQLite WAL deployment is single-node only. Multi-replica HA requires wiring an external backend such as Redis or Postgres (`minusgateway/state_backend.py`) into the host runtime.
- **No bundled RS256 JWKS client or mandatory cloud SDKs**: `minusgateway/tenant_rbac.py` implements pure-stdlib HS256 JWT verification only; OIDC discovery and asymmetric JWKS rotation require an external auth proxy or additional verifier integration.
