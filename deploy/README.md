# Deployment Guide

This directory contains container, observability, and systemd artifacts for running `minusgateway` in production or local staging.

## Single-Node SQLite Volume Invariant

`minusgateway` persists quota state, cooldowns, and API token records in a local SQLite database (`GATEWAY_SQLITE_PATH`, default `data/gateway_quotas.db`). Keep exactly one running `minusgateway` process attached to a given SQLite volume. Do not scale horizontally across multiple replicas sharing the same database file or mount it over a network filesystem.

## Docker Compose

All relative paths in `deploy/docker-compose.yml` resolve relative to `deploy/`.

1. Prepare the persistent data directory and secrets:

   ```bash
   mkdir -p deploy/data
   # On Linux, grant ownership to container UID/GID 10001:
   sudo chown 10001:10001 deploy/data
   export GF_SECURITY_ADMIN_PASSWORD="replace-with-strong-password"
   ```

2. Ensure `gateway.yaml` exists at the repository root (mounted read-only as `../gateway.yaml`). If `.env` exists at the repository root, it is loaded automatically as an optional `env_file`; otherwise pass required variables through the shell environment.

3. Start the stack:

   ```bash
   docker compose -f deploy/docker-compose.yml up --build -d
   ```

All published ports bind to `127.0.0.1` only:
- `minusgateway`: `http://127.0.0.1:8000` (readiness: `/readyz`, liveness: `/livez`, metrics: `/metrics`)
- `otel-collector`: `http://127.0.0.1:4318` (OTLP HTTP)
- `prometheus`: `http://127.0.0.1:9090`
- `grafana`: `http://127.0.0.1:3000`

### Prometheus Scrape Authentication

`GET /metrics` requires a valid gateway bearer token (or an admin token when `strict_admin_telemetry: true` is configured). No secrets are stored in `deploy/prometheus.yml`. To enable authenticated scraping, mount a read-only token file into the Prometheus container and uncomment the `authorization` block in `deploy/prometheus.yml` referencing `credentials_file`.

## Standalone Dockerfile

Build from the repository root so `pyproject.toml`, `README.md`, `LICENSE`, and `minusgateway/` are in the build context. No `.env` file or `data/` directory is copied into the image.

```bash
docker build -f deploy/Dockerfile -t minusgateway:local .
docker run --rm \
  -p 127.0.0.1:8000:8000 \
  --env-file .env \
  -v "$(pwd)/data:/app/data" \
  -v "$(pwd)/gateway.yaml:/app/gateway.yaml:ro" \
  minusgateway:local
```

The image uses a multi-stage `python:3.13-slim` build, installs the package as non-root user `minusgateway` (UID/GID `10001`), exposes port `8000`, and defines a `HEALTHCHECK` against `http://127.0.0.1:8000/readyz`.

## Hardened systemd Service

1. Create the service user and directories:

   ```bash
   sudo groupadd --system minusgateway
   sudo useradd --system --gid minusgateway --home-dir /var/lib/minusgateway --shell /usr/sbin/nologin minusgateway
   sudo install -d -o minusgateway -g minusgateway -m 0750 /var/lib/minusgateway /var/lib/minusgateway/data
   sudo install -d -o root -g minusgateway -m 0750 /etc/minusgateway
   ```

2. Install the package into `/opt/minusgateway/venv`, place `gateway.yaml` and `gateway.env` in `/etc/minusgateway/` (mode `0640`, owned `root:minusgateway`), and enable the unit:

   ```bash
   sudo cp deploy/systemd/minusgateway.service /etc/systemd/system/minusgateway.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now minusgateway.service
   ```

The unit enforces `NoNewPrivileges=true`, `ProtectSystem=strict`, `PrivateTmp=true`, and restricts writes strictly to `/var/lib/minusgateway/data`.

## Grafana and OpenTelemetry Collector

- **Grafana**: Add Prometheus (`http://prometheus:9090`) as a data source, then import `deploy/grafana/minusgateway-dashboard.json` (also mounted at `/var/lib/grafana/dashboards/minusgateway-dashboard.json` inside the container). Every panel queries exact metrics emitted by `minusgateway/events.py`: request rate, error rate, request latency p95, TTFT p95, active streams, token rate, failover counts, and dropped telemetry events.
- **OTel Collector**: `deploy/otel-collector.yaml` listens for OTLP HTTP traffic on port `4318`, batches spans, and exports them using the `debug` exporter at `basic` verbosity to avoid logging span attributes or credentials. Because `minusgateway` validates `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` with SSRF protections, targeting `http://otel-collector:4318/v1/traces` inside Docker Compose requires enabling `allow_local_providers: true` or adding the Docker subnet to `allowed_local_cidrs` in `gateway.yaml`.
