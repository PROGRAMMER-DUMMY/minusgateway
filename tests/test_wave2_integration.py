"""Integration tests for Wave 2: batch recovery, batch cancellation, and SQLite process lock warning."""

from __future__ import annotations

import logging
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from minusgateway.app import create_app
from minusgateway.db_lock import SqliteProcessLock
from minusgateway.models import (
    AccountSlot,
    GatewayConfig,
    LangfuseSettings,
    ModelQuotaSpec,
    ServerSettings,
)
from minusgateway.providers.registry import BUILTIN_PROVIDER_SPECS
from minusgateway.quota_ledger import QuotaLedger


def _make_cfg(tmp_path: Path) -> GatewayConfig:
    spec = BUILTIN_PROVIDER_SPECS["nvidia"]
    return GatewayConfig(
        server=ServerSettings(
            host="127.0.0.1",
            port=8000,
            sqlite_path=str(tmp_path / "wave2.db"),
            request_timeout_seconds=10.0,
            stream_total_timeout_seconds=10.0,
            max_failover_attempts=2,
            catalog_ttl_seconds=300.0,
            metrics_enabled=False,
        ),
        accounts=(
            AccountSlot(
                id="nvidia-0",
                provider="nvidia",
                base_url="https://integrate.api.nvidia.com/v1",
                api_key="nv-test-0",
                quota_group="nvidia-0",
                priority=1,
                source_var="NVIDIA_API_KEY",
            ),
        ),
        client_keys=("client-key-w2",),
        admin_keys=("admin-key-w2",),
        langfuse=LangfuseSettings(enabled=False),
        model_limits={"nvidia/test-model": ModelQuotaSpec(rpm=100, tpm=500000, rpd=1000)},
        provider_defaults={"nvidia": ModelQuotaSpec(rpm=100, tpm=500000, rpd=1000)},
        providers={"nvidia": spec},
    )


async def test_startup_recovers_interrupted_batch_and_cancel_endpoint_works(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path)
    ledger = QuotaLedger(sqlite_path=cfg.server.sqlite_path)
    try:
        stuck = await ledger.create_batch_job(
            batch_id="batch_stuck_1",
            endpoint="/v1/chat/completions",
            model="nvidia/test-model",
            requests=[{"custom_id": "r1", "body": {"messages": [{"role": "user", "content": "hi"}]}}],
            created_by="seed",
        )
        await ledger.update_batch_job(stuck["batch_id"], status="in_progress")
        cancel_target = await ledger.create_batch_job(
            batch_id="batch_cancel_1",
            endpoint="/v1/chat/completions",
            model="nvidia/test-model",
            requests=[{"custom_id": "r2", "body": {"messages": [{"role": "user", "content": "bye"}]}}],
            created_by="seed",
        )
    finally:
        ledger.close()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/models":
            return httpx.Response(200, json={"data": [{"id": "nvidia/test-model"}]})
        return httpx.Response(404)

    app = create_app(config=cfg, transport=httpx.MockTransport(handler))
    with TestClient(app) as client:
        h = {"Authorization": "Bearer admin-key-w2"}
        recovered = client.get(f"/v1/batches/{stuck['batch_id']}", headers=h)
        assert recovered.status_code == 200
        assert recovered.json()["status"] == "failed"
        assert "restart" in recovered.json()["error_text"].lower()

        cancelled = client.post(f"/v1/batches/{cancel_target['batch_id']}/cancel", headers=h)
        assert cancelled.status_code == 200
        assert cancelled.json()["status"] == "cancelled"

        # Non-owner inference key cannot access seed-owned batches (uniform 404).
        member_h = {"Authorization": "Bearer client-key-w2"}
        assert client.get(f"/v1/batches/{stuck['batch_id']}", headers=member_h).status_code == 404
        assert client.post(f"/v1/batches/{stuck['batch_id']}/cancel", headers=member_h).status_code == 404

        missing = client.post("/v1/batches/does-not-exist/cancel", headers=h)
        assert missing.status_code == 404


def test_sqlite_lock_contention_logs_warning_without_crashing(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    cfg = _make_cfg(tmp_path)
    external_lock = SqliteProcessLock(cfg.server.sqlite_path)
    assert external_lock.acquire() is True
    try:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"data": []})

        app = create_app(config=cfg, transport=httpx.MockTransport(handler))
        with caplog.at_level(logging.WARNING, logger="minusgateway.app"):
            with TestClient(app) as client:
                assert client.get("/readyz").status_code == 200
        assert any("SQLite lock" in rec.message for rec in caplog.records)
    finally:
        external_lock.release()
