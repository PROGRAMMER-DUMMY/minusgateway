"""Unit tests for batch worker recovery/concurrency/cancellation and budget webhooks."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from minusgateway.batch_worker import (
    RECOVERY_ERROR_TEXT,
    BatchWorkerManager,
    compute_batch_idempotency_key,
)
from minusgateway.quota_ledger import QuotaLedger
from minusgateway.security import SSRFBlockedError
from minusgateway.webhooks import (
    DEFAULT_BUDGET_THRESHOLDS,
    SIGNATURE_HEADER_NAME,
    BudgetWebhookDispatcher,
    compute_webhook_signature,
    verify_webhook_signature,
)


async def test_recover_interrupted_batches_updates_stuck_jobs_in_sqlite(tmp_path: Path) -> None:
    db_path = tmp_path / "batch_recovery.db"
    ledger = QuotaLedger(sqlite_path=str(db_path))
    try:
        await ledger.create_batch_job(
            batch_id="batch_stuck_in_progress",
            endpoint="/v1/chat/completions",
            model="gpt-4o-mini",
            requests=[{"custom_id": "r1", "body": {"messages": []}}],
        )
        await ledger.update_batch_job("batch_stuck_in_progress", status="in_progress")

        await ledger.create_batch_job(
            batch_id="batch_stuck_validating",
            endpoint="/v1/embeddings",
            model="text-embedding-3-small",
            requests=[{"custom_id": "r2", "body": {"input": "hi"}}],
        )
        await ledger.update_batch_job("batch_stuck_validating", status="validating")

        await ledger.create_batch_job(
            batch_id="batch_queued",
            endpoint="/v1/chat/completions",
            model="gpt-4o-mini",
            requests=[{"custom_id": "r3", "body": {"messages": []}}],
        )

        await ledger.create_batch_job(
            batch_id="batch_done",
            endpoint="/v1/chat/completions",
            model="gpt-4o-mini",
            requests=[{"custom_id": "r4", "body": {"messages": []}}],
        )
        await ledger.update_batch_job("batch_done", status="completed", completed=True)

        manager = BatchWorkerManager(max_concurrency=2)
        recovered = await manager.recover_interrupted_batches(ledger)
        assert set(recovered) == {"batch_stuck_in_progress", "batch_stuck_validating"}

        stuck_ip = await ledger.get_batch_job("batch_stuck_in_progress")
        assert stuck_ip is not None
        assert stuck_ip["status"] == "failed"
        assert stuck_ip["error_text"] == RECOVERY_ERROR_TEXT
        assert stuck_ip["completed_at"] is not None

        stuck_val = await ledger.get_batch_job("batch_stuck_validating")
        assert stuck_val is not None
        assert stuck_val["status"] == "failed"
        assert stuck_val["error_text"] == RECOVERY_ERROR_TEXT
        assert stuck_val["completed_at"] is not None

        queued = await ledger.get_batch_job("batch_queued")
        assert queued is not None
        assert queued["status"] == "queued"

        done = await ledger.get_batch_job("batch_done")
        assert done is not None
        assert done["status"] == "completed"
    finally:
        ledger.close()


async def test_batch_worker_cooperative_cancellation_and_errors() -> None:
    manager = BatchWorkerManager(max_concurrency=1)
    executed: list[str] = []
    items = [{"custom_id": f"item-{i}"} for i in range(5)]

    async def worker(item: dict[str, Any]) -> dict[str, Any]:
        cid = str(item["custom_id"])
        executed.append(cid)
        if cid == "item-0":
            assert manager.request_cancel("batch-cancel") is True
            assert manager.request_cancel("batch-cancel") is False
            assert manager.is_cancelled("batch-cancel") is True
            return {"ok": True}
        raise RuntimeError("should not run after cancellation")

    results = await manager.run_batch_items("batch-cancel", items, worker)
    assert executed == ["item-0"]
    assert results[0]["custom_id"] == "item-0"
    assert results[0]["status_code"] == 200
    assert results[0]["response"] == {"ok": True}
    for idx in range(1, 5):
        assert results[idx]["custom_id"] == f"item-{idx}"
        assert results[idx]["cancelled"] is True
        assert results[idx]["status_code"] == 499

    manager.clear_cancel("batch-cancel")
    assert manager.is_cancelled("batch-cancel") is False

    async def failing_worker(item: dict[str, Any]) -> dict[str, Any]:
        if item["custom_id"] == "bad":
            raise RuntimeError("upstream failed with key sk-proj-secretvalue12345678")
        return {"status_code": 201, "response": {"id": item["custom_id"]}}

    err_results = await manager.run_batch_items(
        "batch-errors",
        [{"custom_id": "good"}, {"custom_id": "bad"}],
        failing_worker,
    )
    assert err_results[0] == {"custom_id": "good", "status_code": 201, "response": {"id": "good"}}
    assert err_results[1]["custom_id"] == "bad"
    assert err_results[1]["status_code"] == 500
    assert "sk-proj-secretvalue12345678" not in err_results[1]["error"]["message"]
    assert "[REDACTED" in err_results[1]["error"]["message"]


async def test_batch_worker_respects_max_concurrency_semaphore() -> None:
    manager = BatchWorkerManager(max_concurrency=2)
    active = 0
    peak = 0
    items = [{"custom_id": f"job-{i}"} for i in range(6)]

    async def worker(item: dict[str, Any]) -> dict[str, Any]:
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        await asyncio.sleep(0.02)
        active -= 1
        return {"done": item["custom_id"]}

    results = await manager.run_batch_items("batch-sem", items, worker)
    assert peak == 2
    assert len(results) == 6
    assert [r["custom_id"] for r in results] == [f"job-{i}" for i in range(6)]


def test_batch_idempotency_key_determinism_and_validation() -> None:
    reqs_a = [{"custom_id": "1", "body": {"model": "m", "messages": [{"role": "user", "content": "hi"}]}}]
    reqs_b = [{"body": {"messages": [{"content": "hi", "role": "user"}], "model": "m"}, "custom_id": "1"}]

    k1 = compute_batch_idempotency_key("/v1/chat/completions", "m", reqs_a, caller_id="tok_abc")
    k2 = compute_batch_idempotency_key("/v1/chat/completions", "m", reqs_b, caller_id="tok_abc")
    k3 = compute_batch_idempotency_key("/v1/chat/completions", "m", reqs_a, caller_id="tok_other")

    assert len(k1) == 64
    assert k1 == k2
    assert k1 != k3

    with pytest.raises(ValueError):
        BatchWorkerManager(max_concurrency=0)


@pytest.mark.parametrize(
    "blocked_url",
    [
        "http://hooks.example.com/budget",
        "https://127.0.0.1/budget",
        "https://localhost/budget",
        "https://169.254.169.254/latest/meta-data",
        "http://169.254.169.254/latest/meta-data",
        "https://10.0.0.12/budget",
    ],
)
def test_webhook_ssrf_rejection_when_allow_local_false(blocked_url: str) -> None:
    with pytest.raises(SSRFBlockedError):
        BudgetWebhookDispatcher(blocked_url, allow_local=False)


def test_webhook_allow_local_permits_loopback_but_blocks_metadata() -> None:
    dispatcher = BudgetWebhookDispatcher("http://127.0.0.1:9999/hook", allow_local=True)
    assert dispatcher.webhook_url == "http://127.0.0.1:9999/hook"

    with pytest.raises(SSRFBlockedError):
        BudgetWebhookDispatcher("http://169.254.169.254/latest/meta-data", allow_local=True)


def test_webhook_hmac_sign_verify_roundtrip_and_rejections() -> None:
    secret = "whsec_test_secret_123456"
    body = b'{"event":"budget.threshold_exceeded","used":8.5}'
    ts = "1700000000"

    header = compute_webhook_signature(secret, ts, body)
    assert header.startswith(f"t={ts},v1=")

    assert verify_webhook_signature(secret, header, body, max_skew_seconds=300, now_ts=1700000100.0)
    assert not verify_webhook_signature(secret, header, body, max_skew_seconds=300, now_ts=1700000301.0)
    assert not verify_webhook_signature(secret, header, body + b" ", max_skew_seconds=300, now_ts=1700000000.0)
    assert not verify_webhook_signature("whsec_wrong_secret", header, body, max_skew_seconds=300, now_ts=1700000000.0)
    assert not verify_webhook_signature(secret, "t=notanumber,v1=deadbeef", body, now_ts=1700000000.0)
    assert not verify_webhook_signature(secret, "", body, now_ts=1700000000.0)
    assert not verify_webhook_signature(secret, f"t={ts},t={ts},v1=deadbeef", body, now_ts=1700000000.0)


async def test_webhook_thresholds_cooldown_dedup_and_signing() -> None:
    received: list[tuple[dict[str, Any], dict[str, str], bytes]] = []
    secret = "whsec_signing_key_987654321"

    def handler(request: httpx.Request) -> httpx.Response:
        raw_body = request.content
        received.append((json.loads(raw_body.decode("utf-8")), dict(request.headers), raw_body))
        return httpx.Response(200, json={"ok": True})

    dispatcher = BudgetWebhookDispatcher(
        "https://hooks.example.com/budget",
        signing_secret=secret,
        thresholds=DEFAULT_BUDGET_THRESHOLDS,
        cooldown_seconds=3600.0,
        transport=httpx.MockTransport(handler),
    )
    try:
        assert await dispatcher.check_and_notify("tok_abc123", used=79.0, limit=100.0, now_ts=1000.0) == []
        assert received == []

        fired_80 = await dispatcher.check_and_notify("tok_abc123", used=82.0, limit=100.0, now_ts=1010.0)
        assert fired_80 == [0.80]
        assert len(received) == 1

        payload, headers, raw_body = received[0]
        sig = headers[SIGNATURE_HEADER_NAME.lower()]
        assert verify_webhook_signature(secret, sig, raw_body, max_skew_seconds=60, now_ts=1010.0)
        assert payload["token_id"] == "tok_abc123"
        assert payload["threshold"] == 0.80
        assert "prompt" not in payload
        assert "api_key" not in payload

        # Duplicate within cooldown is suppressed.
        assert await dispatcher.check_and_notify("tok_abc123", used=85.0, limit=100.0, now_ts=2000.0) == []
        assert len(received) == 1

        # Crossing 95% and 100% fires both remaining thresholds.
        fired_high = await dispatcher.check_and_notify("tok_abc123", used=105.0, limit=100.0, now_ts=2100.0)
        assert fired_high == [0.95, 1.00]
        assert len(received) == 3

        # After cooldown elapses, thresholds fire again.
        fired_after = await dispatcher.check_and_notify("tok_abc123", used=82.0, limit=100.0, now_ts=4611.0)
        assert fired_after == [0.80]
        assert len(received) == 4
    finally:
        await dispatcher.aclose()


async def test_webhook_scrubs_secrets_in_errors_and_payload() -> None:
    signing_secret = "whsec_super_secret_signing_999"
    leaked_config_key = "custom-internal-token-abcdef123456"
    seen_payloads: list[dict[str, Any]] = []

    def failing_handler(request: httpx.Request) -> httpx.Response:
        seen_payloads.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(
            500,
            text=f"failed auth sk-proj-badsecret12345678 and {leaked_config_key} and {signing_secret}",
        )

    dispatcher = BudgetWebhookDispatcher(
        "https://hooks.example.com/budget",
        signing_secret=signing_secret,
        known_secrets=(leaked_config_key,),
        transport=httpx.MockTransport(failing_handler),
    )
    try:
        fired = await dispatcher.check_and_notify(
            "sk-proj-tokenleak12345678",
            used=90.0,
            limit=100.0,
            now_ts=1000.0,
        )
        assert fired == []
        assert len(seen_payloads) == 1
        assert "sk-proj-tokenleak12345678" not in seen_payloads[0]["token_id"]
        assert "sk-proj-badsecret12345678" not in dispatcher.last_error
        assert leaked_config_key not in dispatcher.last_error
        assert signing_secret not in dispatcher.last_error
        assert "[REDACTED" in dispatcher.last_error
    finally:
        await dispatcher.aclose()


async def test_webhook_disabled_when_url_empty() -> None:
    dispatcher = BudgetWebhookDispatcher("")
    try:
        assert dispatcher.webhook_url == ""
        assert await dispatcher.check_and_notify("tok_1", used=100.0, limit=10.0) == []
    finally:
        await dispatcher.aclose()
