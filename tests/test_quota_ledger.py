"""Unit tests for QuotaLedger headroom selection, concurrency spread, and persistence."""

from __future__ import annotations

from pathlib import Path

from minusgateway.config import build_model_limits, build_provider_defaults
from minusgateway.models import AccountSlot, GatewayConfig, LangfuseSettings, ServerSettings
from minusgateway.quota_ledger import QuotaLedger


def _make_config(accounts: list[AccountSlot], sqlite_path: str = ":memory:") -> GatewayConfig:
    return GatewayConfig(
        server=ServerSettings(sqlite_path=sqlite_path),
        client_keys={"mgw-test"},
        accounts=accounts,
        provider_defaults=build_provider_defaults(),
        model_limits=build_model_limits(),
        langfuse=LangfuseSettings(enabled=False),
    )


def _make_gemini_accounts(count: int, *, shared_group: str | None = None) -> list[AccountSlot]:
    return [
        AccountSlot(
            id=f"gemini-{i}",
            provider="gemini",
            base_url="https://generativelanguage.googleapis.com/v1beta/openai/",
            api_key=f"AIzaTestKey{i:02d}",
            quota_group=shared_group or f"gemini-proj-{i}",
        )
        for i in range(count)
    ]


async def test_concurrent_leases_spread_across_independent_keys() -> None:
    ledger = QuotaLedger(sqlite_path=":memory:")
    cfg = _make_config(_make_gemini_accounts(8))
    targets = [("gemini", "models/gemini-3.5-flash-lite")]

    leases = []
    for _ in range(8):
        lease = await ledger.acquire_next_lease(targets=targets, config=cfg, estimated_tokens=100)
        assert lease is not None
        leases.append(lease)

    assert [lease.account.id for lease in leases] == [f"gemini-{i}" for i in range(8)]
    for lease in leases:
        await ledger.commit_success(lease, actual_tokens=80)
    ledger.close()


async def test_shared_quota_group_respects_combined_rpm_cap() -> None:
    ledger = QuotaLedger(sqlite_path=":memory:")
    cfg = _make_config(_make_gemini_accounts(2, shared_group="shared-gcp"))
    targets = [("gemini", "models/gemini-4-hydrogen")]

    for _ in range(5):
        lease = await ledger.acquire_next_lease(targets=targets, config=cfg, estimated_tokens=100)
        assert lease is not None
        await ledger.commit_success(lease, actual_tokens=100)

    exhausted = await ledger.acquire_next_lease(targets=targets, config=cfg, estimated_tokens=100)
    assert exhausted is None
    ledger.close()


async def test_no_tier_blocking_allows_any_catalog_model() -> None:
    ledger = QuotaLedger(sqlite_path=":memory:")
    nv_acc = AccountSlot(
        id="nvidia-0",
        provider="nvidia",
        base_url="https://integrate.api.nvidia.com/v1",
        api_key="nvapi-0",
        quota_group="nvidia-proj-0",
    )
    cfg = _make_config(_make_gemini_accounts(1) + [nv_acc])

    for provider, model_id, est in (
        ("gemini", "models/gemini-2.5-pro", 500),
        ("gemini", "models/gemma-4-31b-it", 20000),
        ("nvidia", "moonshotai/kimi-k3.1-pro", 2000),
    ):
        lease = await ledger.acquire_next_lease(
            targets=[(provider, model_id)],
            config=cfg,
            estimated_tokens=est,
        )
        assert lease is not None
        assert lease.model == model_id
        await ledger.commit_success(lease, actual_tokens=100)
    ledger.close()


async def test_sqlite_persists_rpd_and_cooldown_across_restart(tmp_path: Path) -> None:
    db_path = str(tmp_path / "quotas.db")
    cfg = _make_config(_make_gemini_accounts(1), sqlite_path=db_path)
    targets = [("gemini", "models/gemini-4-hydrogen")]

    ledger1 = QuotaLedger(sqlite_path=db_path)
    lease = await ledger1.acquire_next_lease(targets=targets, config=cfg, estimated_tokens=50)
    assert lease is not None
    await ledger1.mark_failure(lease, status_code=429, error_text="quota exceeded perDay")
    ledger1.close()

    ledger2 = QuotaLedger(sqlite_path=db_path)
    blocked = await ledger2.acquire_next_lease(targets=targets, config=cfg, estimated_tokens=50)
    assert blocked is None
    ledger2.close()
