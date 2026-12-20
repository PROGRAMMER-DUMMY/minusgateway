"""Unit tests for minusgateway.secrets_provider and minusgateway.compliance."""

from __future__ import annotations

import ast
import json
import os
import pathlib

import httpx
import pytest

from minusgateway.compliance import (
    AccountComplianceTags,
    ComplianceHeaderError,
    CompliancePolicy,
    filter_targets_by_compliance,
    is_account_compliant,
    parse_compliance_header,
)
from minusgateway.secrets_provider import (
    AwsSecretsManagerProvider,
    EnvSecretProvider,
    SecretProvider,
    VaultHttpSecretProvider,
)
from minusgateway.security import SSRFBlockedError


async def test_env_secret_provider_lookup_missing_and_snapshot() -> None:
    source = {"OPENAI_API_KEY": "sk-env-value", "EMPTY_VAL": ""}
    provider = EnvSecretProvider(source)
    assert isinstance(provider, SecretProvider)
    assert provider.provider_name == "env"

    assert await provider.get_secret("OPENAI_API_KEY") == "sk-env-value"
    assert await provider.get_secret(" EMPTY_VAL ") == ""
    assert await provider.get_secret("MISSING_KEY") is None

    # Mutating the injected mapping after initialization does not affect the snapshot.
    source["OPENAI_API_KEY"] = "mutated"
    source["NEW_KEY"] = "added"
    assert await provider.get_secret("OPENAI_API_KEY") == "sk-env-value"
    assert await provider.get_secret("NEW_KEY") is None

    # Default constructor snapshots os.environ without mutating it.
    before = dict(os.environ)
    default_provider = EnvSecretProvider()
    assert await default_provider.get_secret("MINUSGATEWAY_DEFINITELY_MISSING_VAR") is None
    assert dict(os.environ) == before


@pytest.mark.parametrize(
    "bad_key",
    ["", "   ", "\t", "KEY\nNAME", "KEY\rNAME", "KEY\x00NAME", "KEY\x7fNAME"],
)
async def test_env_secret_provider_rejects_invalid_keys(bad_key: str) -> None:
    provider = EnvSecretProvider({"VALID": "1"})
    with pytest.raises(ValueError):
        await provider.get_secret(bad_key)


@pytest.mark.parametrize(
    "blocked_url",
    [
        "http://127.0.0.1:8200",
        "https://127.0.0.1",
        "https://localhost",
        "http://169.254.169.254",
        "https://169.254.169.254",
        "http://vault.example.com",
        "https://vault.example.com:8200",
        "https://vault.internal",
        "https://user:pass@vault.example.com",
        "https://vault.example.com/v1?token=abc",
    ],
)
def test_vault_provider_ssrf_rejected_by_default(blocked_url: str) -> None:
    with pytest.raises(SSRFBlockedError):
        VaultHttpSecretProvider(blocked_url, token="vault-secret-token-12345")


def test_vault_provider_metadata_blocked_even_with_allow_local() -> None:
    with pytest.raises(SSRFBlockedError):
        VaultHttpSecretProvider(
            "http://169.254.169.254",
            token="vault-secret-token-12345",
            allow_local=True,
        )


def test_vault_provider_init_validation() -> None:
    with pytest.raises(ValueError):
        VaultHttpSecretProvider("https://vault.example.com", token="")
    with pytest.raises(ValueError):
        VaultHttpSecretProvider("https://vault.example.com", token="tok\n123")
    with pytest.raises(ValueError):
        VaultHttpSecretProvider("https://vault.example.com", token="valid-token", mount="../sys")
    with pytest.raises(ValueError):
        VaultHttpSecretProvider("https://vault.example.com", token="valid-token", timeout_seconds=0.0)
    with pytest.raises(ValueError):
        VaultHttpSecretProvider("https://vault.example.com", token="valid-token", timeout_seconds=True)  # type: ignore[arg-type]


async def test_vault_provider_kv_v2_round_trip_and_allow_local() -> None:
    seen_requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append(request)
        if request.url.path == "/v1/kv/data/providers/openai":
            return httpx.Response(
                200,
                json={"data": {"data": {"api_key": "vault-openai-key", "value": "default-val"}}},
            )
        if request.url.path == "/v1/kv/data/providers/nullfield":
            return httpx.Response(200, json={"data": {"data": None}})
        if request.url.path == "/v1/kv/data/providers/missing":
            return httpx.Response(404, json={"errors": []})
        return httpx.Response(500, text="unexpected path")

    provider = VaultHttpSecretProvider(
        "http://127.0.0.1:8200/",
        token="s.myvaulttoken123456",
        mount="kv",
        allow_local=True,
        transport=httpx.MockTransport(handler),
    )
    try:
        assert isinstance(provider, SecretProvider)
        assert provider.provider_name == "vault_http"

        assert await provider.get_secret("providers/openai#api_key") == "vault-openai-key"
        assert await provider.get_secret("providers/openai") == "default-val"
        assert await provider.get_secret("providers/openai#nonexistent") is None
        assert await provider.get_secret("providers/nullfield") is None
        assert await provider.get_secret("providers/missing#api_key") is None

        assert len(seen_requests) == 5
        assert seen_requests[0].method == "GET"
        assert str(seen_requests[0].url) == "http://127.0.0.1:8200/v1/kv/data/providers/openai"
        assert seen_requests[0].headers["x-vault-token"] == "s.myvaulttoken123456"
    finally:
        await provider.aclose()


@pytest.mark.parametrize(
    "bad_key",
    [
        "",
        "   ",
        "..",
        "../sys/auth",
        "providers/../admin#api_key",
        "providers/./openai",
        "providers/%2e%2e/admin",
        "providers/%252e%252e/admin",
        "providers\\..\\admin",
        "providers/openai\n#api_key",
        "providers/openai\x00#api_key",
        "providers/openai?raw=1",
        "providers/openai#",
        "providers/openai#a#b",
        "providers//openai",
    ],
)
async def test_vault_provider_rejects_path_traversal_and_bad_keys(bad_key: str) -> None:
    called = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, json={"data": {"data": {"value": "should-not-hit"}}})

    provider = VaultHttpSecretProvider(
        "https://vault.example.com",
        token="s.myvaulttoken123456",
        transport=httpx.MockTransport(handler),
    )
    try:
        with pytest.raises(ValueError):
            await provider.get_secret(bad_key)
        assert called is False
    finally:
        await provider.aclose()


@pytest.mark.parametrize("token", ["s.supersecretvaulttoken99", "tok123"])
async def test_vault_provider_scrubs_token_from_errors(token: str) -> None:
    def http_error_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, text=f"permission denied for token {token}")

    provider = VaultHttpSecretProvider(
        "https://vault.example.com",
        token=token,
        transport=httpx.MockTransport(http_error_handler),
    )
    try:
        with pytest.raises(RuntimeError) as exc_info:
            await provider.get_secret("providers/openai#api_key")
        assert token not in str(exc_info.value)
        assert "REDACTED" in str(exc_info.value)
    finally:
        await provider.aclose()

    def transport_error_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"boom while sending {token}")

    failing_provider = VaultHttpSecretProvider(
        "https://vault.example.com",
        token=token,
        transport=httpx.MockTransport(transport_error_handler),
    )
    try:
        with pytest.raises(RuntimeError) as exc_info:
            await failing_provider.get_secret("providers/openai#api_key")
        assert token not in str(exc_info.value)
        assert "REDACTED" in str(exc_info.value)
    finally:
        await failing_provider.aclose()

    def bad_json_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=f"not-json token={token}")

    json_provider = VaultHttpSecretProvider(
        "https://vault.example.com",
        token=token,
        transport=httpx.MockTransport(bad_json_handler),
    )
    try:
        with pytest.raises(RuntimeError) as exc_info:
            await json_provider.get_secret("providers/openai#api_key")
        assert token not in str(exc_info.value)
        assert "REDACTED" in str(exc_info.value)
    finally:
        await json_provider.aclose()


async def test_aws_secrets_manager_provider_sync_and_async_seams() -> None:
    store = {"prod/llm/openai": json.dumps({"api_key": "aws-val"})}
    sync_calls: list[str] = []

    def sync_fetch(name: str) -> str | None:
        sync_calls.append(name)
        return store.get(name)

    sync_provider = AwsSecretsManagerProvider(sync_fetch)
    assert isinstance(sync_provider, SecretProvider)
    assert sync_provider.provider_name == "aws_secrets_manager"
    assert await sync_provider.get_secret("prod/llm/openai") == store["prod/llm/openai"]
    assert await sync_provider.get_secret("prod/llm/missing") is None
    assert sync_calls == ["prod/llm/openai", "prod/llm/missing"]

    async_calls: list[str] = []

    async def async_fetch(name: str) -> str | None:
        async_calls.append(name)
        return store.get(name)

    async_provider = AwsSecretsManagerProvider(async_fetch)
    assert await async_provider.get_secret(" prod/llm/openai ") == store["prod/llm/openai"]
    assert await async_provider.get_secret("prod/llm/missing") is None
    assert async_calls == ["prod/llm/openai", "prod/llm/missing"]

    for bad_name in ("", "   ", "bad\nname", "bad\x00name"):
        with pytest.raises(ValueError):
            await sync_provider.get_secret(bad_name)

    with pytest.raises(TypeError):
        AwsSecretsManagerProvider("not-callable")  # type: ignore[arg-type]

    bad_return_provider = AwsSecretsManagerProvider(lambda _name: 123)  # type: ignore[arg-type,return-value]
    with pytest.raises(TypeError):
        await bad_return_provider.get_secret("prod/llm/openai")


def test_compliance_policy_and_fail_closed_filtering() -> None:
    candidates = [
        ("acct_eu_zdr_paid", "m1"),
        ("acct_untagged", "m2"),
        ("acct_eu_free", "m3"),
        ("acct_us_zdr_paid", "m4"),
        ("acct_eu_train_paid", "m5"),
        ("acct_eu_zdr_paid_2", "m6"),
    ]
    account_tags = {
        "acct_eu_zdr_paid": AccountComplianceTags(
            zero_data_retention=True,
            no_training=True,
            region="eu",
            tier="enterprise",
        ),
        "acct_eu_free": AccountComplianceTags(
            zero_data_retention=True,
            no_training=True,
            region="eu",
            tier="free",
        ),
        "acct_us_zdr_paid": AccountComplianceTags(
            zero_data_retention=True,
            no_training=True,
            region="us",
            tier="standard",
        ),
        "acct_eu_train_paid": AccountComplianceTags(
            zero_data_retention=True,
            no_training=False,
            region="EU",
            tier="standard",
        ),
        "acct_eu_zdr_paid_2": AccountComplianceTags(
            zero_data_retention=True,
            no_training=True,
            region="EU",
            tier="standard",
        ),
    }

    # Inactive policy keeps all candidates including untagged accounts.
    assert filter_targets_by_compliance(
        candidates,
        account_tags=account_tags,
        policy=CompliancePolicy(),
    ) == candidates

    # Active ZDR policy excludes untagged accounts (fail-closed) and preserves order.
    zdr_policy = CompliancePolicy(require_zdr=True)
    assert filter_targets_by_compliance(
        candidates,
        account_tags=account_tags,
        policy=zdr_policy,
    ) == [
        ("acct_eu_zdr_paid", "m1"),
        ("acct_eu_free", "m3"),
        ("acct_us_zdr_paid", "m4"),
        ("acct_eu_train_paid", "m5"),
        ("acct_eu_zdr_paid_2", "m6"),
    ]

    # Combined ZDR + no-training + no-free + EU region filter.
    strict_policy = CompliancePolicy(
        require_zdr=True,
        require_no_training=True,
        allowed_regions=("eu",),
        deny_free_tier=True,
    )
    assert filter_targets_by_compliance(
        candidates,
        account_tags=account_tags,
        policy=strict_policy,
    ) == [
        ("acct_eu_zdr_paid", "m1"),
        ("acct_eu_zdr_paid_2", "m6"),
    ]

    # Empty allowed_regions tuple is active and fails closed for everyone.
    empty_region_policy = CompliancePolicy(allowed_regions=())
    assert filter_targets_by_compliance(
        candidates,
        account_tags=account_tags,
        policy=empty_region_policy,
    ) == []
    assert is_account_compliant(AccountComplianceTags(region="global"), empty_region_policy) is False
    assert is_account_compliant(
        AccountComplianceTags(region="global"),
        CompliancePolicy(allowed_regions=("eu",)),
    ) is False


def test_parse_compliance_header() -> None:
    assert parse_compliance_header(None) == CompliancePolicy()
    assert parse_compliance_header({}) == CompliancePolicy()
    assert parse_compliance_header({"Authorization": "Bearer abc"}) == CompliancePolicy()

    policy = parse_compliance_header(
        {"x-minusgateway-compliance": " zdr , no-training, no-free, region=EU, region=eu, region=us "}
    )
    assert policy == CompliancePolicy(
        require_zdr=True,
        require_no_training=True,
        allowed_regions=("eu", "us"),
        deny_free_tier=True,
    )

    # Empty region= fails closed with allowed_regions=().
    empty_region = parse_compliance_header({"X-MinusGateway-Compliance": "region="})
    assert empty_region == CompliancePolicy(allowed_regions=())

    # Unknown tokens are ignored; valid tokens still apply.
    partial = parse_compliance_header({"X-MinusGateway-Compliance": "unknown, zdr"})
    assert partial == CompliancePolicy(require_zdr=True)

    # Control characters fail closed by raising ComplianceHeaderError.
    with pytest.raises(ComplianceHeaderError):
        parse_compliance_header({"X-MinusGateway-Compliance": "zdr\r\nno-free"})


def test_new_modules_have_no_inline_imports_or_cloud_sdks() -> None:
    repo_root = pathlib.Path(__file__).resolve().parent.parent
    for rel_path in ("minusgateway/secrets_provider.py", "minusgateway/compliance.py"):
        source = (repo_root / rel_path).read_text(encoding="utf-8")
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                assert node in tree.body, f"Inline import found in {rel_path}"
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".")[0] not in {"boto3", "botocore", "hvac"}
            if isinstance(node, ast.ImportFrom) and node.module is not None:
                assert node.module.split(".")[0] not in {"boto3", "botocore", "hvac"}
        assert "\u2014" not in source
        assert "\u2013" not in source
