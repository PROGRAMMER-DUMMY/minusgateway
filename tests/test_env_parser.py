"""Unit tests for .env comma-separated key parsing, deduplication, and OS isolation."""

from __future__ import annotations

from pathlib import Path

import pytest

from minusgateway.env_parser import (
    extract_accounts,
    extract_admin_keys,
    extract_client_keys,
    merge_env,
    parse_tagged_key_entry,
    read_dotenv_map,
    resolve_accounts,
    split_csv_items,
)
from minusgateway.security import SSRFBlockedError


def test_split_csv_items_handles_quotes_and_spaces() -> None:
    assert split_csv_items(" k1 , k2, , k3 ") == ["k1", "k2", "k3"]
    assert split_csv_items("") == []
    assert split_csv_items(None) == []


def test_parse_tagged_key_entry_supports_plain_and_group() -> None:
    assert parse_tagged_key_entry("AIzaPlain", "gemini", 0) == ("gemini-proj-0", "AIzaPlain")
    assert parse_tagged_key_entry("alice|AIzaAlice", "gemini", 1) == ("alice", "AIzaAlice")


def test_extract_accounts_deduplicates_and_reads_extra_providers(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n".join(
            [
                'GEMINI_API_KEY="AIzaKey0"',
                'GEMINI_API_KEYS="AIzaKey0,alice|AIzaKey1,alice|AIzaKey2,bob|AIzaKey3"',
                'NVIDIA_API_KEY="nvapi-0, nvapi-1"',
                'OPENCODE_API_KEY="oc_sk_test_0"',
                'EXTRA_OPENAI_PROVIDERS="groq|https://api.groq.com/openai/v1|gsk_1"',
                'GATEWAY_API_KEY="mgw-main"',
                'GATEWAY_API_KEYS="mgw-main,mgw-voice"',
            ]
        ),
        encoding="utf-8",
    )

    env_map = read_dotenv_map(env_file)
    accounts = extract_accounts(env_map)

    gemini_slots = [a for a in accounts if a.provider == "gemini"]
    nvidia_slots = [a for a in accounts if a.provider == "nvidia"]
    opencode_slots = [a for a in accounts if a.provider == "opencode"]
    groq_slots = [a for a in accounts if a.provider == "groq"]

    assert [s.api_key for s in gemini_slots] == ["AIzaKey0", "AIzaKey1", "AIzaKey2", "AIzaKey3"]
    assert gemini_slots[0].quota_group == "gemini-proj-0"
    assert gemini_slots[1].quota_group == "alice"
    assert gemini_slots[2].quota_group == "alice"
    assert gemini_slots[3].quota_group == "bob"

    assert [s.api_key for s in nvidia_slots] == ["nvapi-0", "nvapi-1"]
    assert [s.quota_group for s in nvidia_slots] == ["nvidia-proj-0", "nvidia-proj-1"]

    assert len(opencode_slots) == 1
    assert opencode_slots[0].base_url == "https://opencode.ai/inference/v1"
    assert opencode_slots[0].api_key == "oc_sk_test_0"

    assert len(groq_slots) == 1
    assert groq_slots[0].base_url == "https://api.groq.com/openai/v1"

    assert extract_client_keys(env_map) == {"mgw-main", "mgw-voice"}


def test_merge_env_ignores_unconfigured_os_provider_keys_when_dotenv_exists(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text('GEMINI_API_KEYS="AIzaOnlyFromEnv"', encoding="utf-8")

    fake_os_env = {
        "OPENROUTER_API_KEY": "sk-or-should-not-leak",
        "OPENCODE_API_KEY": "oc_sk_should_not_leak",
        "GATEWAY_PORT": "9001",
    }

    merged = merge_env(env_file, process_env=fake_os_env)
    accounts = extract_accounts(merged)
    assert [a.provider for a in accounts] == ["gemini"]
    assert merged["GATEWAY_PORT"] == "9001"

    merged_with_os = merge_env(env_file, process_env=fake_os_env, include_os_provider_keys=True)
    accounts_with_os = extract_accounts(merged_with_os)
    assert {a.provider for a in accounts_with_os} == {"gemini", "openrouter", "opencode"}


def test_merge_env_imports_provider_required_and_url_vars_without_leaking_keys(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text('CLOUDFLARE_API_KEY="cfut_from_dotenv"', encoding="utf-8")

    fake_os_env = {
        "CLOUDFLARE_ACCOUNT_ID": "acct-from-os-env",
        "OPENCODE_BASE_URL": "https://opencode.mock/inference/v1",
        "OPENROUTER_API_KEY": "sk-or-should-not-leak",
    }

    merged = merge_env(env_file, process_env=fake_os_env)
    accounts, degraded = resolve_accounts(merged)
    assert degraded == []
    assert len(accounts) == 1
    assert accounts[0].provider == "cloudflare"
    assert accounts[0].base_url == "https://api.cloudflare.com/client/v4/accounts/acct-from-os-env/ai/v1"
    assert merged["OPENCODE_BASE_URL"] == "https://opencode.mock/inference/v1"
    assert "OPENROUTER_API_KEY" not in merged


def test_resolve_accounts_isolates_missing_required_vars_and_blocks_ssrf_urls() -> None:
    accounts, degraded = resolve_accounts({"CLOUDFLARE_API_KEY": "cfut_missing_acct"})
    assert accounts == []
    assert len(degraded) == 1
    assert degraded[0].provider == "cloudflare"
    assert degraded[0].missing_vars == ("CLOUDFLARE_ACCOUNT_ID",)
    assert degraded[0].source_var == "CLOUDFLARE_API_KEY"

    with pytest.raises(SSRFBlockedError):
        extract_accounts(
            {
                "GEMINI_API_KEY": "AIzaBadUrl",
                "GEMINI_API_URL": "http://169.254.169.254/latest",
            }
        )


def test_dotenv_duplicate_lines_indexed_vars_nim_alias_and_admin_keys(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n".join(
            [
                'NVIDIA_API_KEY="nvapi-first-line"',
                'NVIDIA_API_KEY="nvapi-second-line"',
                'NVIDIA_API_KEY_1="nvapi-indexed-1"',
                'NVIDIA_API_KEY_2="nvapi-indexed-2"',
                'NVIDIA_API_KEY_10="nvapi-indexed-10"',
                'NVIDIA_API_KEY_BASE_URL="https://ignore.example/not-a-key"',
                'NIM_API_KEY="nvapi-nim-alias"',
                'GATEWAY_API_KEY="mgw-client-only"',
                'GATEWAY_ADMIN_KEYS="mgw-admin-a,mgw-admin-b"',
            ]
        ),
        encoding="utf-8",
    )
    env_map = read_dotenv_map(env_file)
    accounts = extract_accounts(env_map)
    nim_slots = [acc for acc in accounts if acc.provider == "nvidia"]
    assert len(nim_slots) == 6
    assert [acc.api_key for acc in nim_slots] == [
        "nvapi-first-line",
        "nvapi-second-line",
        "nvapi-indexed-1",
        "nvapi-indexed-2",
        "nvapi-indexed-10",
        "nvapi-nim-alias",
    ]
    assert len({acc.quota_group for acc in nim_slots}) == 6
    assert extract_client_keys(env_map) == {"mgw-client-only"}
    assert extract_admin_keys(env_map) == {"mgw-admin-a", "mgw-admin-b"}
