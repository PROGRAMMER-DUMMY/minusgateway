"""Parse .env files and comma-separated borrowed key pools with deduplication."""

from __future__ import annotations

import os
from pathlib import Path

from minusgateway.models import AccountSlot

DEFAULT_PROVIDER_URLS: dict[str, str] = {
    "gemini": "https://generativelanguage.googleapis.com/v1beta/openai/",
    "nvidia": "https://integrate.api.nvidia.com/v1",
    "groq": "https://api.groq.com/openai/v1",
    "openrouter": "https://openrouter.ai/api/v1",
    "cerebras": "https://api.cerebras.ai/v1",
    "together": "https://api.together.xyz/v1",
    "openai": "https://api.openai.com/v1",
}

GATEWAY_RUNTIME_VARS: tuple[str, ...] = (
    "GATEWAY_API_KEY",
    "GATEWAY_API_KEYS",
    "GATEWAY_HOST",
    "GATEWAY_PORT",
    "GATEWAY_SQLITE_PATH",
    "GATEWAY_INCLUDE_OS_ENV",
    "LANGFUSE_ENABLED",
    "LANGFUSE_PUBLIC_KEY",
    "LANGFUSE_SECRET_KEY",
    "LANGFUSE_BASE_URL",
)


def read_dotenv_map(env_path: Path | None) -> dict[str, str]:
    """Read key=value pairs from a .env file without mutating os.environ."""
    values: dict[str, str] = {}
    if env_path is None or not env_path.exists():
        return values

    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and ((val[0] == '"' and val[-1] == '"') or (val[0] == "'" and val[-1] == "'")):
            val = val[1:-1]
        values[key] = val
    return values


def merge_env(
    env_path: Path | None = None,
    process_env: dict[str, str] | None = None,
    include_os_provider_keys: bool = False,
) -> dict[str, str]:
    """Load .env values and apply safe process environment overrides.

    When a .env file exists, unrelated provider keys sitting in the host shell
    (e.g. a global OPENROUTER_API_KEY or OPENAI_API_KEY) are NOT imported unless
    GATEWAY_INCLUDE_OS_ENV=true or include_os_provider_keys=True.
    """
    has_env_file = env_path is not None and env_path.exists()
    merged = read_dotenv_map(env_path)
    source = os.environ if process_env is None else process_env

    include_all = include_os_provider_keys or (not has_env_file)
    flag_raw = (source.get("GATEWAY_INCLUDE_OS_ENV") or merged.get("GATEWAY_INCLUDE_OS_ENV") or "").strip().lower()
    if flag_raw in {"1", "true", "yes", "on"}:
        include_all = True

    if include_all:
        for key, val in source.items():
            if val is not None:
                merged[key] = val
    else:
        for key in GATEWAY_RUNTIME_VARS:
            if key in source and source[key] is not None:
                merged[key] = source[key]
    return merged


def split_csv_items(raw: str | None) -> list[str]:
    """Split a comma-separated environment value into stripped non-empty tokens."""
    if not raw:
        return []
    return [item.strip() for item in raw.split(",") if item.strip()]


def parse_tagged_key_entry(
    raw_entry: str,
    provider: str,
    index: int,
) -> tuple[str, str]:
    """Parse optional 'group|key' prefixes from a CSV entry.

    Plain entries without '|' receive an independent quota_group ('<provider>-proj-<idx>').
    """
    if "|" not in raw_entry:
        return f"{provider}-proj-{index}", raw_entry.strip()

    group, api_key = raw_entry.split("|", 1)
    group = group.strip() or f"{provider}-proj-{index}"
    return group, api_key.strip()


def extract_client_keys(env_map: dict[str, str]) -> set[str]:
    """Collect unified OpenAI-compatible client keys allowed to access the gateway."""
    keys: set[str] = set()
    for var_name in ("GATEWAY_API_KEY", "GATEWAY_API_KEYS"):
        for item in split_csv_items(env_map.get(var_name)):
            keys.add(item)
    return keys


def parse_extra_openai_providers(env_map: dict[str, str]) -> list[AccountSlot]:
    """Parse EXTRA_OPENAI_PROVIDERS entries formatted as 'provider|base_url|key'."""
    slots: list[AccountSlot] = []
    seen: set[tuple[str, str]] = set()
    for idx, item in enumerate(split_csv_items(env_map.get("EXTRA_OPENAI_PROVIDERS"))):
        parts = [p.strip() for p in item.split("|")]
        if len(parts) < 3 or not parts[0] or not parts[1] or not parts[2]:
            continue
        provider, base_url, api_key = parts[0].lower(), parts[1], parts[2]
        group = parts[3] if len(parts) >= 4 and parts[3] else f"{provider}-proj-{idx}"
        dedupe_key = (provider, api_key)
        if dedupe_key in seen:
            continue
        seen.add(dedupe_key)
        slots.append(
            AccountSlot(
                id=f"{provider}-{idx}",
                provider=provider,
                base_url=base_url,
                api_key=api_key,
                quota_group=group,
                priority=2,
                source_var="EXTRA_OPENAI_PROVIDERS",
            )
        )
    return slots


def _collect_provider_entries(
    env_map: dict[str, str],
    provider: str,
    var_names: tuple[str, ...],
    base_url: str,
    priority: int,
) -> list[AccountSlot]:
    slots: list[AccountSlot] = []
    seen_keys: set[str] = set()
    slot_idx = 0

    for var_name in var_names:
        for raw_entry in split_csv_items(env_map.get(var_name)):
            group, api_key = parse_tagged_key_entry(
                raw_entry=raw_entry,
                provider=provider,
                index=slot_idx,
            )
            if not api_key or api_key in seen_keys:
                continue
            seen_keys.add(api_key)
            slots.append(
                AccountSlot(
                    id=f"{provider}-{slot_idx}",
                    provider=provider,
                    base_url=base_url,
                    api_key=api_key,
                    quota_group=group,
                    priority=priority,
                    source_var=var_name,
                )
            )
            slot_idx += 1

    return slots


def extract_accounts(env_map: dict[str, str]) -> list[AccountSlot]:
    """Build deduplicated provider account slots from .env variables."""
    accounts: list[AccountSlot] = []

    gemini_url = env_map.get("GEMINI_API_URL") or DEFAULT_PROVIDER_URLS["gemini"]
    accounts.extend(
        _collect_provider_entries(
            env_map=env_map,
            provider="gemini",
            var_names=("GEMINI_API_KEYS", "GEMINI_API_KEY"),
            base_url=gemini_url,
            priority=1,
        )
    )

    nvidia_url = env_map.get("NVIDIA_BASE_URL") or DEFAULT_PROVIDER_URLS["nvidia"]
    accounts.extend(
        _collect_provider_entries(
            env_map=env_map,
            provider="nvidia",
            var_names=("NVIDIA_API_KEYS", "NVIDIA_API_KEY"),
            base_url=nvidia_url,
            priority=1,
        )
    )

    for provider in ("groq", "openrouter", "cerebras", "together", "openai"):
        upper = provider.upper()
        default_url = DEFAULT_PROVIDER_URLS[provider]
        base_url = env_map.get(f"{upper}_BASE_URL") or default_url
        accounts.extend(
            _collect_provider_entries(
                env_map=env_map,
                provider=provider,
                var_names=(f"{upper}_API_KEYS", f"{upper}_API_KEY"),
                base_url=base_url,
                priority=1,
            )
        )

    existing = {(acc.provider, acc.api_key) for acc in accounts}
    for extra in parse_extra_openai_providers(env_map):
        if (extra.provider, extra.api_key) not in existing:
            accounts.append(extra)
            existing.add((extra.provider, extra.api_key))

    return accounts
