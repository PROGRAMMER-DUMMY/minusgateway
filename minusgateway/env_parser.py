"""Parse .env files and comma-separated borrowed key pools with deduplication."""

from __future__ import annotations

import os
from collections.abc import Iterable
from pathlib import Path

from minusgateway.models import AccountSlot, DegradedProvider, ProviderSpec, ServerSettings
from minusgateway.providers.registry import ProviderRegistry
from minusgateway.security import validate_provider_url

DEFAULT_PROVIDER_URLS: dict[str, str] = ProviderRegistry.builtin().provider_urls()

GATEWAY_RUNTIME_VARS: tuple[str, ...] = (
    "GATEWAY_API_KEY",
    "GATEWAY_API_KEYS",
    "GATEWAY_ADMIN_KEY",
    "GATEWAY_ADMIN_KEYS",
    "GATEWAY_HOST",
    "GATEWAY_PORT",
    "GATEWAY_SQLITE_PATH",
    "GATEWAY_STRICT_ADMIN_TELEMETRY",
    "GATEWAY_HTTP_MAX_CONNECTIONS",
    "GATEWAY_ROUTING_STRATEGY",
    "GATEWAY_RESPONSE_CACHE_ENABLED",
    "GATEWAY_DLP_ENABLED",
    "GATEWAY_BUDGET_WEBHOOK_URL",
    "GATEWAY_BUDGET_WEBHOOK_SIGNING_SECRET",
    "GATEWAY_TRACE_REPLAY_ENABLED",
    "GATEWAY_INCLUDE_OS_ENV",
    "AWS_REGION",
    "AWS_DEFAULT_REGION",
    "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
    "LANGFUSE_ENABLED",
    "LANGFUSE_PUBLIC_KEY",
    "LANGFUSE_SECRET_KEY",
    "LANGFUSE_BASE_URL",
    "LANGFUSE_CAPTURE_CONTENT",
)

_MULTI_VALUE_ENV_EXACT = frozenset(
    {
        "EXTRA_OPENAI_PROVIDERS",
        "GATEWAY_API_KEY",
        "GATEWAY_API_KEYS",
        "GATEWAY_ADMIN_KEY",
        "GATEWAY_ADMIN_KEYS",
    }
)
_NON_KEY_ENV_SUFFIXES = (
    "URL",
    "BASE_URL",
    "HOST",
    "PORT",
    "MODEL",
    "MODELS",
    "TIMEOUT",
    "ENABLED",
    "LIMIT",
    "LIMITS",
    "ID",
    "ACCOUNT_ID",
    "GROUP",
    "GROUPS",
)


def _is_multi_value_key_var(name: str) -> bool:
    upper = name.upper()
    if upper in _MULTI_VALUE_ENV_EXACT:
        return True
    if upper.endswith(("_API_KEY", "_API_KEYS", "_TOKEN", "_TOKENS")):
        return True
    for base_suffix in ("_API_KEY_", "_API_KEYS_", "_TOKEN_", "_TOKENS_"):
        if base_suffix in upper:
            tail = upper.rsplit(base_suffix, 1)[-1]
            return bool(tail) and tail not in _NON_KEY_ENV_SUFFIXES
    return False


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
        if key in values and values[key] and val and _is_multi_value_key_var(key):
            values[key] = f"{values[key]},{val}"
        else:
            values[key] = val
    return values


def merge_env(
    env_path: Path | None = None,
    process_env: dict[str, str] | None = None,
    include_os_provider_keys: bool = False,
    extra_runtime_vars: Iterable[str] = (),
) -> dict[str, str]:
    """Load .env values and apply safe process environment overrides.

    When a .env file exists, unrelated provider API keys sitting in the host shell
    are not imported unless GATEWAY_INCLUDE_OS_ENV=true or include_os_provider_keys=True,
    while gateway runtime vars and provider url/required env vars are allowed through.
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
        builtin_runtime_vars = ProviderRegistry.builtin().runtime_env_vars()
        allowed_vars = dict.fromkeys([*GATEWAY_RUNTIME_VARS, *builtin_runtime_vars, *extra_runtime_vars])
        for key in allowed_vars:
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


def extract_admin_keys(env_map: dict[str, str]) -> set[str]:
    """Collect explicit admin keys when configured via GATEWAY_ADMIN_KEY(S)."""
    keys: set[str] = set()
    for var_name in ("GATEWAY_ADMIN_KEY", "GATEWAY_ADMIN_KEYS"):
        for item in split_csv_items(env_map.get(var_name)):
            keys.add(item)
    return keys


def parse_extra_openai_providers(
    env_map: dict[str, str],
    *,
    registry: ProviderRegistry | None = None,
    server: ServerSettings | None = None,
) -> list[AccountSlot]:
    """Parse EXTRA_OPENAI_PROVIDERS entries formatted as 'provider|base_url|key'."""
    active_registry = registry or ProviderRegistry.builtin()
    slots: list[AccountSlot] = []
    seen: set[tuple[str, str]] = set()
    for idx, item in enumerate(split_csv_items(env_map.get("EXTRA_OPENAI_PROVIDERS"))):
        parts = [p.strip() for p in item.split("|")]
        if len(parts) < 3 or not parts[0] or not parts[1] or not parts[2]:
            continue
        provider, raw_base_url, api_key = parts[0].lower(), parts[1], parts[2]
        group = parts[3] if len(parts) >= 4 and parts[3] else f"{provider}-proj-{idx}"
        dedupe_key = (provider, api_key)
        if dedupe_key in seen:
            continue
        spec = active_registry.get_spec(provider)
        allow_local = (spec.allow_local if spec else False) or (
            server.allow_local_providers if server else False
        )
        validated_url = validate_provider_url(
            raw_base_url,
            allow_local=allow_local,
            gateway_port=server.port if server else None,
            allowed_cidrs=server.allowed_local_cidrs if server else (),
        )
        seen.add(dedupe_key)
        slots.append(
            AccountSlot(
                id=f"{provider}-{idx}",
                provider=provider,
                base_url=validated_url,
                api_key=api_key,
                quota_group=group,
                priority=2,
                source_var="EXTRA_OPENAI_PROVIDERS",
                protocol=spec.protocol if spec else "openai-compat",
            )
        )
    return slots


def _suffixed_var_sort_key(base_var: str, candidate: str) -> tuple[int, int, str]:
    suffix = candidate[len(base_var) + 1 :]
    if suffix.isdigit():
        return (0, int(suffix), candidate)
    return (1, 0, suffix)


def _collect_key_tokens(env_map: dict[str, str], var_names: tuple[str, ...]) -> list[tuple[str, str]]:
    """Collect (var_name, raw_entry) tuples across exact and indexed provider key env vars."""
    entries: list[tuple[str, str]] = []
    seen_vars: set[str] = set()

    for var_name in var_names:
        matching_vars: list[str] = []
        if var_name in env_map:
            matching_vars.append(var_name)

        prefix = f"{var_name}_"
        suffixed = [
            key
            for key in env_map
            if key.startswith(prefix)
            and len(key) > len(prefix)
            and key[len(prefix) :].upper() not in _NON_KEY_ENV_SUFFIXES
        ]
        suffixed.sort(key=lambda key: _suffixed_var_sort_key(var_name, key))
        matching_vars.extend(suffixed)

        for matched_var in matching_vars:
            if matched_var in seen_vars:
                continue
            seen_vars.add(matched_var)
            for raw_entry in split_csv_items(env_map.get(matched_var)):
                entries.append((matched_var, raw_entry))
    return entries


def _collect_provider_slots(
    *,
    spec: ProviderSpec,
    entries: list[tuple[str, str]],
    base_url: str,
) -> list[AccountSlot]:
    slots: list[AccountSlot] = []
    seen_keys: set[str] = set()
    slot_idx = 0

    for var_name, raw_entry in entries:
        group, api_key = parse_tagged_key_entry(
            raw_entry=raw_entry,
            provider=spec.slug,
            index=slot_idx,
        )
        if not api_key or api_key in seen_keys:
            continue
        seen_keys.add(api_key)
        slots.append(
            AccountSlot(
                id=f"{spec.slug}-{slot_idx}",
                provider=spec.slug,
                base_url=base_url,
                api_key=api_key,
                quota_group=group,
                priority=spec.priority,
                source_var=var_name,
                protocol=spec.protocol,
            )
        )
        slot_idx += 1

    return slots


def resolve_accounts(
    env_map: dict[str, str],
    *,
    registry: ProviderRegistry | None = None,
    server: ServerSettings | None = None,
) -> tuple[list[AccountSlot], list[DegradedProvider]]:
    """Resolve active AccountSlots and DegradedProvider diagnostics using ProviderRegistry."""
    active_registry = registry or ProviderRegistry.builtin()
    accounts: list[AccountSlot] = []
    degraded: list[DegradedProvider] = []

    for spec in active_registry.all_specs():
        entries = _collect_key_tokens(env_map, spec.env_vars)
        if not entries:
            continue

        raw_url, missing_vars = active_registry.resolve_provider_url(spec, env_map)
        source_var = entries[0][0]
        if missing_vars:
            degraded.append(
                DegradedProvider(
                    provider=spec.slug,
                    reason=f"Missing required environment variable(s): {', '.join(missing_vars)}",
                    missing_vars=missing_vars,
                    source_var=source_var,
                )
            )
            continue

        if not raw_url:
            degraded.append(
                DegradedProvider(
                    provider=spec.slug,
                    reason="No upstream base_url or url_env_var configured",
                    missing_vars=(),
                    source_var=source_var,
                )
            )
            continue

        allow_local = spec.allow_local or (server.allow_local_providers if server else False)
        validated_url = validate_provider_url(
            raw_url,
            allow_local=allow_local,
            gateway_port=server.port if server else None,
            allowed_cidrs=server.allowed_local_cidrs if server else (),
        )
        accounts.extend(_collect_provider_slots(spec=spec, entries=entries, base_url=validated_url))

    existing = {(acc.provider, acc.api_key) for acc in accounts}
    for extra in parse_extra_openai_providers(env_map, registry=active_registry, server=server):
        if (extra.provider, extra.api_key) not in existing:
            accounts.append(extra)
            existing.add((extra.provider, extra.api_key))

    return accounts, degraded


def extract_accounts(
    env_map: dict[str, str],
    *,
    registry: ProviderRegistry | None = None,
    server: ServerSettings | None = None,
) -> list[AccountSlot]:
    """Build deduplicated provider account slots from .env variables."""
    accounts, _ = resolve_accounts(env_map, registry=registry, server=server)
    return accounts
