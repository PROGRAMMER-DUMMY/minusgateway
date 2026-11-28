"""Load gateway.yaml settings and merge dynamic .env account slots."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from minusgateway.env_parser import extract_accounts, extract_client_keys, merge_env
from minusgateway.models import (
    GatewayConfig,
    LangfuseSettings,
    ModelQuotaSpec,
    ServerSettings,
)

DEFAULT_PROVIDER_LIMITS: dict[str, dict[str, Any]] = {
    "gemini": {"rpm": 15, "tpm": 250000, "rpd": 500, "context_window": 1048576},
    "nvidia": {"rpm": 40, "tpm": 250000, "rpd": 10000, "context_window": 131072},
    "openai-compat": {"rpm": 30, "tpm": 200000, "rpd": 5000, "context_window": 131072},
}

DEFAULT_MODEL_LIMITS: dict[str, dict[str, Any]] = {
    "models/gemini-3.5-flash-lite": {"rpm": 15, "tpm": 250000, "rpd": 500, "context_window": 1048576},
    "models/gemini-3.1-flash-lite": {"rpm": 15, "tpm": 250000, "rpd": 500, "context_window": 1048576},
    "models/gemini-3.1-flash-lite-preview": {"rpm": 15, "tpm": 250000, "rpd": 500, "context_window": 1048576},
    "models/gemini-4-hydrogen": {"rpm": 5, "tpm": 250000, "rpd": 20, "context_window": 1048576},
    "models/gemini-3.8-flash": {"rpm": 5, "tpm": 250000, "rpd": 20, "context_window": 1048576},
    "models/gemini-3.6-flash": {"rpm": 5, "tpm": 250000, "rpd": 20, "context_window": 1048576},
    "models/gemini-3-flash-preview": {"rpm": 5, "tpm": 250000, "rpd": 20, "context_window": 1048576},
    "models/gemini-2.5-flash": {"rpm": 5, "tpm": 250000, "rpd": 20, "context_window": 1048576},
    "models/gemini-2.5-flash-lite": {"rpm": 10, "tpm": 250000, "rpd": 20, "context_window": 1048576},
    "models/gemma-4-31b-it": {"rpm": 30, "tpm": 16000, "rpd": 14400, "context_window": 262144},
    "models/gemma-4-26b-a4b-it": {"rpm": 30, "tpm": 16000, "rpd": 14400, "context_window": 262144},
    "models/gemini-embedding-2": {"rpm": 100, "tpm": 250000, "rpd": 1000, "context_window": 8192},
    "models/gemini-embedding-001": {"rpm": 100, "tpm": 250000, "rpd": 1000, "context_window": 2048},
}

NVIDIA_MODEL_PREFIXES = (
    "nvidia/",
    "moonshotai/",
    "mistralai/",
    "z-ai/",
    "minimaxai/",
    "stepfun-ai/",
    "poolside/",
    "bigcode/",
    "fastino/",
    "snowflake/",
    "google/gemma-3-",
)


def _parse_quota_spec(raw: dict[str, Any]) -> ModelQuotaSpec:
    return ModelQuotaSpec(
        rpm=int(raw.get("rpm", 15)),
        tpm=int(raw.get("tpm", 250000)),
        rpd=int(raw.get("rpd", 500)),
        context_window=int(raw.get("context_window", 131072)),
    )


def build_provider_defaults(raw_defaults: dict[str, Any] | None = None) -> dict[str, ModelQuotaSpec]:
    """Merge YAML provider default limits with built-in defaults."""
    merged = {**DEFAULT_PROVIDER_LIMITS, **(raw_defaults or {})}
    return {provider: _parse_quota_spec(spec) for provider, spec in merged.items()}


def build_model_limits(raw_limits: dict[str, Any] | None = None) -> dict[str, ModelQuotaSpec]:
    """Merge YAML model rate-limit hints with built-in hints."""
    merged = {**DEFAULT_MODEL_LIMITS, **(raw_limits or {})}
    return {model_id: _parse_quota_spec(spec) for model_id, spec in merged.items()}


def normalize_model_for_provider(provider: str, model: str) -> str:
    """Normalize shorthand Gemini model IDs and strip optional 'provider:' prefix."""
    if ":" in model:
        prefix, rest = model.split(":", 1)
        if prefix.lower() == provider:
            model = rest
    if provider == "gemini" and not model.startswith("models/"):
        return f"models/{model}"
    return model


def infer_provider_for_model(model: str, available_providers: set[str]) -> str | None:
    """Infer upstream provider from a model identifier when catalog lookup misses."""
    lower = model.lower()
    if ":" in model:
        prefix = model.split(":", 1)[0].lower()
        if prefix in available_providers:
            return prefix

    if lower.startswith("models/") or lower.startswith("gemini-") or lower.startswith("gemma-"):
        return "gemini" if "gemini" in available_providers else None

    if lower.startswith(NVIDIA_MODEL_PREFIXES):
        return "nvidia" if "nvidia" in available_providers else None

    if lower.endswith(":free") or lower.startswith(
        ("openrouter/", "openai/", "anthropic/", "deepseek/", "qwen/", "meta-llama/")
    ):
        if "openrouter" in available_providers:
            return "openrouter"

    if "/" in model:
        for provider in ("nvidia", "openrouter", "groq", "together"):
            if provider in available_providers:
                return provider

    for provider in ("gemini", "nvidia", "groq", "openrouter", "cerebras", "together", "openai"):
        if provider in available_providers:
            return provider
    return None


def load_config(
    config_path: Path | str = Path("gateway.yaml"),
    env_path: Path | str | None = Path(".env"),
    process_env: dict[str, str] | None = None,
    include_os_provider_keys: bool = False,
) -> GatewayConfig:
    """Load gateway YAML config and merge dynamic .env account slots."""
    cfg_path = Path(config_path)
    raw_yaml: dict[str, Any] = {}
    if cfg_path.exists():
        raw_yaml = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}

    resolved_env = Path(env_path) if env_path is not None else None
    env_map = merge_env(
        resolved_env,
        process_env=process_env,
        include_os_provider_keys=include_os_provider_keys,
    )

    raw_server = raw_yaml.get("server", {})
    server = ServerSettings(
        host=env_map.get("GATEWAY_HOST") or str(raw_server.get("host", "127.0.0.1")),
        port=int(env_map.get("GATEWAY_PORT") or raw_server.get("port", 8000)),
        sqlite_path=env_map.get("GATEWAY_SQLITE_PATH") or str(raw_server.get("sqlite_path", "data/gateway_quotas.db")),
        request_timeout_seconds=float(raw_server.get("request_timeout_seconds", 120.0)),
        max_failover_attempts=int(raw_server.get("max_failover_attempts", 12)),
        catalog_ttl_seconds=float(raw_server.get("catalog_ttl_seconds", 300.0)),
    )

    client_keys = extract_client_keys(env_map)
    if not client_keys:
        client_keys = {"mgw-local-dev-key"}

    lf_enabled_raw = env_map.get("LANGFUSE_ENABLED", "true").strip().lower()
    lf_pub = env_map.get("LANGFUSE_PUBLIC_KEY", "").strip()
    lf_sec = env_map.get("LANGFUSE_SECRET_KEY", "").strip()
    lf_url = env_map.get("LANGFUSE_BASE_URL", "https://cloud.langfuse.com").strip()
    langfuse = LangfuseSettings(
        enabled=(lf_enabled_raw not in {"0", "false", "no", "off"}) and bool(lf_pub and lf_sec),
        public_key=lf_pub,
        secret_key=lf_sec,
        base_url=lf_url,
    )

    accounts = extract_accounts(env_map)
    provider_defaults = build_provider_defaults(raw_yaml.get("provider_defaults"))
    model_limits = build_model_limits(raw_yaml.get("model_limits"))

    return GatewayConfig(
        server=server,
        client_keys=client_keys,
        accounts=accounts,
        provider_defaults=provider_defaults,
        model_limits=model_limits,
        langfuse=langfuse,
    )
