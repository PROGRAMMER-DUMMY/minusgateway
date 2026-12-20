"""Load gateway.yaml settings and merge dynamic .env account slots."""

from __future__ import annotations

import logging
import secrets
from pathlib import Path
from typing import Any

import yaml

from minusgateway.compliance import AccountComplianceTags
from minusgateway.env_parser import extract_admin_keys, extract_client_keys, merge_env, resolve_accounts
from minusgateway.guardrails import DeclarativeGuardrails, GuardrailPolicy
from minusgateway.mcp_proxy import McpProxy, McpServerSpec
from minusgateway.models import (
    GatewayConfig,
    LangfuseSettings,
    ModelQuotaSpec,
    ServerSettings,
)
from minusgateway.pricing import ModelPriceSpec
from minusgateway.providers.registry import (
    ProviderRegistry,
    ServerConfigYaml,
)
from minusgateway.routing_policy import SUPPORTED_ROUTING_STRATEGIES
from minusgateway.security import is_loopback_bind_host, validate_provider_url

logger = logging.getLogger("minusgateway.config")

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


def _parse_quota_spec(raw: dict[str, Any]) -> ModelQuotaSpec:
    return ModelQuotaSpec(
        rpm=int(raw.get("rpm", 15)),
        tpm=int(raw.get("tpm", 250000)),
        rpd=int(raw.get("rpd", 500)),
        context_window=int(raw.get("context_window", 131072)),
    )


def build_provider_defaults(
    raw_defaults: dict[str, Any] | None = None,
    *,
    registry: ProviderRegistry | None = None,
) -> dict[str, ModelQuotaSpec]:
    """Merge registry provider defaults and YAML provider_defaults."""
    active_registry = registry or ProviderRegistry.builtin()
    result: dict[str, ModelQuotaSpec] = {
        provider: _parse_quota_spec(spec)
        for provider, spec in DEFAULT_PROVIDER_LIMITS.items()
    }
    for spec in active_registry.all_specs():
        result[spec.slug] = spec.defaults
    for provider, raw_spec in (raw_defaults or {}).items():
        result[provider] = _parse_quota_spec(raw_spec)
    return result


def build_model_limits(raw_limits: dict[str, Any] | None = None) -> dict[str, ModelQuotaSpec]:
    """Merge YAML model rate-limit hints with built-in hints."""
    merged = {**DEFAULT_MODEL_LIMITS, **(raw_limits or {})}
    return {model_id: _parse_quota_spec(spec) for model_id, spec in merged.items()}


def normalize_model_for_provider(
    provider: str,
    model: str,
    *,
    registry: ProviderRegistry | None = None,
) -> str:
    """Normalize shorthand model IDs using the provider's spec and adapter."""
    active_registry = registry or ProviderRegistry.builtin()
    return active_registry.normalize_model(provider, model)


def infer_provider_for_model(
    model: str,
    available_providers: set[str],
    *,
    registry: ProviderRegistry | None = None,
) -> str | None:
    """Infer upstream provider from a model identifier when catalog lookup misses."""
    active_registry = registry or ProviderRegistry.builtin()
    return active_registry.infer_provider(model, available_providers)


def _parse_optional_bool(raw: str | None) -> bool | None:
    if raw is None or not raw.strip():
        return None
    lowered = raw.strip().lower()
    if lowered in {"1", "true", "yes", "on"}:
        return True
    if lowered in {"0", "false", "no", "off"}:
        return False
    raise ValueError(f"Invalid boolean value '{raw}' for gateway configuration.")


def _build_server_settings(server_yaml: ServerConfigYaml, env_map: dict[str, str]) -> ServerSettings:
    strict_env = _parse_optional_bool(env_map.get("GATEWAY_STRICT_ADMIN_TELEMETRY"))
    cache_env = _parse_optional_bool(env_map.get("GATEWAY_RESPONSE_CACHE_ENABLED"))
    dlp_env = _parse_optional_bool(env_map.get("GATEWAY_DLP_ENABLED"))
    strategy_raw = (env_map.get("GATEWAY_ROUTING_STRATEGY") or "").strip().lower()
    if strategy_raw and strategy_raw not in SUPPORTED_ROUTING_STRATEGIES:
        allowed = ", ".join(SUPPORTED_ROUTING_STRATEGIES)
        raise ValueError(
            f"Invalid GATEWAY_ROUTING_STRATEGY '{strategy_raw}'; expected one of: {allowed}."
        )
    otlp_endpoint = (
        env_map.get("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT") or server_yaml.otel_otlp_traces_endpoint or ""
    ).strip()
    webhook_url = (
        env_map.get("GATEWAY_BUDGET_WEBHOOK_URL") or server_yaml.budget_webhook_url or ""
    ).strip()
    webhook_secret = (env_map.get("GATEWAY_BUDGET_WEBHOOK_SIGNING_SECRET") or "").strip()
    replay_env = _parse_optional_bool(env_map.get("GATEWAY_TRACE_REPLAY_ENABLED"))
    max_conn_raw = env_map.get("GATEWAY_HTTP_MAX_CONNECTIONS")
    if max_conn_raw is not None and max_conn_raw.strip():
        http_max_connections = int(max_conn_raw.strip())
        if http_max_connections < 1:
            raise ValueError("GATEWAY_HTTP_MAX_CONNECTIONS must be at least 1.")
    else:
        http_max_connections = server_yaml.http_max_connections
    port = int(env_map.get("GATEWAY_PORT") or server_yaml.port)
    allowed_cidrs = tuple(server_yaml.allowed_local_cidrs)
    if otlp_endpoint:
        otlp_endpoint = validate_provider_url(
            otlp_endpoint,
            allow_local=server_yaml.allow_local_providers,
            gateway_port=port,
            allowed_cidrs=allowed_cidrs,
        )
    if webhook_url:
        webhook_url = validate_provider_url(
            webhook_url,
            allow_local=server_yaml.allow_local_providers,
            gateway_port=port,
            allowed_cidrs=allowed_cidrs,
        )
    return ServerSettings(
        host=env_map.get("GATEWAY_HOST") or server_yaml.host,
        port=port,
        sqlite_path=env_map.get("GATEWAY_SQLITE_PATH") or server_yaml.sqlite_path,
        request_timeout_seconds=server_yaml.request_timeout_seconds,
        stream_total_timeout_seconds=server_yaml.stream_total_timeout_seconds,
        max_failover_attempts=server_yaml.max_failover_attempts,
        catalog_ttl_seconds=server_yaml.catalog_ttl_seconds,
        catalog_fetch_timeout_seconds=server_yaml.catalog_fetch_timeout_seconds,
        max_request_body_bytes=server_yaml.max_request_body_bytes,
        cors_origins=tuple(server_yaml.cors_origins),
        allow_local_providers=server_yaml.allow_local_providers,
        allowed_local_cidrs=allowed_cidrs,
        metrics_enabled=server_yaml.metrics_enabled,
        strict_admin_telemetry=(
            strict_env if strict_env is not None else server_yaml.strict_admin_telemetry
        ),
        http_max_connections=http_max_connections,
        routing_strategy=strategy_raw or server_yaml.routing_strategy,
        max_ttft_ms=server_yaml.max_ttft_ms,
        affinity_routing_enabled=server_yaml.affinity_routing_enabled,
        loop_guard_enabled=server_yaml.loop_guard_enabled,
        loop_guard_max_repeats=server_yaml.loop_guard_max_repeats,
        loop_guard_window_seconds=server_yaml.loop_guard_window_seconds,
        response_cache_enabled=(
            cache_env if cache_env is not None else server_yaml.response_cache_enabled
        ),
        response_cache_max_entries=server_yaml.response_cache_max_entries,
        response_cache_ttl_seconds=server_yaml.response_cache_ttl_seconds,
        response_cache_max_entry_bytes=server_yaml.response_cache_max_entry_bytes,
        dlp_enabled=dlp_env if dlp_env is not None else server_yaml.dlp_enabled,
        otel_otlp_traces_endpoint=otlp_endpoint,
        budget_webhook_url=webhook_url,
        budget_webhook_signing_secret=webhook_secret,
        budget_webhook_cooldown_seconds=server_yaml.budget_webhook_cooldown_seconds,
        trace_replay_enabled=(
            replay_env if replay_env is not None else server_yaml.trace_replay_enabled
        ),
        trace_replay_max_entries=server_yaml.trace_replay_max_entries,
        trace_replay_success_sample_rate=server_yaml.trace_replay_success_sample_rate,
        trace_replay_error_sample_rate=server_yaml.trace_replay_error_sample_rate,
        trace_replay_jsonl_path=server_yaml.trace_replay_jsonl_path,
    )


def _resolve_client_keys(env_map: dict[str, str], host: str) -> set[str]:
    client_keys = extract_client_keys(env_map)
    if client_keys:
        return client_keys
    if not is_loopback_bind_host(host):
        raise ValueError(
            f"Refusing to bind non-loopback host '{host}' without GATEWAY_API_KEY or GATEWAY_API_KEYS configured."
        )
    logger.warning("No GATEWAY_API_KEY configured on loopback host '%s'; generated ephemeral dev key.", host)
    return {f"mgw-dev-{secrets.token_urlsafe(18)}"}


def load_config(
    config_path: Path | str = Path("gateway.yaml"),
    env_path: Path | str | None = Path(".env"),
    process_env: dict[str, str] | None = None,
    include_os_provider_keys: bool = False,
) -> GatewayConfig:
    """Load validated gateway YAML config and merge dynamic .env account slots."""
    cfg_path = Path(config_path)
    raw_yaml: dict[str, Any] = {}
    if cfg_path.exists():
        loaded = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
        if loaded is not None:
            if not isinstance(loaded, dict):
                raise ValueError(f"Invalid gateway config in {cfg_path}: top-level YAML must be a mapping")
            raw_yaml = loaded

    registry, yaml_schema = ProviderRegistry.from_yaml_dict(raw_yaml)

    resolved_env = Path(env_path) if env_path is not None else None
    env_map = merge_env(
        resolved_env,
        process_env=process_env,
        include_os_provider_keys=include_os_provider_keys,
        extra_runtime_vars=registry.runtime_env_vars(),
    )

    server = _build_server_settings(yaml_schema.server, env_map)
    client_keys = _resolve_client_keys(env_map, server.host)
    admin_keys = extract_admin_keys(env_map)
    if not admin_keys and client_keys:
        if is_loopback_bind_host(server.host):
            logger.warning(
                "No GATEWAY_ADMIN_KEY or GATEWAY_ADMIN_KEYS configured on loopback host '%s'; "
                "static client keys retain loopback admin fallback access.",
                server.host,
            )
        else:
            logger.warning(
                "No GATEWAY_ADMIN_KEY or GATEWAY_ADMIN_KEYS configured on non-loopback host '%s'; "
                "loopback admin fallback is disabled and static client keys remain inference-only.",
                server.host,
            )

    lf_enabled_raw = env_map.get("LANGFUSE_ENABLED", "true").strip().lower()
    lf_capture_raw = env_map.get("LANGFUSE_CAPTURE_CONTENT", "false").strip().lower()
    lf_pub = env_map.get("LANGFUSE_PUBLIC_KEY", "").strip()
    lf_sec = env_map.get("LANGFUSE_SECRET_KEY", "").strip()
    lf_url = env_map.get("LANGFUSE_BASE_URL", "https://cloud.langfuse.com").strip()
    lf_enabled = (lf_enabled_raw not in {"0", "false", "no", "off"}) and bool(lf_pub and lf_sec)
    if lf_enabled or lf_url:
        lf_url = validate_provider_url(
            lf_url,
            allow_local=server.allow_local_providers,
            gateway_port=server.port,
            allowed_cidrs=server.allowed_local_cidrs,
        )
    langfuse = LangfuseSettings(
        enabled=lf_enabled,
        public_key=lf_pub,
        secret_key=lf_sec,
        base_url=lf_url,
        capture_content=lf_capture_raw in {"1", "true", "yes", "on"},
    )

    accounts, degraded_providers = resolve_accounts(env_map, registry=registry, server=server)
    provider_defaults = build_provider_defaults(raw_yaml.get("provider_defaults"), registry=registry)
    model_limits = build_model_limits(raw_yaml.get("model_limits"))
    model_aliases = {
        alias: tuple(targets)
        for alias, targets in yaml_schema.model_aliases.items()
    }
    model_pricing = {
        key: ModelPriceSpec(
            input_per_1m=spec.input_per_1m,
            output_per_1m=spec.output_per_1m,
            cached_input_per_1m=spec.cached_input_per_1m,
            source=spec.source,
            cache_creation_5m_per_1m=spec.cache_creation_5m_per_1m,
            cache_creation_1h_per_1m=spec.cache_creation_1h_per_1m,
            reasoning_output_per_1m=spec.reasoning_output_per_1m,
            batch_discount_bps=spec.batch_discount_bps,
            min_cache_tokens=spec.min_cache_tokens,
            effective_from=spec.effective_from,
            currency=spec.currency,
        )
        for key, spec in yaml_schema.model_pricing.items()
    }
    mcp_servers: dict[str, McpServerSpec] = {}
    if yaml_schema.mcp_servers:
        for slug, item in yaml_schema.mcp_servers.items():
            mcp_servers[slug] = McpServerSpec(
                slug=slug,
                url=item.url,
                auth_env_var=item.auth_env_var,
                allow_local=item.allow_local or server.allow_local_providers,
                allowed_tools=tuple(item.allowed_tools),
            )
        McpProxy(
            list(mcp_servers.values()),
            allowed_cidrs=server.allowed_local_cidrs,
            gateway_port=server.port,
        )

    guardrails_policy: GuardrailPolicy | None = None
    if yaml_schema.guardrails is not None:
        gr = yaml_schema.guardrails
        guardrails_policy = GuardrailPolicy(
            blocked_regexes=tuple(gr.blocked_regexes),
            max_input_chars=gr.max_input_chars,
            max_output_chars=gr.max_output_chars,
            max_output_tokens=gr.max_output_tokens,
            required_json_keys=tuple(gr.required_json_keys),
            forbidden_json_keys=tuple(gr.forbidden_json_keys),
            require_valid_json=gr.require_valid_json,
        )
        # Validate regex compilation eagerly during config load.
        DeclarativeGuardrails(guardrails_policy)

    account_compliance: dict[str, AccountComplianceTags] = {
        acct_id: AccountComplianceTags(
            zero_data_retention=tags.zero_data_retention,
            no_training=tags.no_training,
            region=tags.region,
            tier=tags.tier,
            batch_zdr_eligible=tags.batch_zdr_eligible,
            files_zdr_eligible=tags.files_zdr_eligible,
            grounding_enabled=tags.grounding_enabled,
            cross_region_global=tags.cross_region_global,
        )
        for acct_id, tags in yaml_schema.account_compliance.items()
    }

    return GatewayConfig(
        server=server,
        client_keys=client_keys,
        admin_keys=admin_keys,
        accounts=accounts,
        provider_defaults=provider_defaults,
        model_limits=model_limits,
        langfuse=langfuse,
        providers=registry.specs_dict(),
        degraded_providers=degraded_providers,
        model_aliases=model_aliases,
        model_pricing=model_pricing,
        mcp_servers=mcp_servers,
        guardrails_policy=guardrails_policy,
        account_compliance=account_compliance,
    )
