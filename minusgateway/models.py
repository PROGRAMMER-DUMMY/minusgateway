"""Core data models for minusgateway configuration, catalog, providers, and quota tracking."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any


@dataclass(slots=True)
class ModelQuotaSpec:
    """Per-key rate-limit budget for a model (used for headroom-first key rotation)."""

    rpm: int = 15
    tpm: int = 250000
    rpd: int = 500
    context_window: int = 131072


@dataclass(slots=True)
class ProviderSpec:
    """Declarative specification for a built-in or YAML-configured provider."""

    slug: str
    protocol: str = "openai-compat"
    base_url: str = ""
    url_template: str | None = None
    url_env_var: str | None = None
    env_vars: tuple[str, ...] = ()
    required_env_vars: tuple[str, ...] = ()
    auth_type: str = "bearer"
    static_headers: dict[str, str] = field(default_factory=dict)
    required_prefix: str | None = None
    strip_provider_prefix: bool = False
    infer_prefixes: tuple[str, ...] = ()
    infer_suffixes: tuple[str, ...] = ()
    infer_priority: int = 50
    drop_params: tuple[str, ...] = ()
    supports_stream_options: bool = True
    allow_local: bool = False
    is_free_tier: bool = False
    defaults: ModelQuotaSpec = field(default_factory=ModelQuotaSpec)
    priority: int = 1


@dataclass(slots=True)
class DegradedProvider:
    """Diagnostic record when a configured provider key cannot activate (e.g., missing account ID)."""

    provider: str
    reason: str
    missing_vars: tuple[str, ...] = ()
    source_var: str = ""


@dataclass(slots=True)
class AccountSlot:
    """Single borrowed or owned upstream API key bound to a quota bucket."""

    id: str
    provider: str
    base_url: str
    api_key: str
    quota_group: str
    priority: int = 1
    enabled: bool = True
    is_free_tier: bool = False
    source_var: str = ""
    protocol: str = "openai-compat"
    headers: dict[str, str] = field(default_factory=dict)
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def masked_key(self) -> str:
        """Return a redacted representation safe for CLI tables."""
        if len(self.api_key) <= 10:
            return f"{self.api_key[:2]}...{self.api_key[-2:]}"
        return f"{self.api_key[:6]}...{self.api_key[-4:]}"

    @property
    def key_fingerprint(self) -> str:
        """Return a non-reversible 8-char SHA-256 prefix for HTTP/telemetry APIs."""
        return hashlib.sha256(self.api_key.encode("utf-8")).hexdigest()[:8]


@dataclass(slots=True)
class CatalogModel:
    """Single model entry discovered from an upstream provider's /models catalog."""

    id: str
    providers: list[str]
    owned_by: str
    created: int = 1700000000
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class ServerSettings:
    """HTTP server and runtime gateway settings."""

    host: str = "127.0.0.1"
    port: int = 8000
    sqlite_path: str = "data/gateway_quotas.db"
    request_timeout_seconds: float = 120.0
    stream_total_timeout_seconds: float = 600.0
    max_failover_attempts: int = 24
    catalog_ttl_seconds: float = 300.0
    catalog_fetch_timeout_seconds: float = 6.0
    max_request_body_bytes: int = 10 * 1024 * 1024
    cors_origins: tuple[str, ...] = ()
    allow_local_providers: bool = False
    allowed_local_cidrs: tuple[str, ...] = ()
    metrics_enabled: bool = True
    strict_admin_telemetry: bool = False
    http_max_connections: int = 512
    routing_strategy: str = "headroom"
    max_ttft_ms: float | None = None
    affinity_routing_enabled: bool = True
    loop_guard_enabled: bool = False
    loop_guard_max_repeats: int = 4
    loop_guard_window_seconds: float = 60.0
    response_cache_enabled: bool = False
    response_cache_max_entries: int = 512
    response_cache_ttl_seconds: float = 300.0
    response_cache_max_entry_bytes: int = 262144
    dlp_enabled: bool = False
    otel_otlp_traces_endpoint: str = ""
    budget_webhook_url: str = ""
    budget_webhook_signing_secret: str = ""
    budget_webhook_cooldown_seconds: float = 3600.0
    budget_webhook_require_signing_secret: bool = False
    allow_unpriced_models: bool = True
    retry_budget_percent: float = 10.0
    retry_budget_min_concurrency: int = 3
    trace_replay_enabled: bool = False
    trace_replay_max_entries: int = 256
    trace_replay_success_sample_rate: float = 0.01
    trace_replay_error_sample_rate: float = 1.0
    trace_replay_jsonl_path: str = ""
    semantic_cache_enabled: bool = False
    semantic_cache_similarity_threshold: float = 0.92
    semantic_cache_max_entries: int = 256
    semantic_cache_per_tenant_max_entries: int = 64
    semantic_cache_ttl_seconds: float = 300.0
    semantic_cache_min_query_chars: int = 8
    mcp_oauth_enabled: bool = False
    mcp_oauth_resource: str = ""
    mcp_oauth_authorization_servers: tuple[str, ...] = ()
    mcp_oauth_issuer: str = ""
    mcp_oauth_audience: str = ""
    mcp_oauth_scopes_supported: tuple[str, ...] = ("mcp:invoke", "mcp:tools:list")
    mcp_oauth_required_scope: str = "mcp:invoke"


@dataclass(slots=True)
class LangfuseSettings:
    """Optional Langfuse telemetry credentials."""

    enabled: bool = False
    public_key: str = ""
    secret_key: str = ""
    base_url: str = "https://cloud.langfuse.com"
    capture_content: bool = False


@dataclass(slots=True)
class GatewayConfig:
    """Complete resolved runtime configuration for minusgateway."""

    server: ServerSettings
    client_keys: set[str]
    accounts: list[AccountSlot]
    provider_defaults: dict[str, ModelQuotaSpec]
    model_limits: dict[str, ModelQuotaSpec]
    langfuse: LangfuseSettings
    providers: dict[str, ProviderSpec] = field(default_factory=dict)
    degraded_providers: list[DegradedProvider] = field(default_factory=list)
    admin_keys: set[str] = field(default_factory=set)
    provider_model_limits: dict[tuple[str, str], ModelQuotaSpec] = field(default_factory=dict)
    model_aliases: dict[str, tuple[str, ...]] = field(default_factory=dict)
    model_pricing: dict[str, Any] = field(default_factory=dict)
    mcp_servers: dict[str, Any] = field(default_factory=dict)
    guardrails_policy: Any = None
    account_compliance: dict[str, Any] = field(default_factory=dict)

    def spec_for(self, provider: str, model: str) -> ModelQuotaSpec:
        """Return rate-limit spec for a model or fall back to provider defaults."""
        prov = provider.strip().lower()
        prov_spec = self.providers.get(provider) or self.providers.get(prov)
        prefixed: str | None = None
        if prov_spec and prov_spec.required_prefix and not model.startswith(prov_spec.required_prefix):
            prefixed = f"{prov_spec.required_prefix}{model}"
        elif prov == "gemini" and not model.startswith("models/"):
            prefixed = f"models/{model}"

        scoped = self.provider_model_limits.get((prov, model))
        if scoped is not None:
            return scoped
        if prefixed is not None:
            scoped = self.provider_model_limits.get((prov, prefixed))
            if scoped is not None:
                return scoped

        if model in self.model_limits:
            return self.model_limits[model]
        if prefixed is not None and prefixed in self.model_limits:
            return self.model_limits[prefixed]
        if prov_spec is not None:
            return prov_spec.defaults
        if provider in self.provider_defaults:
            return self.provider_defaults[provider]
        if prov in self.provider_defaults:
            return self.provider_defaults[prov]
        return self.provider_defaults.get("openai-compat", ModelQuotaSpec())
