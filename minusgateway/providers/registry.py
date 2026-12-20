"""Hybrid two-tier ProviderRegistry and Pydantic YAML configuration validation."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import replace
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from minusgateway.models import ModelQuotaSpec, ProviderSpec
from minusgateway.providers.adapters.bedrock import (
    BedrockOpenAIAdapter,
    bedrock_runtime_base_url,
)
from minusgateway.providers.adapters.cloudflare import CloudflareAIAdapter
from minusgateway.providers.adapters.openai_compat import OpenAICompatAdapter
from minusgateway.providers.base import ProviderAdapter
from minusgateway.security import SSRFBlockedError

BUILTIN_ADAPTERS: dict[str, ProviderAdapter] = {
    "openai-compat": OpenAICompatAdapter(),
    "cloudflare-ai": CloudflareAIAdapter(),
    "bedrock-openai": BedrockOpenAIAdapter(),
}

PROVIDER_ALIASES: dict[str, str] = {
    "nim": "nvidia",
}


def resolve_provider_alias(slug: str, known_specs: Iterable[str] = ()) -> str:
    """Resolve user-friendly provider aliases (such as 'nim' -> 'nvidia') unless overridden."""
    cleaned = slug.strip().lower()
    known = {item.strip().lower() for item in known_specs}
    if cleaned in known:
        return cleaned
    return PROVIDER_ALIASES.get(cleaned, cleaned)

NVIDIA_MODEL_PREFIXES: tuple[str, ...] = (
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

_SLUG_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
_TEMPLATE_PLACEHOLDER_RE = re.compile(r"\{([A-Za-z0-9_]+)\}")
_UNSAFE_TEMPLATE_VALUE_CHARS = frozenset({"/", "\\", "?", "#", "@"})

_NON_NULLABLE_PROVIDER_FIELDS = frozenset(
    {
        "protocol",
        "base_url",
        "env_vars",
        "required_env_vars",
        "auth_type",
        "static_headers",
        "strip_provider_prefix",
        "infer_prefixes",
        "infer_suffixes",
        "infer_priority",
        "drop_params",
        "supports_stream_options",
        "allow_local",
        "defaults",
        "priority",
    }
)

BUILTIN_PROVIDER_SPECS: dict[str, ProviderSpec] = {
    "gemini": ProviderSpec(
        slug="gemini",
        protocol="openai-compat",
        base_url="https://generativelanguage.googleapis.com/v1beta/openai/",
        url_env_var="GEMINI_API_URL",
        env_vars=("GEMINI_API_KEYS", "GEMINI_API_KEY"),
        required_prefix="models/",
        infer_prefixes=("models/", "gemini-", "gemma-"),
        infer_priority=10,
        drop_params=("parallel_tool_calls",),
        defaults=ModelQuotaSpec(rpm=15, tpm=250000, rpd=500, context_window=1048576),
        priority=1,
    ),
    "nvidia": ProviderSpec(
        slug="nvidia",
        protocol="openai-compat",
        base_url="https://integrate.api.nvidia.com/v1",
        url_env_var="NVIDIA_BASE_URL",
        env_vars=("NVIDIA_API_KEYS", "NVIDIA_API_KEY", "NIM_API_KEYS", "NIM_API_KEY"),
        infer_prefixes=NVIDIA_MODEL_PREFIXES,
        infer_priority=20,
        defaults=ModelQuotaSpec(rpm=40, tpm=250000, rpd=10000, context_window=131072),
        priority=1,
    ),
    "openrouter": ProviderSpec(
        slug="openrouter",
        protocol="openai-compat",
        base_url="https://openrouter.ai/api/v1",
        url_env_var="OPENROUTER_BASE_URL",
        env_vars=("OPENROUTER_API_KEYS", "OPENROUTER_API_KEY"),
        infer_prefixes=("openrouter/", "openai/", "anthropic/", "deepseek/", "qwen/", "meta-llama/"),
        infer_suffixes=(":free",),
        infer_priority=30,
        defaults=ModelQuotaSpec(rpm=30, tpm=200000, rpd=5000, context_window=131072),
        priority=1,
    ),
    "cloudflare": ProviderSpec(
        slug="cloudflare",
        protocol="cloudflare-ai",
        base_url="",
        url_template="https://api.cloudflare.com/client/v4/accounts/{CLOUDFLARE_ACCOUNT_ID}/ai/v1",
        url_env_var="CLOUDFLARE_BASE_URL",
        env_vars=("CLOUDFLARE_API_KEYS", "CLOUDFLARE_API_KEY"),
        required_env_vars=("CLOUDFLARE_ACCOUNT_ID",),
        infer_prefixes=("@cf/", "@hf/"),
        infer_priority=40,
        defaults=ModelQuotaSpec(rpm=300, tpm=250000, rpd=1000, context_window=131072),
        priority=1,
    ),
    "opencode": ProviderSpec(
        slug="opencode",
        protocol="openai-compat",
        base_url="https://opencode.ai/inference/v1",
        url_env_var="OPENCODE_BASE_URL",
        env_vars=("OPENCODE_API_KEYS", "OPENCODE_API_KEY"),
        infer_prefixes=("opencode/", "big-pickle"),
        infer_suffixes=("-free",),
        infer_priority=45,
        defaults=ModelQuotaSpec(rpm=20, tpm=200000, rpd=200, context_window=200000),
        priority=1,
    ),
    "groq": ProviderSpec(
        slug="groq",
        protocol="openai-compat",
        base_url="https://api.groq.com/openai/v1",
        url_env_var="GROQ_BASE_URL",
        env_vars=("GROQ_API_KEYS", "GROQ_API_KEY"),
        infer_priority=55,
        defaults=ModelQuotaSpec(rpm=30, tpm=200000, rpd=5000, context_window=131072),
        priority=1,
    ),
    "cerebras": ProviderSpec(
        slug="cerebras",
        protocol="openai-compat",
        base_url="https://api.cerebras.ai/v1",
        url_env_var="CEREBRAS_BASE_URL",
        env_vars=("CEREBRAS_API_KEYS", "CEREBRAS_API_KEY"),
        infer_priority=60,
        defaults=ModelQuotaSpec(rpm=30, tpm=200000, rpd=5000, context_window=131072),
        priority=1,
    ),
    "together": ProviderSpec(
        slug="together",
        protocol="openai-compat",
        base_url="https://api.together.xyz/v1",
        url_env_var="TOGETHER_BASE_URL",
        env_vars=("TOGETHER_API_KEYS", "TOGETHER_API_KEY"),
        infer_priority=65,
        defaults=ModelQuotaSpec(rpm=30, tpm=200000, rpd=5000, context_window=131072),
        priority=1,
    ),
    "openai": ProviderSpec(
        slug="openai",
        protocol="openai-compat",
        base_url="https://api.openai.com/v1",
        url_env_var="OPENAI_BASE_URL",
        env_vars=("OPENAI_API_KEYS", "OPENAI_API_KEY"),
        infer_priority=70,
        defaults=ModelQuotaSpec(rpm=30, tpm=200000, rpd=5000, context_window=131072),
        priority=1,
    ),
    "bedrock": ProviderSpec(
        slug="bedrock",
        protocol="bedrock-openai",
        base_url=bedrock_runtime_base_url("us-east-1"),
        url_env_var="BEDROCK_BASE_URL",
        env_vars=("AWS_BEARER_TOKEN_BEDROCK", "BEDROCK_API_KEYS", "BEDROCK_API_KEY"),
        infer_prefixes=(
            "anthropic.",
            "amazon.",
            "us.anthropic.",
            "eu.anthropic.",
            "ap.anthropic.",
            "us.amazon.",
            "us.meta.",
            "meta.llama",
        ),
        infer_priority=35,
        supports_stream_options=False,
        defaults=ModelQuotaSpec(rpm=30, tpm=200000, rpd=5000, context_window=200000),
        priority=1,
    ),
}


def _validate_env_var_name(name: str) -> str:
    cleaned = name.strip()
    if not _ENV_NAME_RE.match(cleaned):
        raise ValueError(f"Invalid environment variable name '{name}'")
    return cleaned


class QuotaSpecYaml(BaseModel):
    """Pydantic schema for rate-limit quota specifications in gateway.yaml."""

    model_config = ConfigDict(extra="forbid")

    rpm: int = Field(default=15, ge=0)
    tpm: int = Field(default=250000, ge=0)
    rpd: int = Field(default=500, ge=0)
    context_window: int = Field(default=131072, ge=1)


class ServerConfigYaml(BaseModel):
    """Pydantic schema for the `server:` section in gateway.yaml."""

    model_config = ConfigDict(extra="forbid")

    host: str = "127.0.0.1"
    port: int = Field(default=8000, ge=1, le=65535)
    sqlite_path: str = "data/gateway_quotas.db"
    request_timeout_seconds: float = Field(default=120.0, gt=0.0)
    stream_total_timeout_seconds: float = Field(default=600.0, gt=0.0)
    max_failover_attempts: int = Field(default=24, ge=1)
    catalog_ttl_seconds: float = Field(default=300.0, ge=0.0)
    catalog_fetch_timeout_seconds: float = Field(default=6.0, gt=0.0)
    max_request_body_bytes: int = Field(default=10 * 1024 * 1024, gt=0)
    cors_origins: list[str] = Field(default_factory=list)
    allow_local_providers: bool = False
    allowed_local_cidrs: list[str] = Field(default_factory=list)
    metrics_enabled: bool = True
    strict_admin_telemetry: bool = False
    http_max_connections: int = Field(default=512, ge=1)
    routing_strategy: Literal[
        "headroom",
        "strict_priority",
        "free_then_paid",
        "cheapest_within_slo",
        "lowest_ewma_ttft",
    ] = "headroom"
    max_ttft_ms: float | None = Field(default=None, gt=0.0)
    affinity_routing_enabled: bool = True
    loop_guard_enabled: bool = False
    loop_guard_max_repeats: int = Field(default=4, ge=2)
    loop_guard_window_seconds: float = Field(default=60.0, gt=0.0)
    response_cache_enabled: bool = False
    response_cache_max_entries: int = Field(default=512, ge=1)
    response_cache_ttl_seconds: float = Field(default=300.0, gt=0.0)
    response_cache_max_entry_bytes: int = Field(default=262144, ge=1024)
    dlp_enabled: bool = False
    otel_otlp_traces_endpoint: str = ""
    budget_webhook_url: str = ""
    budget_webhook_cooldown_seconds: float = Field(default=3600.0, ge=0.0)
    trace_replay_enabled: bool = False
    trace_replay_max_entries: int = Field(default=256, ge=1, le=10000)
    trace_replay_success_sample_rate: float = Field(default=0.01, ge=0.0, le=1.0)
    trace_replay_error_sample_rate: float = Field(default=1.0, ge=0.0, le=1.0)
    trace_replay_jsonl_path: str = ""

    @field_validator("allowed_local_cidrs")
    @classmethod
    def _validate_allowed_local_cidrs(cls, value: list[str]) -> list[str]:
        normalized: list[str] = []
        for entry in value:
            if not isinstance(entry, str):
                raise ValueError("allowed_local_cidrs entries must be CIDR strings.")
            cleaned = entry.strip()
            if not cleaned:
                raise ValueError("allowed_local_cidrs entries must not be blank.")
            try:
                ipaddress.ip_network(cleaned, strict=False)
            except ValueError as exc:
                raise ValueError(f"Invalid CIDR in allowed_local_cidrs: '{entry}'") from exc
            normalized.append(cleaned)
        return normalized


class ProviderSpecYaml(BaseModel):
    """Pydantic schema for a single `providers.<slug>` block in gateway.yaml."""

    model_config = ConfigDict(extra="forbid")

    protocol: str | None = None
    base_url: str | None = None
    url_template: str | None = None
    url_env_var: str | None = None
    env_vars: list[str] | None = None
    required_env_vars: list[str] | None = None
    auth_type: Literal["bearer", "x-api-key", "api-key", "none"] | None = None
    static_headers: dict[str, str] | None = None
    required_prefix: str | None = None
    strip_provider_prefix: bool | None = None
    infer_prefixes: list[str] | None = None
    infer_suffixes: list[str] | None = None
    infer_priority: int | None = None
    drop_params: list[str] | None = None
    supports_stream_options: bool | None = None
    allow_local: bool | None = None
    defaults: QuotaSpecYaml | None = None
    priority: int | None = Field(default=None, ge=1)

    @field_validator("protocol")
    @classmethod
    def _validate_protocol(cls, value: str | None) -> str | None:
        if value is not None and value not in BUILTIN_ADAPTERS:
            allowed = ", ".join(sorted(BUILTIN_ADAPTERS))
            raise ValueError(f"Unsupported provider protocol '{value}'. Allowed: {allowed}")
        return value

    @field_validator("url_env_var")
    @classmethod
    def _validate_url_env_var(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_env_var_name(value)

    @field_validator("env_vars", "required_env_vars")
    @classmethod
    def _validate_env_var_list(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        return [_validate_env_var_name(item) for item in value]

    @model_validator(mode="after")
    def _reject_null_non_nullable_fields(self) -> ProviderSpecYaml:
        for field_name in self.model_fields_set:
            if field_name in _NON_NULLABLE_PROVIDER_FIELDS and getattr(self, field_name) is None:
                raise ValueError(f"Provider field '{field_name}' cannot be null")
        return self


class ModelPriceYaml(BaseModel):
    """Pydantic schema for per-model USD pricing rates per 1M tokens."""

    model_config = ConfigDict(extra="forbid")

    input_per_1m: float = Field(default=0.0, ge=0.0)
    output_per_1m: float = Field(default=0.0, ge=0.0)
    cached_input_per_1m: float | None = Field(default=None, ge=0.0)
    cache_creation_5m_per_1m: float | None = Field(default=None, ge=0.0)
    cache_creation_1h_per_1m: float | None = Field(default=None, ge=0.0)
    reasoning_output_per_1m: float | None = Field(default=None, ge=0.0)
    batch_discount_bps: int = Field(default=0, ge=0, le=10000)
    min_cache_tokens: int = Field(default=0, ge=0)
    source: Literal["exact", "estimated", "free"] = "exact"
    effective_from: str = ""
    currency: str = "USD"


class McpServerYaml(BaseModel):
    """Pydantic schema for an HTTP/HTTPS-only remote MCP server entry."""

    model_config = ConfigDict(extra="forbid")

    url: str
    auth_env_var: str = ""
    allow_local: bool = False
    allowed_tools: list[str] = Field(default_factory=list)


class GuardrailsYaml(BaseModel):
    """Pydantic schema for declarative zero-eval request/response guardrails."""

    model_config = ConfigDict(extra="forbid")

    blocked_regexes: list[str] = Field(default_factory=list)
    max_input_chars: int | None = Field(default=None, ge=1)
    max_output_chars: int | None = Field(default=None, ge=1)
    max_output_tokens: int | None = Field(default=None, ge=1)
    required_json_keys: list[str] = Field(default_factory=list)
    forbidden_json_keys: list[str] = Field(default_factory=list)
    require_valid_json: bool = False


class ComplianceTagsYaml(BaseModel):
    """Pydantic schema for per-account data-residency and privacy compliance tags."""

    model_config = ConfigDict(extra="forbid")

    zero_data_retention: bool = False
    no_training: bool = False
    region: str = "global"
    tier: str = "standard"
    batch_zdr_eligible: bool = True
    files_zdr_eligible: bool = True
    grounding_enabled: bool = False
    cross_region_global: bool = False


class GatewayYamlSchema(BaseModel):
    """Top-level Pydantic schema validating gateway.yaml."""

    model_config = ConfigDict(extra="forbid")

    server: ServerConfigYaml = Field(default_factory=ServerConfigYaml)
    provider_defaults: dict[str, QuotaSpecYaml] = Field(default_factory=dict)
    model_limits: dict[str, QuotaSpecYaml] = Field(default_factory=dict)
    model_aliases: dict[str, list[str]] = Field(default_factory=dict)
    model_pricing: dict[str, ModelPriceYaml] = Field(default_factory=dict)
    mcp_servers: dict[str, McpServerYaml] = Field(default_factory=dict)
    guardrails: GuardrailsYaml | None = None
    account_compliance: dict[str, ComplianceTagsYaml] = Field(default_factory=dict)
    providers: dict[str, ProviderSpecYaml] = Field(default_factory=dict)

    @field_validator("model_aliases")
    @classmethod
    def _validate_model_aliases(cls, value: dict[str, list[str]]) -> dict[str, list[str]]:
        cleaned: dict[str, list[str]] = {}
        for alias, targets in value.items():
            clean_alias = alias.strip()
            if not clean_alias:
                raise ValueError("Model alias name must not be blank.")
            clean_targets = [t.strip() for t in targets if isinstance(t, str) and t.strip()]
            if not clean_targets:
                raise ValueError(f"Model alias '{clean_alias}' must list at least one target model.")
            cleaned[clean_alias] = clean_targets
        return cleaned

    @field_validator("mcp_servers")
    @classmethod
    def _validate_mcp_slugs(cls, value: dict[str, McpServerYaml]) -> dict[str, McpServerYaml]:
        for slug in value:
            if not _SLUG_RE.match(slug):
                raise ValueError(
                    f"Invalid MCP server slug '{slug}'. Must match ^[a-z][a-z0-9_-]{{0,63}}$"
                )
        return value

    @field_validator("providers")
    @classmethod
    def _validate_provider_slugs(cls, value: dict[str, ProviderSpecYaml]) -> dict[str, ProviderSpecYaml]:
        for slug in value:
            if not _SLUG_RE.match(slug):
                raise ValueError(
                    f"Invalid provider slug '{slug}'. Must match ^[a-z][a-z0-9_-]{{0,63}}$"
                )
        return value


def _merge_quota_spec(base: ModelQuotaSpec, yaml_spec: QuotaSpecYaml) -> ModelQuotaSpec:
    updates = yaml_spec.model_dump(exclude_unset=True)
    return ModelQuotaSpec(
        rpm=int(updates.get("rpm", base.rpm)),
        tpm=int(updates.get("tpm", base.tpm)),
        rpd=int(updates.get("rpd", base.rpd)),
        context_window=int(updates.get("context_window", base.context_window)),
    )


def _merge_provider_spec(base: ProviderSpec, yaml_spec: ProviderSpecYaml) -> ProviderSpec:
    updates = yaml_spec.model_dump(exclude_unset=True)
    merged_defaults = base.defaults
    if "defaults" in updates and yaml_spec.defaults is not None:
        merged_defaults = _merge_quota_spec(base.defaults, yaml_spec.defaults)

    merged_headers = dict(base.static_headers)
    if "static_headers" in updates and yaml_spec.static_headers is not None:
        merged_headers.update(yaml_spec.static_headers)

    return ProviderSpec(
        slug=base.slug,
        protocol=str(updates.get("protocol", base.protocol)),
        base_url=str(updates.get("base_url", base.base_url)),
        url_template=updates.get("url_template", base.url_template),
        url_env_var=updates.get("url_env_var", base.url_env_var),
        env_vars=tuple(updates["env_vars"]) if "env_vars" in updates else base.env_vars,
        required_env_vars=(
            tuple(updates["required_env_vars"]) if "required_env_vars" in updates else base.required_env_vars
        ),
        auth_type=str(updates.get("auth_type", base.auth_type)),
        static_headers=merged_headers,
        required_prefix=updates.get("required_prefix", base.required_prefix),
        strip_provider_prefix=bool(updates.get("strip_provider_prefix", base.strip_provider_prefix)),
        infer_prefixes=tuple(updates["infer_prefixes"]) if "infer_prefixes" in updates else base.infer_prefixes,
        infer_suffixes=tuple(updates["infer_suffixes"]) if "infer_suffixes" in updates else base.infer_suffixes,
        infer_priority=int(updates.get("infer_priority", base.infer_priority)),
        drop_params=tuple(updates["drop_params"]) if "drop_params" in updates else base.drop_params,
        supports_stream_options=bool(updates.get("supports_stream_options", base.supports_stream_options)),
        allow_local=bool(updates.get("allow_local", base.allow_local)),
        defaults=merged_defaults,
        priority=int(updates.get("priority", base.priority)),
    )


def _validate_template_segment(var_name: str, value: str) -> str:
    if any(ch.isspace() or ord(ch) < 32 or ch in _UNSAFE_TEMPLATE_VALUE_CHARS for ch in value) or ".." in value:
        raise SSRFBlockedError(f"Unsafe characters in template environment variable '{var_name}'")
    return value


class ProviderRegistry:
    """Two-tier provider registry combining YAML ProviderSpecs with static ProviderAdapters."""

    def __init__(
        self,
        specs: dict[str, ProviderSpec] | None = None,
        adapters: dict[str, ProviderAdapter] | None = None,
    ) -> None:
        self._adapters: dict[str, ProviderAdapter] = dict(BUILTIN_ADAPTERS if adapters is None else adapters)
        source_specs = BUILTIN_PROVIDER_SPECS if specs is None else specs
        self._specs: dict[str, ProviderSpec] = {}
        for slug, spec in source_specs.items():
            if spec.protocol not in self._adapters:
                raise ValueError(f"Unknown protocol '{spec.protocol}' for provider '{slug}'")
            self._specs[slug] = spec

    @classmethod
    def builtin(cls) -> ProviderRegistry:
        """Create a registry populated solely with built-in provider specs."""
        copied = {slug: replace(spec) for slug, spec in BUILTIN_PROVIDER_SPECS.items()}
        return cls(specs=copied, adapters=BUILTIN_ADAPTERS)

    @classmethod
    def from_yaml_dict(cls, raw_yaml: dict[str, Any]) -> tuple[ProviderRegistry, GatewayYamlSchema]:
        """Validate gateway.yaml content and build a merged ProviderRegistry."""
        schema = GatewayYamlSchema.model_validate(raw_yaml)
        specs = {slug: replace(spec) for slug, spec in BUILTIN_PROVIDER_SPECS.items()}

        for slug, quota_yaml in schema.provider_defaults.items():
            if slug in specs:
                specs[slug] = replace(
                    specs[slug],
                    defaults=_merge_quota_spec(specs[slug].defaults, quota_yaml),
                )

        for slug, prov_yaml in schema.providers.items():
            base_spec = specs.get(slug) or ProviderSpec(slug=slug)
            merged = _merge_provider_spec(base_spec, prov_yaml)
            if slug not in BUILTIN_PROVIDER_SPECS and not (
                merged.base_url or merged.url_template or merged.url_env_var
            ):
                raise ValueError(
                    f"Custom provider '{slug}' must define at least one of base_url, url_template, or url_env_var"
                )
            specs[slug] = merged

        return cls(specs=specs, adapters=BUILTIN_ADAPTERS), schema

    def get_spec(self, slug: str) -> ProviderSpec | None:
        """Return registered ProviderSpec for a provider slug, or None."""
        return self._specs.get(slug.lower())

    def get_adapter(self, protocol: str) -> ProviderAdapter:
        """Return static ProviderAdapter for an allowlisted protocol name."""
        adapter = self._adapters.get(protocol)
        if adapter is None:
            raise ValueError(f"Unsupported provider protocol '{protocol}'")
        return adapter

    def adapter_for_provider(self, slug: str) -> ProviderAdapter:
        """Return the ProviderAdapter bound to a provider slug (defaulting to openai-compat)."""
        spec = self.get_spec(slug)
        protocol = spec.protocol if spec is not None else "openai-compat"
        return self.get_adapter(protocol)

    def all_specs(self) -> list[ProviderSpec]:
        """Return all registered ProviderSpecs in insertion order."""
        return list(self._specs.values())

    def specs_dict(self) -> dict[str, ProviderSpec]:
        """Return a shallow mapping of provider slug to ProviderSpec."""
        return dict(self._specs)

    def provider_urls(self) -> dict[str, str]:
        """Return mapping of provider slug to static base_url where defined."""
        return {slug: spec.base_url for slug, spec in self._specs.items() if spec.base_url}

    def runtime_env_vars(self) -> tuple[str, ...]:
        """Return non-secret URL override and required env var names across all providers."""
        names: list[str] = []
        seen: set[str] = set()
        for spec in self._specs.values():
            candidates = list(spec.required_env_vars)
            if spec.url_env_var:
                candidates.append(spec.url_env_var)
            if spec.url_template:
                candidates.extend(_TEMPLATE_PLACEHOLDER_RE.findall(spec.url_template))
            for name in candidates:
                if name and name not in seen:
                    seen.add(name)
                    names.append(name)
        return tuple(names)

    def resolve_provider_url(
        self,
        spec: ProviderSpec,
        env_map: dict[str, str],
    ) -> tuple[str | None, tuple[str, ...]]:
        """Resolve active base URL or report missing required_env_vars."""
        if spec.url_env_var:
            override = (env_map.get(spec.url_env_var) or "").strip()
            if override:
                return override, ()

        template_vars = _TEMPLATE_PLACEHOLDER_RE.findall(spec.url_template) if spec.url_template else []
        required_vars = tuple(dict.fromkeys([*spec.required_env_vars, *template_vars]))
        missing = tuple(var for var in required_vars if not (env_map.get(var) or "").strip())
        if missing:
            return None, missing

        if spec.url_template:
            rendered = _TEMPLATE_PLACEHOLDER_RE.sub(
                lambda match: _validate_template_segment(
                    match.group(1),
                    (env_map.get(match.group(1)) or "").strip(),
                ),
                spec.url_template,
            )
            return rendered, ()

        if spec.slug == "bedrock":
            region = (env_map.get("AWS_REGION") or env_map.get("AWS_DEFAULT_REGION") or "").strip()
            if region:
                return bedrock_runtime_base_url(region), ()

        if spec.base_url:
            return spec.base_url, ()
        return None, ()

    def normalize_model(self, provider: str, model: str) -> str:
        """Normalize a model identifier using the provider's spec and adapter."""
        canonical_provider = resolve_provider_alias(provider, self._specs.keys())
        cleaned = model.strip()
        if ":" in cleaned:
            prefix, rest = cleaned.split(":", 1)
            if rest and resolve_provider_alias(prefix, self._specs.keys()) == canonical_provider:
                cleaned = rest.strip()
        spec = self.get_spec(canonical_provider)
        if spec is None:
            fallback = ProviderSpec(slug=canonical_provider)
            return self.get_adapter("openai-compat").normalize_model_id(cleaned, fallback)
        return self.get_adapter(spec.protocol).normalize_model_id(cleaned, spec)

    def infer_provider(self, model: str, available_providers: set[str]) -> str | None:
        """Infer upstream provider from model ID using registry prefix/suffix rules."""
        if not available_providers:
            return None

        normalized_available = {p.lower() for p in available_providers}
        if ":" in model:
            prefix = model.split(":", 1)[0].lower()
            resolved_prefix = resolve_provider_alias(prefix, self._specs.keys())
            if resolved_prefix in normalized_available:
                return resolved_prefix
            if resolved_prefix in self._specs:
                return None

        ordered_specs = sorted(
            (spec for spec in self._specs.values() if spec.slug in normalized_available),
            key=lambda s: (s.infer_priority, s.slug),
        )
        lower = model.lower()

        for spec in ordered_specs:
            if spec.required_prefix and model.startswith(spec.required_prefix):
                return spec.slug
        for spec in ordered_specs:
            if spec.infer_prefixes and lower.startswith(tuple(p.lower() for p in spec.infer_prefixes)):
                return spec.slug
            if spec.infer_suffixes and lower.endswith(tuple(s.lower() for s in spec.infer_suffixes)):
                return spec.slug

        return None
