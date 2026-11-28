# Provider Contract Reference

## 1. Tier 2 YAML Schema (`gateway.yaml`)

Each entry under `providers.<slug>` is validated strictly (`extra="forbid"`) by `ProviderSpecYaml` in `minusgateway/providers/registry.py`:

| Field | Type | Default / Notes |
|---|---|---|
| `protocol` | `str` | Must exist in `BUILTIN_ADAPTERS` (`openai-compat`, `cloudflare-ai`) |
| `base_url` | `str` | Static upstream base URL (required if no `url_template` or `url_env_var`) |
| `url_template` | `str \| None` | Template with `{ENV_VAR}` placeholders |
| `url_env_var` | `str \| None` | Non-secret env var allowing URL override |
| `env_vars` | `list[str]` | Ordered list of API key env vars (plural `*_API_KEYS` first, then singular) |
| `required_env_vars` | `list[str]` | Non-secret vars required before slots activate; missing vars yield `DegradedProvider` |
| `auth_type` | `str` | `bearer`, `x-api-key`, `api-key`, or `none` |
| `static_headers` | `dict[str, str]` | Extra non-secret headers added to upstream requests |
| `required_prefix` | `str \| None` | Prefix prepended if missing during model normalization (e.g. `models/`) |
| `strip_provider_prefix` | `bool` | Strip `<slug>/` before sending model ID upstream |
| `infer_prefixes` | `list[str]` | Model ID prefixes used by `infer_provider` |
| `infer_suffixes` | `list[str]` | Model ID suffixes used by `infer_provider` |
| `infer_priority` | `int` | Lower priority checks run first during provider inference |
| `drop_params` | `list[str]` | Request payload fields removed before upstream POST |
| `supports_stream_options` | `bool` | Whether upstream accepts `stream_options: {"include_usage": true}` |
| `allow_local` | `bool` | Opt-in for loopback/local HTTP providers |
| `defaults` | `QuotaSpecYaml` | `{rpm, tpm, rpd, context_window}` defaults per key |
| `priority` | `int` | Slot priority (`>= 1`) |

## 2. CLI Naming and Validation Rules

`minusgateway provider add` enforces stricter boundaries before modifying files:
- `slug`: must match `^[a-z][a-z0-9-]{1,31}$` and cannot be `gateway`, `langfuse`, `admin`, `all`, or `default`.
- `env_var`: must match `^[A-Z][A-Z0-9_]{2,48}_API_KEYS?$` and cannot start with `GATEWAY_`, `LANGFUSE_`, or end with `_PROXY`.
- `base_url`: validated via `validate_provider_url()` against SSRF rules.
- Targets: `config_path` and `env_path` must not be symlinks (`is_symlink()`). Writes occur only with `--apply` via `os.replace` and `0o600` POSIX permissions on `.env`.

## 3. Tier 1 `ProviderAdapter` Protocol

Defined in `minusgateway/providers/base.py`:

```python
class ProviderAdapter(Protocol):
    protocol_name: str
    def build_headers(self, slot: AccountSlot, spec: ProviderSpec) -> dict[str, str]: ...
    def normalize_model_id(self, model: str, spec: ProviderSpec) -> str: ...
    def build_models_request(self, slot: AccountSlot, spec: ProviderSpec) -> UpstreamRequest: ...
    def parse_models_response(self, payload: dict[str, Any], spec: ProviderSpec) -> list[CatalogModel]: ...
    def build_chat_request(
        self, payload: dict[str, Any], slot: AccountSlot, spec: ProviderSpec,
        canonical_model: str, *, include_stream_usage: bool,
    ) -> UpstreamRequest: ...
    def build_embeddings_request(
        self, payload: dict[str, Any], slot: AccountSlot, spec: ProviderSpec, canonical_model: str,
    ) -> UpstreamRequest: ...
```

Requirements for new adapters:
- Registered statically in `BUILTIN_ADAPTERS` (`minusgateway/providers/registry.py`). Dynamic `adapter_class` imports in YAML are rejected.
- Strip SSRF payload overrides (`api_base`, `base_url`, `proxy`, `http_proxy`, `https_proxy`).
- Include loop-prevention header `X-MinusGateway-Hop: 1`.
- Never log raw `slot.api_key` or unredacted upstream error bodies; pass errors through `scrub_secrets()`.
- Ensure `QuotaLedger(":memory:").snapshot()` exposes `key_fingerprint` (`sha256[:8]`) and `masked_key` without exposing raw API keys.
