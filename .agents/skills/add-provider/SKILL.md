---
name: add-provider
description: Use when adding a new LLM provider, configuring OpenAI-compatible endpoints, implementing a ProviderAdapter, registering model limits, or writing mock transport tests for minusgateway.
---

# Adding a Provider to minusgateway

## Core Principle

**Never read `.env`, `.env.*`, or dump `os.environ`.**
Violating the letter of the secret-blind rule is violating the spirit of the rule. Inspect active configuration only through redacted gateway CLI commands.

## Secret-Blind Inspection

Use only these commands to discover existing providers, slots, and missing environment variables:

```bash
python -m minusgateway status --json
python -m minusgateway provider list
```

**Prohibited actions:**
- Reading `.env`, `.env.local`, or `.env.*` with file-reading tools or shell commands (`cat`, `Get-Content`, `head`)
- Dumping environment variables (`printenv`, `env`, `set`, `Get-ChildItem Env:`)
- Passing raw secrets on CLI flags (`--api-key`)

| Rationalization | Reality |
|---|---|
| "I just need to check which env var name is in `.env`" | `python -m minusgateway status --json` lists `source_var`, `providers[].env_vars`, and `degraded_providers[].missing_vars` without secrets. |
| "I'll inspect `.env` quickly and won't print the value" | Reading `.env` pulls raw keys into model context. Always use `status --json`. |
| "Passing `--api-key` in CLI is faster for testing" | CLI args leak to shell history and process lists. Use `--scaffold-only` or `--prompt-key`. |

## Tier 2 vs Tier 1 Decision Guide

1. **Tier 2 (YAML-only `providers:` entry)**: Use whenever the upstream speaks OpenAI-compatible HTTP (`/models`, `/chat/completions`, `/embeddings`) with `bearer`, `x-api-key`, `api-key`, or `none` auth. No Python code changes required.
2. **Tier 1 (`ProviderAdapter` + `BUILTIN_ADAPTERS`)**: Use only when the upstream wire format differs from OpenAI JSON or SSE (custom paths, request/response shapes, or auth signing). YAML `adapter_class` imports are forbidden.

## Tier 2 Workflow (OpenAI-Compatible Provider)

1. Preview the YAML and `.env` scaffold in dry-run mode first:

```bash
python -m minusgateway provider add \
  --slug deepinfra \
  --base-url https://api.deepinfra.com/v1/openai \
  --env-var DEEPINFRA_API_KEYS \
  --rpm 60 --tpm 300000 --rpd 2000 --context-window 131072
```

2. Apply atomically (scaffold placeholder in `.env`, or prompt operator with `--prompt-key`):

```bash
python -m minusgateway provider add \
  --slug deepinfra \
  --base-url https://api.deepinfra.com/v1/openai \
  --env-var DEEPINFRA_API_KEYS \
  --apply --scaffold-only
```

3. For template URLs requiring extra non-secret variables (like Cloudflare account IDs), declare `url_template` and `required_env_vars` in `gateway.yaml`. Missing variables surface cleanly as `DegradedProvider` diagnostics instead of crashing startup.
4. Add optional per-model overrides under `model_limits:` in `gateway.yaml` if specific models differ from provider `defaults`.

## Tier 1 Workflow (Custom Wire Protocol)

1. Create one module in `minusgateway/providers/adapters/<protocol>.py` implementing `ProviderAdapter` from `minusgateway/providers/base.py`.
2. Register the instance in `BUILTIN_ADAPTERS` in `minusgateway/providers/registry.py`.
3. Reference `protocol: "<protocol>"` in `gateway.yaml` under `providers.<slug>`.

## SSRF and Transport Safety Rules

- Cloud providers must use `https://` on port 443, with no userinfo (`user:pass@`), query params, fragments, `..` traversal, loopback, link-local (`169.254.169.254`), or private/CGNAT IPs.
- Local or LAN providers require explicit `allow_local: true` (or `server.allowed_local_cidrs`) and cannot target the gateway's own loopback port.
- Outbound HTTP calls must use `build_hardened_async_client` (`trust_env=False`, `follow_redirects=False`, `PinnedSSRFNetworkBackend`) and scrub errors with `scrub_secrets()`.

## Verification

Run the deterministic provider validator, CLI validator, and hermetic tests (copied from `assets/test_provider_template.py`):

```bash
python .agents/skills/add-provider/scripts/validate_provider.py --provider <slug>
python -m minusgateway provider validate --provider <slug>
python .agents/skills/add-provider/scripts/validate_provider.py --provider <slug> --test-file tests/test_<slug>.py
```

## Supporting References

- Schema, `ProviderAdapter` protocol, and validation rules: [provider-contract.md](references/provider-contract.md)
- Hermetic `httpx.MockTransport` and `ASGITransport` test template: [test_provider_template.py](assets/test_provider_template.py)
- Deterministic validator script: [validate_provider.py](scripts/validate_provider.py)
