# minusgateway

Unified OpenAI-compatible multi-key pooling gateway for borrowed API keys across Google Gemini, NVIDIA NIM, OpenCode, Cloudflare Workers AI, and custom OpenAI-compatible providers.

## Features

- **Direct Full-Catalog Exposure**: No tier system or virtual model pools. Fetches and exposes the full live `/models` catalog from every active provider on `/v1/models` and `/v1/models/{model_id}` so clients select exact upstream model IDs directly.
- **Hybrid Two-Tier Provider Registry**: Add standard OpenAI-compatible providers declaratively in `gateway.yaml` under `providers:` (Tier 2) or register custom wire adapters in `BUILTIN_ADAPTERS` (Tier 1, such as `cloudflare-ai` mapping `/ai/models/search` alongside OpenAI `/ai/v1` inference). Partially configured providers surface cleanly in `degraded_providers` instead of crashing startup.
- **Multi-Key .env Pooling & Failover**: Loads comma-separated keys (`GEMINI_API_KEYS`, `NVIDIA_API_KEY`, `NVIDIA_API_KEYS`, `OPENCODE_API_KEY`, `CLOUDFLARE_API_KEY`, `GROQ_API_KEYS`, `OPENROUTER_API_KEYS`, `CEREBRAS_API_KEYS`, etc.) with SHA-256 fingerprinting, deduplication, optional `group|key` quota grouping, and automatic pre-headers failover on `429`, `5xx`, `401`, and `403`.
- **Single-Writer SQLite WAL Quota Ledger**: Uses SQLite WAL (`PRAGMA busy_timeout`, `BEGIN IMMEDIATE`), persisted GCRA RPM/TPM pacing, America/Los_Angeles RPD tracking, lease TTL reaping, and 3-state circuit breakers (`CLOSED`, `HALF_OPEN`, `OPEN`).
- **Shielded Streaming & SSRF Protection**: Implements WHATWG-compliant incremental SSE parsing with keepalives, cancellation-shielded lease cleanup, pinned-IP DNS SSRF validation, request body caps, and automated secret scrubbing.
- **Hybrid Live + Offline Textual TUI**: Monitor used/remaining RPM, TPM, and RPD capacity, cooldown countdowns, circuit state, TTFT/latency sparklines, and live `/v1/events` feeds in `minusgateway tui`, with automatic read-only SQLite fallback (`OFFLINE`) and `--plain` / `--json` modes.
- **Agent-Ready Skill Integration**: Bundled `.agents/skills/add-provider/` skill (`SKILL.md` + deterministic `scripts/validate_provider.py`) and secret-blind `provider` CLI scaffolding so AI agents can add and validate providers without reading `.env`.

## Quick Start

Inspect configured providers and protocol adapters:

```bash
python -m minusgateway provider list
```

Inspect parsed `.env` key slots and any degraded providers (redacted secrets):

```bash
python -m minusgateway status
python -m minusgateway status --json
```

Inspect the full live model catalog (or search by substring):

```bash
python -m minusgateway models
python -m minusgateway models --search llama
```

Run a non-destructive live `GET /models` probe across active keys:

```bash
python -m minusgateway probe
```

Start the gateway HTTP server (which also serves the built-in browser Web UI at `http://127.0.0.1:8000/`):

```bash
python -m minusgateway serve
```

Launch the observability TUI (or non-interactive `--plain` / `--json` modes):

```bash
python -m minusgateway tui
python -m minusgateway tui --search gemini
python -m minusgateway tui --plain --search nvidia
python -m minusgateway tui --json
python -m minusgateway tui --offline
```

TUI keybindings: `1` (Pools), `2` (Slots), `3` (Events), `j`/`k` (cursor), `a` (All/Active), `p` (Pause/Resume events), `/` (Filter), `r` (Refresh), `?` (Help), `q` (Quit). Supports `NO_COLOR=1` and compact `80x24` terminals.

Manage short-lived or long-lived client/admin gateway API tokens (live HTTP or `--offline` SQLite):

```bash
python -m minusgateway tokens create --name ci-runner --lifetime short --ttl 6h --role inference
python -m minusgateway tokens create --name prod-client --lifetime long --ttl never --role inference
python -m minusgateway tokens list
python -m minusgateway tokens revoke <token_id>
```

## Provider Setup Notes

- **Google Gemini**: Set `GEMINI_API_KEYS` (comma-separated project keys) or `GEMINI_API_KEY`.
- **NVIDIA NIM**: Set `NVIDIA_API_KEY` or `NVIDIA_API_KEYS` (supports multiple comma-separated `nvapi-...` keys).
- **OpenCode Inference**: Set `OPENCODE_API_KEY` or `OPENCODE_API_KEYS` (`https://opencode.ai/inference/v1`).
- **Cloudflare Workers AI**: Set both `CLOUDFLARE_API_KEY` and `CLOUDFLARE_ACCOUNT_ID`. If `CLOUDFLARE_ACCOUNT_ID` is missing, Cloudflare is reported under `degraded_providers` without blocking other providers.

## Adding a New Provider (Secret-Blind CLI & Agent Skill)

Preview and scaffold a Tier 2 OpenAI-compatible provider cleanly into `gateway.yaml` and `.env`:

```bash
python -m minusgateway provider add \
  --slug deepinfra \
  --base-url https://api.deepinfra.com/v1/openai \
  --env-var DEEPINFRA_API_KEYS \
  --rpm 60 --tpm 300000 --rpd 2000 --context-window 131072
```

Validate schema, `.env` syntax, SSRF URL safety, and run the skill validator:

```bash
python -m minusgateway provider validate --provider opencode
python .agents/skills/add-provider/scripts/validate_provider.py --provider opencode
```

## Using with LangChain

Select any model exposed on `/v1/models` directly:

```python
from langchain_openai import ChatOpenAI

llm = ChatOpenAI(
    model="models/gemini-2.5-flash",
    base_url="http://127.0.0.1:8000/v1",
    api_key="YOUR_GATEWAY_API_KEY",
)
print(llm.invoke("Hello!").content)
```

## API & Web Endpoints

- `GET /` (Perk-styled browser Web UI console: electric lime `#beff50` on warm parchment `#f5f5eb` with self-hosted `Sono`, Access Tokens manager, Provider Grid, Catalog Explorer, Slot Inspector, Live Playground, and SSE Event Log)
- `GET /livez` (unauthenticated process liveness)
- `GET /readyz` (readiness check against active accounts and SQLite)
- `GET /health` (provider counts, degraded diagnostics, uptime, request totals)
- `GET /metrics` (Prometheus metrics exposition)
- `GET /v1/models` (supports `?refresh=true`)
- `GET /v1/models/{model_id}`
- `GET /v1/quotas` (admin/control-plane quota and latency telemetry snapshot)
- `GET /v1/events` (SSE stream with `Last-Event-ID`, `tail`, `provider`, `follow`, `max_events`)
- `GET /v1/tokens` (admin endpoint listing issued gateway API token metadata without secrets)
- `POST /v1/tokens` (admin endpoint minting a short-lived or long-lived gateway API token; returns plaintext secret once)
- `DELETE /v1/tokens/{token_id}` (admin endpoint revoking an issued gateway API token immediately)
- `POST /v1/chat/completions`
- `POST /v1/embeddings`

## Smoke & Verification

Run the Playwright browser smoke suite against the Perk Web UI and token flows:

```bash
python -m pytest tests/smoke -v
```
