# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

Primary users are developers, AI engineers, and self-hosted operators who route OpenAI-compatible workloads through `minusgateway` across multiple borrowed or pooled upstream API keys.

- **Confirmed operator and developer workflows (from implemented Web UI, CLI, and README):**
  - Operators running `python -m minusgateway serve` to expose a local or team-accessible OpenAI-compatible gateway and administer keys, quotas, tokens, and live events via the browser console at `GET /`.
  - Developers connecting LangChain (`ChatOpenAI`), the OpenAI SDK, or `curl` to `http://127.0.0.1:8000/v1`, picking exact upstream model IDs from `/v1/models`, and testing requests in the browser Playground.
  - Operators monitoring capacity and health across terminal (`python -m minusgateway tui` with `--plain`, `--json`, and `--offline`) and browser surfaces.
- **[Inferred] Extended user scenarios:**
  - [Inferred] Solo builders or small engineering teams pooling multiple free-tier or rate-limited keys across Google Gemini, NVIDIA NIM, Cloudflare Workers AI, and OpenCode Inference to avoid manual key rotation during agentic coding, evaluation runs, or CI pipelines.
  - [Inferred] Platform maintainers delegating temporary scoped access (`15m` to `7d`) to CI runners or sandboxed subagents using `mgw_short_` tokens while reserving `mgw_live_` tokens for long-lived clients and keeping master admin keys out of client configs.

## Product Purpose

`minusgateway` is a single-node, OpenAI-compatible multi-key pooling gateway and control-plane web console. It unifies disparate LLM providers behind `/v1/models`, `/v1/chat/completions`, and `/v1/embeddings` while coordinating key selection, rate-limit pacing, circuit breaking, and observability from a single SQLite WAL ledger.

Success means:
- Client applications target one OpenAI-compatible base URL and select exact upstream model IDs without virtual-tier abstractions or manual key juggling.
- Burst and daily quotas across pooled keys are respected through persisted GCRA pacing and automatic pre-headers failover before clients see avoidable `429` or `5xx` errors.
- Operators can mint, inspect, and revoke scoped bearer credentials and observe live routing telemetry without leaking raw upstream or gateway secrets.

## Positioning

Unlike SaaS LLM aggregators or virtual-pool proxies that hide upstream model names behind tier abstractions or require external Redis/Postgres clusters, `minusgateway` exposes the full live upstream `/models` catalog directly with zero tier gating and runs its entire quota, circuit-breaker, event, and scoped-token state in a single-writer local SQLite WAL ledger paired with a built-in browser console and Textual TUI.

## Operating Context

- **Server and Web Console:** `python -m minusgateway serve` serves the FastAPI application, OpenAI-compatible `/v1/*` endpoints, operational probes (`/livez`, `/readyz`, `/health`, `/metrics`), and the built-in browser Web UI at `GET /` (`minusgateway/web/index.html`, `styles.css`, `app.js`).
- **Configuration and Secrets:** Providers and defaults live in `gateway.yaml` (declarative Tier 2 OpenAI-compatible providers under `providers:` plus Tier 1 custom wire adapters in `BUILTIN_ADAPTERS` such as `cloudflare-ai`). Upstream keys load from `.env` with SHA-256 fingerprinting, deduplication, and optional `group|key` quota grouping.
- **Companion Terminal Workflows:**
  - `python -m minusgateway provider list|add|validate` for secret-blind Tier 2 provider scaffolding and SSRF/schema checks.
  - `python -m minusgateway status`, `models`, and `probe` for redacted slot inspection, catalog queries, and non-destructive `GET /models` probes.
  - `python -m minusgateway tui` (plus `--plain`, `--json`, and `--offline` read-only SQLite fallback) for terminal observability.
  - `python -m minusgateway tokens create|list|revoke` for live HTTP or `--offline` SQLite bearer token lifecycle management.
- **SDK Clients:** LangChain (`ChatOpenAI`), OpenAI Python/JS SDKs, and `curl` targeting `/v1` with `GATEWAY_API_KEY` or issued `mgw_` bearer tokens.

## Capabilities and Constraints

- **Unified OpenAI Routing:** Serves `POST /v1/chat/completions` (streaming SSE and non-streaming), `POST /v1/embeddings`, `GET /v1/models` (with `?refresh=true`), and `GET /v1/models/{model_id}` across Google Gemini, NVIDIA NIM, OpenCode Inference, Cloudflare Workers AI, and custom OpenAI-compatible providers.
- **Zero-Tier-Gating Catalog:** Fetches and exposes the complete live upstream `/models` catalog directly without tier systems or virtual model pools, paired with searchable catalog and slot inspection in the Web UI.
- **SQLite GCRA Pooling and Failover:** Single-writer SQLite WAL ledger (`PRAGMA busy_timeout`, `BEGIN IMMEDIATE`) tracks persisted GCRA RPM/TPM pacing (`GCRA_PERIOD_SECONDS = 60.0`), `America/Los_Angeles` RPD windows, lease TTL reaping, and 3-state circuit breakers (`CLOSED`, `HALF_OPEN`, `OPEN`), with automatic pre-headers failover on `429`, `5xx`, `401`, and `403`.
- **SQLite-Backed `mgw_` API Tokens:** Admin endpoints (`GET /v1/tokens`, `POST /v1/tokens`, `DELETE /v1/tokens/{token_id}`), CLI (`tokens`), and Web UI (`#tokens`) issue and revoke scoped `inference` or `admin` bearer tokens backed by SQLite `api_tokens` using per-token salts and SHA-256 digests:
  - **Short-lived (`mgw_short_<id>_<secret>`):** bounded TTLs from `60s` minimum up to `7d`, with UI presets for `15m`, `1h`, `6h`, `24h`, and `7d`.
  - **Long-lived (`mgw_live_<id>_<secret>`):** UI presets for `30d`, `90d`, `365d` (`1y`), or `never` (non-expiring; bounded integer TTLs allowed up to 10 years).
  - Plaintext secret is returned once at minting; only masked prefixes (`mgw_...`) and salted SHA-256 hashes persist.
- **Security and Transport Constraints:** Pinned-IP DNS SSRF validation, request body caps, WHATWG-compliant incremental SSE parsing with keepalives, cancellation-shielded lease cleanup, automated secret scrubbing, and browser-tab-only `sessionStorage` storage for the connected gateway key.
- **Graceful Degradation:** Partially configured providers (for example missing `CLOUDFLARE_ACCOUNT_ID`) surface in `degraded_providers` across `/health` and the Web UI without blocking gateway startup.

## Brand Commitments

- **Perk Visual Direction:** The browser console strictly follows the Perk design system: electric lime (`#beff50`) as the sole chromatic accent on warm parchment paper (`#f5f5eb`), pure white cards (`#ffffff`), off-black ink (`#14140f`), deep charcoal dark islands (`#30302a`), and ash hairline borders (`#d2d2c8`).
- **Typography:** Self-hosted `Sono` WOFF2 (`weights 400 and 500` only) following `"OTSono"` in `--font-otsono`, paired with system UI monospace for model IDs, code snippets, and bearer token strings.
- **Flat Tactile Geometry:** Zero `box-shadow` declarations and zero CSS gradients; hierarchy relies on surface shifts, `1px` borders, `28px` / `18px` / `8px` / `9999px` radii, and dark-island contrast.
- **Editorial Discipline:** Zero U+2014 em-dashes and zero emojis across code, documentation, UI copy, and status badges.

## Evidence on Hand

- **Documentation and Specs:** [README.md](README.md), [gateway.yaml](gateway.yaml), [.env.example](.env.example).
- **Web Console Implementation:** [minusgateway/web/index.html](minusgateway/web/index.html), [minusgateway/web/styles.css](minusgateway/web/styles.css), [minusgateway/web/app.js](minusgateway/web/app.js), and self-hosted font files [minusgateway/web/fonts/sono-latin.woff2](minusgateway/web/fonts/sono-latin.woff2) and [minusgateway/web/fonts/sono-latin-ext.woff2](minusgateway/web/fonts/sono-latin-ext.woff2).
- **Core Backend Modules:** [minusgateway/app.py](minusgateway/app.py), [minusgateway/quota_ledger.py](minusgateway/quota_ledger.py), [minusgateway/security.py](minusgateway/security.py), [minusgateway/cli.py](minusgateway/cli.py).
- **Verification Assets:** Playwright browser smoke tests in [tests/smoke](tests/smoke) covering the Web UI console and token management flows.
- **Confirmed Absences:** No user-research interview transcripts, production telemetry case studies, or customer testimonials exist in the repository; any user-motivation statements beyond observed product mechanics are explicitly marked `[Inferred]`.

## Product Principles

1. **Direct Upstream Truth Over Virtual Abstractions:** Expose real upstream model IDs, live slot states, and honest `degraded_providers` diagnostics rather than hiding capacity behind opaque tiers.
2. **Single-Node Operational Simplicity:** Keep quota pacing, circuit state, event streaming, and scoped token storage in one local SQLite WAL file and one Python process without external broker dependencies.
3. **Fail Safe on Secrets and Network Boundaries:** Never persist plaintext bearer tokens or expose `.env` values in UI/CLI/status responses, and enforce pinned-DNS SSRF checks before upstream calls.
4. **High-Contrast Legibility Under Density:** Pair quiet editorial paper surfaces with crisp hairline boundaries, tabular numerals, and explicit text status prefixes so operators scan dense quota tables without visual noise.

## Accessibility & Inclusion

- **Implemented Web Console Standards:**
  - Text status prefixes and semantic labels alongside color changes (`WCAG SC 1.4.1` discipline; status pills use explicit labels and avoid relying on hue alone).
  - Surface-calibrated muted ink (`#595950` on `#f5f5eb` warm parchment and `#6e6e64` on `#ffffff` pure white) for readable contrast.
  - Keyboard-first navigation: `.skip-link` ("Skip to gateway workspace"), `/` shortcut hint on model catalog search, `2px` `:focus-visible` outlines (`#14140f` on light surfaces, `#beff50` on dark islands and footer), and `aria-live="polite"` status regions.
  - `@media (prefers-reduced-motion: reduce)` disables smooth scroll and UI transitions.
- **Implemented Terminal Accessibility:** `minusgateway tui` supports `NO_COLOR=1` and compact `80x24` viewports.
- **Open Verification Boundary:** No formal third-party WCAG 2.1 AA audit certificate is recorded in the repository; accessibility coverage is verified through stylesheet inspection and Playwright smoke checks.
