# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

Primary users are developers, AI engineers, and self-hosted operators who route OpenAI-compatible workloads through `minusgateway` across multiple pooled upstream API keys.

- **Confirmed operator and developer workflows (from implemented Web UI, CLI, and README):**
  - Operators running `python -m minusgateway serve` to expose a local or team-accessible OpenAI-compatible gateway and manage overview readiness, catalog headroom, inference tests, tokens, and live events across dedicated multi-page routes (`/`, `/catalog`, `/playground`, `/tokens`, `/events`).
  - Developers connecting LangChain (`ChatOpenAI`), the OpenAI SDK, or `curl` to `http://127.0.0.1:8000/v1`, picking exact upstream model IDs from `/catalog`, testing multi-turn prompts and assistant prefill in `/playground`, and inspecting routing headers.
  - Operators monitoring capacity and health across terminal (`python -m minusgateway tui` with `--plain`, `--json`, and `--offline`) and browser surfaces.
- **[Inferred] Extended user scenarios:**
  - [Inferred] Solo builders or small engineering teams pooling multiple free-tier or rate-limited keys across Google Gemini, NVIDIA NIM, Cloudflare Workers AI, and OpenCode Inference to avoid manual key rotation during agentic coding, evaluation runs, or CI pipelines.
  - [Inferred] Platform maintainers delegating temporary scoped access (`15m` to `7d`) to CI runners or sandboxed subagents using `mgw_short_` tokens while reserving `mgw_live_` tokens for long-lived clients and keeping master admin keys out of client configs.

## Product Purpose

`minusgateway` is a single-node, OpenAI-compatible multi-key pooling gateway and control-plane web console. It unifies disparate LLM providers behind `/v1/models`, `/v1/chat/completions`, and `/v1/embeddings` while coordinating key selection, rate-limit pacing, circuit breaking, and observability from a single SQLite WAL ledger.

Success means:
- Client applications target one OpenAI-compatible base URL and select exact upstream model IDs without virtual-tier abstractions or manual key juggling.
- Unauthenticated operators immediately see live readiness status (`/readyz` + `/health`) so they can verify the gateway process is serving even before unlocking full inventory and quota telemetry.
- Burst and daily quotas across pooled keys are respected through persisted GCRA pacing and automatic pre-headers failover before clients see avoidable `429` or `5xx` errors.
- Operators can mint, inspect, and revoke scoped bearer credentials and observe live routing telemetry without leaking raw upstream or gateway secrets.

## Positioning

Unlike SaaS LLM aggregators or virtual-pool proxies that hide upstream model names behind tier abstractions or require external Redis/Postgres clusters, `minusgateway` exposes the full live upstream `/models` catalog directly with zero tier gating and runs its entire quota, circuit-breaker, event, and scoped-token state in a single-writer local SQLite WAL ledger paired with a built-in multi-page Perk browser console and Textual TUI.

## Operating Context

- **Server and Multi-Page Web Console:** `python -m minusgateway serve` serves the FastAPI application, OpenAI-compatible `/v1/*` endpoints, operational probes (`/livez`, `/readyz`, `/health`, `/metrics`), and five explicit UI routes (`/`, `/catalog`, `/playground`, `/tokens`, `/events`) sharing `minusgateway/web/index.html`, `styles.css`, and `app.js`.
- **Configuration and Secrets:** Providers and defaults live in `gateway.yaml` (declarative Tier 2 OpenAI-compatible providers under `providers:` plus Tier 1 custom wire adapters in `BUILTIN_ADAPTERS` such as `cloudflare-ai`). Upstream keys load from `.env` across CSV pools, duplicate variable declarations, indexed suffixes (`_1`, `_2`), and `NIM_API_KEY`/`NVIDIA_API_KEY` aliases with SHA-256 fingerprinting, deduplication, and optional `group|key` quota grouping.
- **Companion Terminal Workflows:**
  - `python -m minusgateway provider list|add|validate` for secret-blind Tier 2 provider scaffolding and SSRF/schema checks.
  - `python -m minusgateway status`, `models`, and `probe` for redacted slot inspection, catalog queries, and non-destructive `GET /models` probes.
  - `python -m minusgateway tui` (plus `--plain`, `--json`, and `--offline` read-only SQLite fallback) for terminal observability.
  - `python -m minusgateway tokens create|list|revoke` for live HTTP or `--offline` SQLite bearer token lifecycle management.
- **SDK Clients:** LangChain (`ChatOpenAI`), OpenAI Python/JS SDKs, and `curl` targeting `/v1` with `GATEWAY_API_KEY` or issued `mgw_` bearer tokens.

## Capabilities and Constraints

- **Unified OpenAI Routing:** Serves `POST /v1/chat/completions` (streaming SSE and non-streaming), `POST /v1/embeddings`, `GET /v1/models` (with `?refresh=true`), and `GET /v1/models/{model_id}` across Google Gemini, NVIDIA NIM (`nvidia:` / `nim:`), OpenCode Inference, Cloudflare Workers AI, and custom OpenAI-compatible providers, preserving `X-Gateway-*` routing headers on upstream error responses.
- **Operate-Mode Multi-Page UI (`/` | `/catalog` | `/playground` | `/tokens` | `/events`):** History-API client routing backed by persistent DOM views keeps live `/v1/events` SSE tails and active `/playground` streams uninterrupted while navigating pages, with `/` search, `Ctrl+K` quick actions, modality filters, sortable catalog columns, inline slot/limit/circuit admin controls, and `?provider=&q=&model=` deep links.
- **Multi-Turn Request & Routing Workbench (`/playground`):** Structured System Instructions, optional Bearer Key override for testing scoped tokens, parameter controls (`Max`, `Temp`, `Top-P`), toggleable `user`/`assistant` message turn stack, safe DOM Markdown rendering, and tabbed inspector (`Preview`, `Wire JSON`, `Routing & Timing`, `View Code`).
- **SQLite GCRA Pooling, Runtime Overrides & Failover:** Single-writer SQLite WAL ledger (`PRAGMA busy_timeout`, `BEGIN IMMEDIATE`) tracks persisted GCRA RPM/TPM pacing (`GCRA_PERIOD_SECONDS = 60.0`), `America/Los_Angeles` RPD windows, lease TTL reaping, 3-state circuit breakers (`CLOSED`, `HALF_OPEN`, `OPEN`), and runtime admin overrides (`PATCH /v1/slots/{id}`, `PUT /v1/limits`, `POST /v1/circuits/reset`) with automatic pre-headers failover on `429`, `5xx`, `401`, and `403`.
- **Scoped & Rate-Limited `mgw_` API Tokens (`/tokens`):** Admin endpoints (`GET /v1/tokens`, `POST /v1/tokens`, `DELETE /v1/tokens/{token_id}`), CLI (`tokens` with `--allowed-model`, `--allowed-provider`, `--rpm`, `--rpd`, `--budget-tokens`), and Web UI issue and revoke scoped `inference` or `admin` bearer tokens backed by SQLite `api_tokens` using per-token salts, SHA-256 digests (`mgw_short_` `15m`-`7d`; `mgw_live_` `30d`/`90d`/`1y`/`never`), per-token ACLs, RPM/RPD caps, and cumulative token budgets.
- **Security and Transport Constraints:** Pinned-IP DNS SSRF validation, request body caps, WHATWG-compliant incremental SSE parsing with keepalives, cancellation-shielded lease cleanup, strict CSP (`default-src 'self'`), zero `innerHTML`, automated secret scrubbing, and browser-tab-only `sessionStorage` storage for the connected gateway key.

## Brand Commitments

- **Perk Visual Direction:** The browser console strictly follows the Perk design system: electric lime (`#beff50`) as the sole chromatic accent on warm parchment paper (`#f5f5eb`), pure white surfaces (`#ffffff`), off-black ink (`#14140f`), deep charcoal dark islands (`#30302a`), and ash hairline borders (`#d2d2c8`).
- **Typography:** Self-hosted `Inter` (`weights 400 and 500` only) for UI prose and tables paired with self-hosted `Sono` for `.brand-name` and system UI monospace for model IDs, code snippets, and bearer token strings.
- **Flat Tactile Geometry:** Zero `box-shadow` declarations and zero CSS gradients; hierarchy relies on surface shifts, `1px` borders, `28px` / `18px` / `8px` / `9999px` radii, and dark-island contrast.
- **Editorial Discipline:** Zero U+2014 em-dashes and zero emojis across code, documentation, UI copy, and status badges.

## Evidence on Hand

- **Research & Specs:** [.minus/research/RES-002.md](.minus/research/RES-002.md), [README.md](README.md), [DESIGN.md](DESIGN.md), [gateway.yaml](gateway.yaml), [.env.example](.env.example).
- **Web Console Implementation:** [minusgateway/web/index.html](minusgateway/web/index.html), [minusgateway/web/styles.css](minusgateway/web/styles.css), [minusgateway/web/app.js](minusgateway/web/app.js), and self-hosted font files [minusgateway/web/fonts/sono-latin.woff2](minusgateway/web/fonts/sono-latin.woff2) and [minusgateway/web/fonts/sono-latin-ext.woff2](minusgateway/web/fonts/sono-latin-ext.woff2).
- **Core Backend Modules:** [minusgateway/app.py](minusgateway/app.py), [minusgateway/quota_ledger.py](minusgateway/quota_ledger.py), [minusgateway/security.py](minusgateway/security.py), [minusgateway/cli.py](minusgateway/cli.py).
- **Verification Assets:** [tests/test_web_ui.py](tests/test_web_ui.py) and Playwright browser smoke tests in [tests/smoke/test_webui_smoke.py](tests/smoke/test_webui_smoke.py).
- **Confirmed Absences:** No user-research interview transcripts or production case studies exist in the repository; inferred scenarios are explicitly marked `[Inferred]`.

## Product Principles

1. **Truthful Server Readiness Over Opaque Auth Walls:** Probe `/readyz` and `/health` on boot so operators always know whether the gateway is serving or offline before unlocking telemetry.
2. **Task-Focused Views Over Endless Vertical Scrolls:** Dedicate independent, viewport-budgeted routes to Overview, Catalog, Playground, Tokens, and Events without generic SaaS card-soup.
3. **Single-Node Operational Simplicity:** Keep quota pacing, circuit state, event streaming, and scoped token storage in one local SQLite WAL file and one Python process.
4. **Fail Safe on Secrets and Network Boundaries:** Never persist plaintext bearer tokens or expose `.env` values in UI/CLI/status responses, and enforce pinned-DNS SSRF checks and strict CSP.

## Accessibility & Inclusion

- **Implemented Web Console Standards:**
  - Text status prefixes alongside color changes (`WCAG SC 1.4.1`).
  - Surface-calibrated muted ink (`#595950` on `#f5f5eb` warm parchment and `#6e6e64` on `#ffffff` pure white).
  - Keyboard-first navigation: `.skip-link`, `/` search shortcut, `Ctrl+K` quick jump modal, ArrowUp/ArrowDown catalog selection, `Ctrl+Enter` playground execution, mobile thumb-arc bottom tab bar (`<= 820px`), `2px` `:focus-visible` outlines, and `aria-current="page"` SPA route focus management.
  - `@media (prefers-reduced-motion: reduce)` disables smooth scroll and UI transitions.
