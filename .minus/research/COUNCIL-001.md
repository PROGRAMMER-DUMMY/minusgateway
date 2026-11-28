# Council Verdict: Production-Grade Upgrade of minusgateway

## Where the Council Agrees
- Initialize version control (`git init`) and immutable acceptance contracts (`tests/golden/`) before parallel specialist execution.
- Replace 7-file hardcoded provider coupling with a Hybrid Two-Tier `ProviderRegistry` (data-only YAML `providers:` + closed compile-time `ProviderAdapter` allowlist, forbidding YAML `adapter_class` config-to-RCE gadgets).
- Surface incomplete providers (`CLOUDFLARE_API_KEY` missing `CLOUDFLARE_ACCOUNT_ID`, `AWS_BEARER_TOKEN_BEDROCK` ignored/disabled) as explicit degraded diagnostics in `status`, `/health`, and TUI instead of crashing startup or remaining silent.
- Fix lease conservation (`SafeStreamingResponse` + `anyio.CancelScope(shield=True)` plus non-streaming/pre-headers shielding), single-writer WAL SQLite (`autocommit=True` + `BEGIN IMMEDIATE` + persisted GCRA + PT-RPD + `tzdata`), SSRF IP-pinning (`trust_env=False`, `follow_redirects=False`, deep IPv6 unwrapping), secret/error scrubbing, isolated Langfuse v5 `TracerProvider`, secret-blind `.agents/skills/add-provider/`, and Hybrid `LIVE`/`OFFLINE_SQLITE` Textual TUI.

## Where the Council Clashes & Resolution
- **Loopback Auth Ergonomics vs Strict Virtual Keys:** Fail closed on non-loopback binds (`0.0.0.0`, LAN) without high-entropy keys; preserve existing `GATEWAY_API_KEY` compatibility on loopback (stored hashed in memory with HMAC-SHA256) so local LangChain scripts and `minusgateway tui` work without breakages.
- **`AccountSlot.masked_key` vs `key_fingerprint`:** Keep `masked_key` for CLI compatibility while adding `key_fingerprint` (`sha256[:8]`) for HTTP `/v1/quotas` and telemetry responses.
- **P0/P1 Scope Discipline:** Land durable substrate, `opencode`, `cloudflare` degraded guard, `add-provider` skill, and Textual TUI now; defer Redis multi-worker, Anthropic/Responses/Bedrock adapters, and prompt caching to Phase 2.

## Blind Spots Caught in Peer Review
1. Non-streaming & pre-headers `CancelledError` / invalid JSON in `router.py` (`post()`, `send()`, `aread()`, `resp.json()`) leaks `CandidateLease`s unless also shielded.
2. SSRF DNS checks must run inside `PinnedSSRFNetworkBackend` (bypassed when tests inject `MockTransport`), preserving `.mock` test domains.
3. `snapshot()` must aggregate `pooled_models` per unique `(provider, quota_group, model)` instead of double-counting shared groups, and `_seconds_until_pacific_midnight` must not truncate non-Gemini `Retry-After` headers like OpenCode's `76773`s.
4. `merge_env()` must allow explicit required env vars like `CLOUDFLARE_ACCOUNT_ID` from OS environment overrides without pulling unrelated OS provider keys; `max_failover_attempts` needs raising (`24`); `cli.py` must use `trust_env=False, follow_redirects=False`.

## Ask-Minus Tracer-Bullet Ticket DAG
- `T-001` (Serial Foundation): Git init, dependencies, `models.py`, `security.py`, `events.py`, `tests/golden/`.
- `T-002` (Wave 1, Distributed Systems Engineer): `providers/` registry + `openai_compat` adapter, `env_parser.py`, `config.py`, `gateway.yaml` (OpenCode active + Cloudflare `required_env_vars` degraded guard).
- `T-003` (Wave 1, Storage & Database Specialist): `quota_ledger.py` WAL + `BEGIN IMMEDIATE` + `ThreadPoolExecutor(1)` + GCRA + 3-state circuit breaker + modality-aware token estimator + `snapshot()` fix.
- `T-004` (Wave 1, Process Isolation SRE): `router.py` shielded streaming & non-streaming, WHATWG SSE parser, `catalog.py` per-provider refresh, `telemetry.py` isolated Langfuse + bounded queue.
- `T-005` (Wave 2, Frontend & UI/UX Specialist): `.agents/skills/add-provider/` + `cli.py` secret-blind `provider add`/`validate` + hardened probe/models.
- `T-006` (Wave 2, Distributed Systems Engineer): `app.py` (`/livez`, `/readyz`, `/metrics`, `/v1/events` SSE, `/v1/models/{model_id:path}`, `MaxBodySizeMiddleware`, `SIGTERM` drain) + `auth.py`.
- `T-007` (Wave 2, Frontend & UI/UX Specialist): `minusgateway/tui/*` Textual dashboard + `--plain`/`--json` + `Pilot` tests.
- `T-008` (Wave 3, TDD & Verification Lead): Full `pytest` + `tests/golden/` + `Pilot` + `validate_provider.py` + live check across Gemini, NVIDIA (`nvidia-0`, `nvidia-1`), OpenCode (`/models` + `429` handling), and Cloudflare degraded status.
