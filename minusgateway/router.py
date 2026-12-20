"""OpenAI-compatible request router with shielded streaming, WHATWG SSE parsing, and secret scrubbing."""

from __future__ import annotations

import asyncio
import datetime
import hashlib
import json
import time
from collections import OrderedDict
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable, Sequence
from typing import Any

import anyio
import httpx
from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse
from starlette.requests import ClientDisconnect

from minusgateway.catalog import ModelCatalog, filter_targets_for_acl
from minusgateway.compliance import (
    ComplianceHeaderError,
    CompliancePolicy,
    filter_targets_by_compliance,
    parse_compliance_header,
)
from minusgateway.dlp import redact_payload
from minusgateway.events import GatewayEventBus, GatewayMetrics
from minusgateway.guardrails import DeclarativeGuardrails
from minusgateway.models import GatewayConfig, ProviderSpec
from minusgateway.pricing import CostResult, PricingTable, enrich_usage_dict
from minusgateway.providers.adapters.cloudflare import (
    CloudflareAIAdapter,
    CloudflareToolCallStreamTranslator,
    extract_allowed_tool_names,
)
from minusgateway.providers.registry import ProviderRegistry
from minusgateway.quota_ledger import (
    DEFAULT_LEASE_TTL_SECONDS,
    CandidateLease,
    QuotaLedger,
    estimate_request_tokens,
    is_model_scoped_403,
    parse_retry_after,
)
from minusgateway.quota_ledger import is_per_account_model_404 as is_per_account_model_404
from minusgateway.response_cache import (
    ExactResponseCache,
    build_cache_key,
    should_use_cache,
)
from minusgateway.router_helpers import _HEAVY_PAYLOAD_CHARS_THRESHOLD as _HEAVY_PAYLOAD_CHARS_THRESHOLD
from minusgateway.router_helpers import _HEAVY_PAYLOAD_ITEMS_THRESHOLD as _HEAVY_PAYLOAD_ITEMS_THRESHOLD
from minusgateway.router_helpers import _MEDIA_BLOCK_KEYS as _MEDIA_BLOCK_KEYS
from minusgateway.router_helpers import _MEDIA_BLOCK_TYPES as _MEDIA_BLOCK_TYPES
from minusgateway.router_helpers import _STREAM_OPTIONS_ERROR_MARKERS as _STREAM_OPTIONS_ERROR_MARKERS
from minusgateway.router_helpers import RETRYABLE_STATUS_CODES as RETRYABLE_STATUS_CODES
from minusgateway.router_helpers import (
    STREAM_KEEPALIVE_INTERVAL_SECONDS,
    STREAM_LEASE_HEARTBEAT_INTERVAL_SECONDS,
    STREAM_OPTIONS_CACHE_MAXLEN,
    STREAM_OPTIONS_CACHE_TTL_SECONDS,
    _classify_retryable_failure,
    _collect_known_secrets,
    _is_heavy_token_estimation_payload,
    _is_stream_options_rejection,
    _request_id_from,
    _validate_inference_payload,
)
from minusgateway.router_helpers import _obj_is_heavy_for_estimation as _obj_is_heavy_for_estimation
from minusgateway.router_helpers import collect_known_secrets as collect_known_secrets
from minusgateway.routing_policy import RetryBudget, SessionLoopDetector, compute_affinity_key
from minusgateway.security import ClientPrincipal, scrub_secrets
from minusgateway.semantic_cache import SemanticResponseCache
from minusgateway.sse import _MEANINGFUL_DELTA_FIELDS as _MEANINGFUL_DELTA_FIELDS
from minusgateway.sse import _UNSET as _UNSET
from minusgateway.sse import MAX_CAPTURED_OUTPUT_CHARS as MAX_CAPTURED_OUTPUT_CHARS
from minusgateway.sse import MAX_SSE_LINE_BYTES as MAX_SSE_LINE_BYTES
from minusgateway.sse import (
    SafeStreamingResponse,
    SSEDoneSplitter,
    _extract_usage_details_ext,
    _extract_usage_tokens,
    _SSELineTooLongError,
    _SSEState,
)
from minusgateway.sse import _extract_usage_details as _extract_usage_details
from minusgateway.sse import _has_meaningful_delta as _has_meaningful_delta
from minusgateway.sse import _invoke_on_close as _invoke_on_close
from minusgateway.sse import _safe_nonneg_int as _safe_nonneg_int
from minusgateway.sse import _usage_containers as _usage_containers
from minusgateway.sse import invoke_on_close as invoke_on_close
from minusgateway.telemetry import TelemetryRecorder
from minusgateway.trace_context import TraceContext, extract_trace_context
from minusgateway.trace_replay import TraceReplayRecorder
from minusgateway.webhooks import BudgetWebhookDispatcher

_SEMANTIC_SAMPLING_KEYS: tuple[str, ...] = (
    "temperature",
    "top_p",
    "max_tokens",
    "max_completion_tokens",
    "seed",
    "response_format",
    "reasoning_effort",
    "stop",
)


def _sha256_canonical(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def _extract_semantic_cache_context(
    payload: dict[str, Any],
    *,
    principal: ClientPrincipal | None,
    request: Request | None,
) -> tuple[str, dict[str, str]]:
    """Extract query text and full ACL/context scope hashes for safe semantic caching."""
    messages = payload.get("messages")
    system_parts: list[str] = []
    query_text = ""
    if isinstance(messages, list):
        for msg in messages:
            if not isinstance(msg, dict):
                continue
            role = msg.get("role")
            content = msg.get("content")
            if role in ("system", "developer") and isinstance(content, str):
                system_parts.append(content)
            elif role == "user":
                if isinstance(content, str):
                    query_text = content
                else:
                    # Non-text/multimodal user turn: skip semantic caching.
                    query_text = ""
            elif role == "tool":
                # Tool-result turns depend on dynamic tool output; never semantically reuse.
                query_text = ""
    for top_key in ("system", "instructions", "systemInstruction"):
        val = payload.get(top_key)
        if isinstance(val, str) and val:
            system_parts.append(val)

    hdrs = request.headers if request is not None else None
    acl_parts: list[str] = []
    if principal is not None and principal.scopes:
        acl_parts.extend(sorted(str(s) for s in principal.scopes))
    if hdrs is not None:
        raw_acl = hdrs.get("x-minusgateway-acl-scope", "").strip()
        if raw_acl:
            acl_parts.append(raw_acl)
    acl_scope = _sha256_canonical(acl_parts) if acl_parts else ""
    raw_corpus = hdrs.get("x-minusgateway-corpus-hash", "").strip() if hdrs is not None else ""
    rag_corpus_hash = _sha256_canonical(raw_corpus) if raw_corpus else ""
    system_prompt_hash = _sha256_canonical(system_parts) if system_parts else ""
    tools_obj = {"tools": payload.get("tools"), "tool_choice": payload.get("tool_choice")}
    tools_hash = _sha256_canonical(tools_obj) if (payload.get("tools") or payload.get("tool_choice")) else ""
    sampling = {k: payload[k] for k in _SEMANTIC_SAMPLING_KEYS if k in payload}
    params_hash = _sha256_canonical(sampling) if sampling else ""
    embedding_model_id = (
        hdrs.get("x-minusgateway-embedding-model", "").strip() if hdrs is not None else ""
    ) or "default"
    return query_text.strip(), {
        "acl_scope": acl_scope,
        "rag_corpus_hash": rag_corpus_hash,
        "system_prompt_hash": system_prompt_hash,
        "tools_hash": tools_hash,
        "params_hash": params_hash,
        "embedding_model_id": embedding_model_id,
    }


class GatewayRouter:
    """Executes chat completion and embedding calls with shielded lease conservation and failover."""

    def __init__(
        self,
        *,
        config: GatewayConfig,
        catalog: ModelCatalog,
        ledger: QuotaLedger,
        http_client: httpx.AsyncClient,
        telemetry: TelemetryRecorder,
        registry: ProviderRegistry | None = None,
        event_bus: GatewayEventBus | None = None,
        metrics: GatewayMetrics | None = None,
        response_cache: ExactResponseCache | None = None,
        semantic_cache: SemanticResponseCache | None = None,
        semantic_embedder: Callable[[str], Awaitable[Sequence[float] | None]] | None = None,
        pricing_table: PricingTable | None = None,
        trace_replay: TraceReplayRecorder | None = None,
        guardrails: DeclarativeGuardrails | None = None,
        webhook_dispatcher: BudgetWebhookDispatcher | None = None,
    ) -> None:
        self._config = config
        self._catalog = catalog
        self._ledger = ledger
        self._client = http_client
        self._telemetry = telemetry
        if registry is not None:
            self._registry = registry
        elif config.providers:
            self._registry = ProviderRegistry(specs=config.providers)
        else:
            self._registry = ProviderRegistry.builtin()
        self._event_bus = event_bus
        self._metrics = metrics
        self._response_cache = response_cache
        self._semantic_cache = semantic_cache
        self._semantic_embedder = semantic_embedder
        self._pricing = (
            pricing_table
            if pricing_table is not None
            else PricingTable(config.model_pricing)
        )
        self._trace_replay = trace_replay
        self._guardrails = (
            guardrails
            if guardrails is not None
            else (DeclarativeGuardrails(config.guardrails_policy) if config.guardrails_policy is not None else None)
        )
        self._webhook_dispatcher = webhook_dispatcher
        self._known_secrets = _collect_known_secrets(config)
        self._stream_options_unsupported: OrderedDict[tuple[str, str], float] = OrderedDict()
        self._stream_keepalive_seconds = STREAM_KEEPALIVE_INTERVAL_SECONDS
        self._loop_detector = SessionLoopDetector(
            max_repeats=max(2, int(config.server.loop_guard_max_repeats)),
            window_seconds=max(1.0, float(config.server.loop_guard_window_seconds)),
        )
        self._retry_budget = RetryBudget(
            ratio=max(0.0, min(1.0, float(config.server.retry_budget_percent) / 100.0)),
            min_retry_concurrency=max(0, int(config.server.retry_budget_min_concurrency)),
        )

    def _parse_compliance_or_400(self, request: Request | None) -> CompliancePolicy:
        try:
            return parse_compliance_header(request.headers if request is not None else None)
        except ComplianceHeaderError as exc:
            raise HTTPException(
                status_code=400,
                detail={
                    "error": {
                        "message": str(exc),
                        "type": "invalid_request_error",
                        "code": "invalid_compliance_header",
                    }
                },
            ) from exc

    def _resolve_compliance_exclusions(
        self,
        *,
        policy: CompliancePolicy,
        targets: list[tuple[str, str]],
        feature: str | None = None,
    ) -> set[tuple[str, str]]:
        if not (
            policy.require_zdr
            or policy.require_hipaa
            or policy.require_no_training
            or policy.allowed_regions is not None
            or policy.deny_free_tier
        ):
            return set()
        target_pairs = [
            (acc.id, model)
            for prov, model in targets
            for acc in self._config.accounts
            if acc.provider == prov
        ]
        compliant_pairs = set(
            filter_targets_by_compliance(
                target_pairs,
                account_tags=self._config.account_compliance,
                policy=policy,
                feature=feature,
            )
        )
        if not compliant_pairs:
            raise HTTPException(
                status_code=403,
                detail={
                    "error": {
                        "message": "No configured account satisfies the requested compliance policy.",
                        "type": "permission_error",
                        "code": "compliance_no_eligible_account",
                    }
                },
            )
        return {pair for pair in target_pairs if pair not in compliant_pairs}

    async def _send_with_disconnect_watch(
        self,
        req: httpx.Request,
        request: Request | None,
    ) -> httpx.Response | None:
        if request is None:
            return await self._client.send(req, stream=True)
        send_task: asyncio.Task[httpx.Response] = asyncio.create_task(
            self._client.send(req, stream=True)
        )

        async def _watch_disconnect() -> bool:
            while not send_task.done():
                if await request.is_disconnected():
                    return True
                await asyncio.sleep(0.05)
            return False

        watch_task: asyncio.Task[bool] = asyncio.create_task(_watch_disconnect())
        try:
            done, _ = await asyncio.wait(
                {send_task, watch_task},
                return_when=asyncio.FIRST_COMPLETED,
            )
            if send_task in done:
                return send_task.result()
            send_task.cancel()
            try:
                late_resp = await send_task
            except BaseException:
                return None
            with anyio.CancelScope(shield=True):
                try:
                    await late_resp.aclose()
                except Exception:
                    pass
            return None
        finally:
            if not watch_task.done():
                watch_task.cancel()
                try:
                    await watch_task
                except BaseException:
                    pass

    def _pricing_input_rate_lookup(self, provider: str, model: str) -> float | None:
        spec = self._pricing.lookup(provider, model)
        if spec is None:
            return None
        if spec.source == "free":
            return 0.0
        return spec.input_per_1m

    def resolve_targets(self, requested_model: str) -> list[tuple[str, str]]:
        """Resolve a user-chosen model ID or virtual alias into [(provider, canonical_model_id), ...]."""
        return self._catalog.resolve(
            requested_model,
            self._config.accounts,
            providers=self._config.providers or None,
            aliases=self._config.model_aliases or None,
        )

    def _supports_stream_options_cached(self, provider: str, model: str) -> bool:
        key = (provider, model)
        expires_at = self._stream_options_unsupported.get(key)
        if expires_at is None:
            return True
        if time.monotonic() >= expires_at:
            self._stream_options_unsupported.pop(key, None)
            return True
        self._stream_options_unsupported.move_to_end(key)
        return False

    def _mark_stream_options_unsupported(self, provider: str, model: str) -> None:
        key = (provider, model)
        self._stream_options_unsupported[key] = time.monotonic() + STREAM_OPTIONS_CACHE_TTL_SECONDS
        self._stream_options_unsupported.move_to_end(key)
        while len(self._stream_options_unsupported) > STREAM_OPTIONS_CACHE_MAXLEN:
            self._stream_options_unsupported.popitem(last=False)

    def _spec_for_lease(self, lease: CandidateLease) -> ProviderSpec:
        spec = self._registry.get_spec(lease.account.provider)
        if spec is not None:
            return spec
        return ProviderSpec(slug=lease.account.provider, protocol=lease.account.protocol)

    def _is_known_model(self, model_id: str) -> bool:
        return model_id in self._config.model_limits or model_id in self._catalog._models

    def _response_headers(self, lease: CandidateLease, attempts: int) -> dict[str, str]:
        return {
            "x-gateway-provider": lease.account.provider,
            "x-gateway-model": lease.model,
            "x-gateway-account": lease.account.id,
            "x-gateway-attempts": str(attempts),
        }

    def _scrub(self, text: str) -> str:
        return scrub_secrets(text, known_secrets=self._known_secrets)

    def _sanitize_error_payload(self, raw_body: Any, fallback_text: str) -> dict[str, Any]:
        safe_fallback = self._scrub(fallback_text[:500]) or "Upstream request failed."
        if isinstance(raw_body, dict):
            err = raw_body.get("error")
            if isinstance(err, dict):
                clean_err: dict[str, Any] = {
                    "message": self._scrub(str(err.get("message") or safe_fallback)[:500]),
                    "type": (
                        self._scrub(str(err["type"])[:128])
                        if err.get("type") is not None
                        else "upstream_error"
                    ),
                }
                if err.get("code") is not None:
                    code_val = err["code"]
                    clean_err["code"] = (
                        self._scrub(code_val[:128]) if isinstance(code_val, str) else code_val
                    )
                if err.get("param") is not None:
                    clean_err["param"] = self._scrub(str(err["param"])[:128])
                return {"error": clean_err}
            if isinstance(err, str) and err:
                return {"error": {"message": self._scrub(err[:500]), "type": "upstream_error"}}
            if isinstance(raw_body.get("message"), str) and raw_body["message"]:
                return {"error": {"message": self._scrub(raw_body["message"][:500]), "type": "upstream_error"}}
        return {"error": {"message": safe_fallback, "type": "upstream_error"}}

    def _safe_error_json(self, resp: httpx.Response) -> dict[str, Any]:
        try:
            body = resp.json()
        except ValueError:
            body = None
        return self._sanitize_error_payload(body, resp.text)

    def _parse_error_bytes(self, raw: bytes, fallback: str) -> dict[str, Any]:
        try:
            body = json.loads(raw.decode("utf-8", errors="replace"))
        except json.JSONDecodeError:
            body = None
        return self._sanitize_error_payload(body, fallback)

    def _emit_failover(
        self,
        *,
        request_id: str,
        lease: CandidateLease,
        status_code: int,
        reason: str,
        attempt: int,
        stream: bool,
        cooldown_seconds: float | None = None,
    ) -> None:
        if self._metrics is not None:
            self._metrics.record_failover(provider=lease.account.provider, reason=reason)
        if self._event_bus is not None:
            self._event_bus.publish(
                "failover.triggered",
                request_id=request_id,
                provider=lease.account.provider,
                account_id=lease.account.id,
                quota_group=lease.account.quota_group,
                resolved_model=lease.model,
                status_code=status_code,
                attempts=attempt,
                stream=stream,
                cooldown_seconds=cooldown_seconds,
                reason=reason,
            )

    def _record_outcome(
        self,
        *,
        endpoint: str,
        telemetry_name: str,
        request_id: str,
        lease: CandidateLease | None,
        requested_model: str,
        input_payload: Any,
        output_payload: Any,
        prompt_tokens: int,
        completion_tokens: int,
        total_tokens: int,
        latency_ms: float,
        ttft_ms: float | None,
        ttft_wall: datetime.datetime | None,
        start_ns: int,
        end_ns: int,
        attempts: int,
        stream: bool,
        status_code: int,
        outcome: str,
        error: str | None,
        cost_usd: float | None = None,
        cost_source: str | None = None,
        cached_tokens: int | None = None,
        reasoning_tokens: int | None = None,
        cache_hit: bool | None = None,
        finish_reason: str | None = None,
        trace_context: TraceContext | None = None,
        span_events: list[tuple[str, dict[str, Any]]] | None = None,
        zdr_suppressed: bool = False,
        org_id: str = "",
    ) -> None:
        provider = lease.account.provider if lease is not None else ""
        resolved_model = lease.model if lease is not None else requested_model
        account_id = lease.account.id if lease is not None else ""
        quota_group = lease.account.quota_group if lease is not None else ""
        key_fp = lease.account.key_fingerprint if lease is not None else ""

        if self._metrics is not None and provider:
            self._metrics.record_request(
                endpoint=endpoint,
                provider=provider,
                model=resolved_model,
                known_model=self._is_known_model(resolved_model),
                stream=stream,
                outcome=outcome,
                duration_ms=latency_ms,
                ttft_ms=ttft_ms,
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
            )

        if self._event_bus is not None:
            event_type = "request.completed" if outcome == "success" else "request.failed"
            self._event_bus.publish(
                event_type,
                request_id=request_id,
                provider=provider,
                account_id=account_id,
                quota_group=quota_group,
                requested_model=requested_model,
                resolved_model=resolved_model,
                status_code=status_code,
                attempts=attempts,
                stream=stream,
                ttft_ms=round(ttft_ms, 2) if ttft_ms is not None else None,
                latency_ms=round(latency_ms, 2),
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                total_tokens=total_tokens,
                reason=self._scrub(error[:200]) if error else "",
            )

        if lease is not None:
            op_name = "embeddings" if endpoint == "embeddings" else ("rerank" if endpoint == "rerank" else ("images" if endpoint == "images.generations" else ("audio" if endpoint == "audio.transcriptions" else "chat")))
            self._telemetry.record_generation(
                name=telemetry_name,
                requested_model=requested_model,
                resolved_model=resolved_model,
                provider=provider,
                account_id=account_id,
                quota_group=quota_group,
                input_payload=(None if zdr_suppressed else input_payload),
                output_payload=(None if zdr_suppressed else output_payload),
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                total_tokens=total_tokens,
                latency_ms=latency_ms,
                ttft_ms=ttft_ms,
                attempts=attempts,
                stream=stream,
                error=error,
                start_ns=start_ns,
                end_ns=end_ns,
                ttft_wall=ttft_wall,
                request_id=request_id,
                key_fingerprint=key_fp,
                cost_usd=cost_usd,
                cost_source=cost_source,
                cached_tokens=cached_tokens,
                reasoning_tokens=reasoning_tokens,
                cache_hit=cache_hit,
                finish_reason=finish_reason,
                trace_context=trace_context,
                span_events=span_events,
                operation_name=op_name,
            )

        if self._trace_replay is not None and not zdr_suppressed:
            self._trace_replay.record_sample(
                request_id=request_id,
                endpoint=endpoint,
                model=resolved_model,
                provider=provider,
                request_payload=input_payload,
                response_payload=output_payload,
                outcome=outcome,
                status_code=status_code,
                latency_ms=latency_ms,
                cost_usd=float(cost_usd or 0.0),
                session_id=(trace_context.session_id if trace_context is not None else ""),
                run_id=(trace_context.run_id if trace_context is not None else ""),
                trace_id=(trace_context.trace_id if trace_context is not None else ""),
                org_id=org_id,
                zdr_suppressed=zdr_suppressed,
            )

    def _raise_exhausted(
        self,
        *,
        requested_model: str,
        targets: list[tuple[str, str]],
        last_status: int | None,
        last_error: str,
        last_lease: CandidateLease | None = None,
        attempts_made: int = 0,
    ) -> None:
        safe_model = self._scrub(requested_model)
        if not targets:
            raise HTTPException(
                status_code=400,
                detail={
                    "error": {
                        "message": f"Unknown model '{safe_model}' and no matching provider configured.",
                        "type": "invalid_request_error",
                        "code": "model_not_found",
                    }
                },
            )
        if last_status == 403 and is_model_scoped_403(last_error):
            status = 403
            error_code = "model_access_required"
        else:
            status = last_status if last_status in (400, 404, 429, 502) else 503
            error_code = "keys_exhausted"
        safe_error = self._scrub(last_error[:300]) or "all matching keys cooling down or exhausted"
        headers = self._response_headers(last_lease, attempts_made) if last_lease is not None else {}
        if status == 429 and "Retry-After" not in headers:
            headers["Retry-After"] = "5"
        raise HTTPException(
            status_code=status,
            detail={
                "error": {
                    "message": f"No eligible key capacity left for '{safe_model}'. Last upstream error: {safe_error}",
                    "type": "rate_limit_error" if status == 429 else "upstream_error",
                    "code": error_code,
                }
            },
            headers=headers or None,
        )

    async def _enforce_principal_access_and_limits(
        self,
        *,
        principal: ClientPrincipal | None,
        targets: list[tuple[str, str]],
        requested_model: str,
        estimated_tokens: int,
    ) -> tuple[list[tuple[str, str]], str | None, str | None]:
        if principal is None:
            return targets, None, None

        filtered_targets, denial_reason = filter_targets_for_acl(
            targets,
            allowed_models=principal.allowed_models,
            allowed_providers=principal.allowed_providers,
            registry=self._registry,
            known_specs=self._config.providers.keys(),
        )
        if denial_reason is not None:
            safe_model = self._scrub(requested_model)
            message = (
                f"API token is not allowed to use any matching provider for model '{safe_model}'."
                if denial_reason == "provider_not_allowed"
                else f"API token is not allowed to access model '{safe_model}'."
            )
            raise HTTPException(
                status_code=403,
                detail={
                    "error": {
                        "message": message,
                        "type": "permission_error",
                        "code": denial_reason,
                    }
                },
            )

        ok, limit_info = await self._ledger.check_and_reserve_client_token(
            principal=principal,
            estimated_tokens=estimated_tokens,
        )
        if not ok:
            info = limit_info or {}
            status = int(info.get("status") or 429)
            code = str(info.get("code") or "token_rate_limited")
            err_type = "authentication_error" if status == 401 else "rate_limit_error"
            headers = (
                {"Retry-After": str(info["retry_after"])}
                if info.get("retry_after") is not None
                else ({"Retry-After": "5"} if status == 429 else None)
            )
            raise HTTPException(
                status_code=status,
                detail={
                    "error": {
                        "message": str(info.get("message") or "API token rate limit or budget exceeded."),
                        "type": err_type,
                        "code": code,
                    }
                },
                headers=headers,
            )

        pt_date = limit_info.get("pt_date") if isinstance(limit_info, dict) else None
        reservation_id = limit_info.get("reservation_id") if isinstance(limit_info, dict) else None
        return filtered_targets, pt_date, reservation_id

    async def _record_principal_tokens(
        self,
        principal: ClientPrincipal | None,
        total_tokens: int,
        *,
        reservation_id: str | None = None,
        cost_usd: float = 0.0,
    ) -> None:
        if principal is None:
            return
        if total_tokens <= 0 and cost_usd <= 0.0 and not reservation_id:
            return
        await self._ledger.record_client_token_usage(
            token_id=principal.key_id,
            total_tokens=total_tokens,
            reservation_id=reservation_id,
            cost_usd=cost_usd,
        )
        if (
            self._webhook_dispatcher is not None
            and principal.key_id.startswith("tok_")
            and (principal.max_usd_budget is not None or principal.max_tokens_budget is not None)
        ):
            try:
                match = await self._ledger.get_api_token(principal.key_id)
                if match is not None and match.get("revoked_at") is None:
                    if match.get("max_usd_budget") is not None:
                        await self._webhook_dispatcher.check_and_notify(
                            principal.key_id,
                            used=float(match.get("cost_usd_used_total") or 0.0),
                            limit=float(match["max_usd_budget"]),
                            unit="usd",
                        )
                    elif match.get("max_tokens_budget") is not None:
                        await self._webhook_dispatcher.check_and_notify(
                            principal.key_id,
                            used=float(match.get("tokens_used_total") or 0.0),
                            limit=float(match["max_tokens_budget"]),
                            unit="tokens",
                        )
            except Exception:
                pass

    async def _release_principal_reservation(
        self,
        principal: ClientPrincipal | None,
        *,
        pt_date: str | None,
        reservation_id: str | None,
        rollback_request_count: bool,
    ) -> None:
        if principal is None:
            return
        if not rollback_request_count and not reservation_id:
            return
        await self._ledger.rollback_client_token_reservation(
            token_id=principal.key_id,
            pt_date=pt_date,
            reservation_id=reservation_id,
            rollback_request_count=rollback_request_count,
        )

    async def handle_chat_completions(
        self,
        payload: dict[str, Any],
        request: Request | None = None,
        *,
        principal: ClientPrincipal | None = None,
    ) -> JSONResponse | SafeStreamingResponse:
        """Route a chat completion request across eligible keys of the resolved provider."""
        requested_model = _validate_inference_payload(payload, require_model=True)

        await self._catalog.ensure_fresh(self._config.accounts, self._client)
        targets = self.resolve_targets(requested_model)
        if not targets:
            self._raise_exhausted(
                requested_model=requested_model,
                targets=[],
                last_status=400,
                last_error="No provider configured",
            )

        is_stream = bool(payload.get("stream", False))
        trace_ctx = extract_trace_context(request.headers if request is not None else None)
        span_events: list[tuple[str, dict[str, Any]]] = []
        if self._config.server.dlp_enabled or bool(principal and principal.dlp_enabled):
            payload, dlp_counts = redact_payload(payload, known_secrets=self._known_secrets)
            total_redactions = sum(dlp_counts.values()) if isinstance(dlp_counts, dict) else 0
            if total_redactions > 0:
                span_events.append(("dlp.redact", {"redaction_count": total_redactions}))

        if self._guardrails is not None:
            violations = self._guardrails.check_request(payload)
            if violations:
                first = violations[0]
                raise HTTPException(
                    status_code=400,
                    detail={
                        "error": {
                            "message": f"Guardrail violation ({first.rule}): {first.detail}",
                            "type": "invalid_request_error",
                            "code": "guardrail_violation",
                        }
                    },
                )

        if self._config.server.loop_guard_enabled and trace_ctx.session_id:
            turn_fp = self._loop_detector.compute_turn_fingerprint(payload)
            is_loop, repeats = self._loop_detector.check_and_record(
                trace_ctx.session_id,
                turn_fp,
                tenant_id=(principal.org_id if principal is not None else ""),
            )
            if is_loop:
                raise HTTPException(
                    status_code=429,
                    detail={
                        "error": {
                            "message": f"Repeated identical turn detected ({repeats}x in session window).",
                            "type": "rate_limit_error",
                            "code": "agent_loop_detected",
                        }
                    },
                    headers={"Retry-After": "5"},
                )

        compliance_policy: CompliancePolicy = self._parse_compliance_or_400(request)
        zdr_suppressed = bool(compliance_policy.require_zdr or compliance_policy.require_hipaa)
        if zdr_suppressed and payload.get("store") is True:
            raise HTTPException(
                status_code=400,
                detail={
                    "error": {
                        "message": "Upstream storage (store=true) is forbidden under ZDR/HIPAA compliance policy.",
                        "type": "invalid_request_error",
                        "code": "zdr_store_forbidden",
                    }
                },
            )
        excluded: set[tuple[str, str]] = self._resolve_compliance_exclusions(
            policy=compliance_policy,
            targets=targets,
        )

        affinity_key = (
            compute_affinity_key(
                payload,
                session_id=trace_ctx.session_id or None,
                tenant_id=(principal.org_id if principal is not None else ""),
            )
            if self._config.server.affinity_routing_enabled
            else None
        )

        if _is_heavy_token_estimation_payload(payload):
            est_tokens = await asyncio.to_thread(estimate_request_tokens, payload)
            prompt_tokens_est = (
                await asyncio.to_thread(estimate_request_tokens, payload, include_output=False)
                if is_stream
                else 0
            )
        else:
            est_tokens = estimate_request_tokens(payload)
            prompt_tokens_est = estimate_request_tokens(payload, include_output=False) if is_stream else 0
        targets, reserved_pt_date, reservation_id = await self._enforce_principal_access_and_limits(
            principal=principal,
            targets=targets,
            requested_model=requested_model,
            estimated_tokens=est_tokens,
        )

        compliance_key = (
            f"zdr={int(compliance_policy.require_zdr)}:"
            f"hipaa={int(compliance_policy.require_hipaa)}:"
            f"nt={int(compliance_policy.require_no_training)}:"
            f"nf={int(compliance_policy.deny_free_tier)}:"
            f"r={','.join(compliance_policy.allowed_regions or ())}"
        )
        cache_header = request.headers.get("x-minusgateway-cache") if request is not None else None
        cache_key: str | None = None
        if (
            not is_stream
            and not zdr_suppressed
            and self._response_cache is not None
            and should_use_cache(
                payload,
                cache_header=cache_header,
                enabled=self._config.server.response_cache_enabled,
            )
        ):
            cache_key = build_cache_key(
                targets[0][1],
                payload,
                namespace=(principal.key_id if principal is not None else ""),
                tenant_id=(principal.org_id if principal is not None else ""),
                compliance_key=compliance_key,
            )
            cached = self._response_cache.get(cache_key)
            if cached is not None:
                cached_body, cached_status = cached
                await self._release_principal_reservation(
                    principal,
                    pt_date=reserved_pt_date,
                    reservation_id=reservation_id,
                    rollback_request_count=False,
                )
                span_events.append(("cache.lookup", {"hit": True}))
                return JSONResponse(
                    content=cached_body,
                    status_code=cached_status,
                    headers={"x-gateway-cache": "HIT"},
                )
            span_events.append(("cache.lookup", {"hit": False}))

        sem_ctx: dict[str, str] | None = None
        sem_query = ""
        sem_embedding: Sequence[float] | None = None
        sem_namespace = (
            f"{principal.org_id}:{principal.key_id}"
            if (principal is not None and principal.org_id)
            else (principal.key_id if principal is not None else "anonymous")
        )
        if (
            not is_stream
            and not zdr_suppressed
            and self._semantic_cache is not None
            and self._semantic_embedder is not None
            and should_use_cache(
                payload,
                cache_header=cache_header,
                enabled=self._config.server.semantic_cache_enabled,
            )
        ):
            sem_query, sem_ctx = _extract_semantic_cache_context(
                payload,
                principal=principal,
                request=request,
            )
            if sem_query and len(sem_query) >= self._config.server.semantic_cache_min_query_chars:
                try:
                    sem_embedding = await self._semantic_embedder(sem_query)
                except Exception:
                    sem_embedding = None
                if sem_embedding is not None:
                    sem_hit = self._semantic_cache.lookup(
                        namespace=sem_namespace,
                        model=targets[0][1],
                        embedding=sem_embedding,
                        acl_scope=f"{compliance_key}|{sem_ctx['acl_scope']}",
                        rag_corpus_hash=sem_ctx["rag_corpus_hash"],
                        system_prompt_hash=sem_ctx["system_prompt_hash"],
                        tools_hash=sem_ctx["tools_hash"],
                        params_hash=sem_ctx["params_hash"],
                        embedding_model_id=sem_ctx["embedding_model_id"],
                        require_zdr=zdr_suppressed,
                    )
                    if sem_hit is not None:
                        sem_body, sem_status, sem_score = sem_hit
                        await self._release_principal_reservation(
                            principal,
                            pt_date=reserved_pt_date,
                            reservation_id=reservation_id,
                            rollback_request_count=False,
                        )
                        span_events.append(("semantic_cache.lookup", {"hit": True, "score": round(sem_score, 4)}))
                        return JSONResponse(
                            content=sem_body,
                            status_code=sem_status,
                            headers={
                                "x-gateway-cache": "SEMANTIC-HIT",
                                "x-gateway-cache-similarity": f"{sem_score:.4f}",
                                "x-gateway-billing-source": "gateway_semantic_cache",
                            },
                        )
                    span_events.append(("semantic_cache.lookup", {"hit": False}))

        request_id = _request_id_from(request)
        max_attempts = max(1, self._config.server.max_failover_attempts)
        last_status: int | None = None
        last_error = ""
        last_lease: CandidateLease | None = None
        attempts_made = 0
        t_start = time.perf_counter()
        start_ns = time.time_ns()
        reservation_settled = False
        handed_off_stream = False

        try:
            for attempt in range(1, max_attempts + 1):
                lease = await self._ledger.acquire_next_lease(
                    targets=targets,
                    config=self._config,
                    estimated_tokens=est_tokens,
                    excluded_pairs=excluded,
                    routing_strategy=self._config.server.routing_strategy,
                    affinity_key=affinity_key,
                    max_ttft_ms=self._config.server.max_ttft_ms,
                    cost_lookup=self._pricing_input_rate_lookup,
                )
                if lease is None:
                    break

                attempts_made = attempt
                last_lease = lease
                excluded.add((lease.account.id, lease.model))
                if not is_stream:
                    result, last_status, last_error = await self._execute_non_streaming_chat(
                        payload=payload,
                        lease=lease,
                        requested_model=requested_model,
                        request_id=request_id,
                        attempt=attempt,
                        t_start=t_start,
                        start_ns=start_ns,
                        principal=principal,
                        reservation_id=reservation_id,
                        trace_context=trace_ctx,
                        span_events=span_events,
                        zdr_suppressed=zdr_suppressed,
                    )
                    if result is not None:
                        if cache_key is not None and self._response_cache is not None:
                            if result.status_code == 200:
                                try:
                                    body_obj = json.loads(bytes(result.body).decode("utf-8"))
                                    if isinstance(body_obj, dict):
                                        self._response_cache.set(cache_key, body_obj, status_code=200)
                                except (ValueError, UnicodeDecodeError):
                                    pass
                            result.headers["x-gateway-cache"] = "MISS"
                        if (
                            sem_embedding is not None
                            and sem_ctx is not None
                            and self._semantic_cache is not None
                            and result.status_code == 200
                            and not zdr_suppressed
                        ):
                            try:
                                body_obj = json.loads(bytes(result.body).decode("utf-8"))
                                if isinstance(body_obj, dict):
                                    self._semantic_cache.store(
                                        namespace=sem_namespace,
                                        model=targets[0][1],
                                        embedding=sem_embedding,
                                        response=body_obj,
                                        status_code=200,
                                        acl_scope=f"{compliance_key}|{sem_ctx['acl_scope']}",
                                        rag_corpus_hash=sem_ctx["rag_corpus_hash"],
                                        system_prompt_hash=sem_ctx["system_prompt_hash"],
                                        tools_hash=sem_ctx["tools_hash"],
                                        params_hash=sem_ctx["params_hash"],
                                        embedding_model_id=sem_ctx["embedding_model_id"],
                                        require_zdr=zdr_suppressed,
                                        query_text=sem_query,
                                    )
                            except (ValueError, UnicodeDecodeError):
                                pass
                        reservation_settled = True
                        return result
                    continue

                stream_result, last_status, last_error = await self._execute_streaming_chat_handshake(
                    payload=payload,
                    request=request,
                    lease=lease,
                    requested_model=requested_model,
                    request_id=request_id,
                    attempt=attempt,
                    t_start=t_start,
                    start_ns=start_ns,
                    principal=principal,
                    reservation_id=reservation_id,
                    prompt_tokens_est=prompt_tokens_est,
                    trace_context=trace_ctx,
                    span_events=span_events,
                    zdr_suppressed=zdr_suppressed,
                )
                if stream_result is not None:
                    handed_off_stream = isinstance(stream_result, SafeStreamingResponse)
                    reservation_settled = True
                    return stream_result

            await self._release_principal_reservation(
                principal,
                pt_date=reserved_pt_date,
                reservation_id=reservation_id,
                rollback_request_count=(attempts_made == 0),
            )
            reservation_settled = True
        except BaseException:
            if not handed_off_stream and not reservation_settled:
                with anyio.CancelScope(shield=True):
                    await self._release_principal_reservation(
                        principal,
                        pt_date=reserved_pt_date,
                        reservation_id=reservation_id,
                        rollback_request_count=(attempts_made == 0),
                    )
                    reservation_settled = True
            raise

        dt_ms = (time.perf_counter() - t_start) * 1000.0
        self._record_outcome(
            endpoint="chat.completions",
            telemetry_name="chat.completions",
            request_id=request_id,
            lease=last_lease,
            requested_model=requested_model,
            input_payload=payload.get("messages"),
            output_payload=None,
            prompt_tokens=0,
            completion_tokens=0,
            total_tokens=0,
            latency_ms=dt_ms,
            ttft_ms=None,
            ttft_wall=None,
            start_ns=start_ns,
            end_ns=start_ns + max(0, int(round(dt_ms * 1_000_000.0))),
            attempts=attempts_made,
            stream=is_stream,
            status_code=last_status or 503,
            outcome="error",
            error=last_error or "keys_exhausted",
        )
        self._raise_exhausted(
            requested_model=requested_model,
            targets=targets,
            last_status=last_status,
            last_error=last_error,
            last_lease=last_lease,
            attempts_made=attempts_made,
        )
        raise AssertionError("unreachable")

    async def _execute_non_streaming_attempt(
        self,
        *,
        endpoint: str,
        telemetry_name: str,
        upstream_req: Any,
        lease: CandidateLease,
        requested_model: str,
        request_id: str,
        attempt: int,
        t_start: float,
        start_ns: int,
        input_payload: Any,
        output_extractor: Callable[[dict[str, Any]], Any],
        track_completion_tokens: bool,
        principal: ClientPrincipal | None = None,
        reservation_id: str | None = None,
        response_normalizer: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
        trace_context: TraceContext | None = None,
        span_events: list[tuple[str, dict[str, Any]]] | None = None,
        zdr_suppressed: bool = False,
    ) -> tuple[JSONResponse | None, int | None, str]:
        lease_settled = False
        try:
            try:
                resp = await self._client.post(
                    upstream_req.url,
                    headers=upstream_req.headers,
                    json=upstream_req.json_body,
                )
            except httpx.PoolTimeout as exc:
                safe_err = self._scrub(f"Local HTTP pool saturated: {exc}")
                with anyio.CancelScope(shield=True):
                    await self._ledger.release_without_commit(lease)
                    lease_settled = True
                return None, 503, safe_err
            except httpx.HTTPError as exc:
                safe_err = self._scrub(str(exc))
                with anyio.CancelScope(shield=True):
                    cooldown = await self._ledger.mark_failure(lease, status_code=0, error_text=safe_err)
                    lease_settled = True
                self._emit_failover(
                    request_id=request_id,
                    lease=lease,
                    status_code=0,
                    reason="http_error",
                    attempt=attempt,
                    stream=False,
                    cooldown_seconds=cooldown,
                )
                return None, 503, safe_err

            if resp.status_code == 200:
                try:
                    data = resp.json()
                    if not isinstance(data, dict):
                        raise ValueError("Upstream JSON response must be an object")
                except (ValueError, TypeError) as exc:
                    safe_err = self._scrub(f"Invalid upstream JSON: {exc}")
                    with anyio.CancelScope(shield=True):
                        cooldown = await self._ledger.mark_failure(lease, status_code=502, error_text=safe_err)
                        lease_settled = True
                    self._emit_failover(
                        request_id=request_id,
                        lease=lease,
                        status_code=502,
                        reason="invalid_json",
                        attempt=attempt,
                        stream=False,
                        cooldown_seconds=cooldown,
                    )
                    return None, 502, safe_err

                prompt_tok, comp_tok, total_tok = _extract_usage_tokens(data)
                cached_tok, create_5m_tok, create_1h_tok, reasoning_tok, reasoning_sep = (
                    _extract_usage_details_ext(data)
                )
                if response_normalizer is not None:
                    data = response_normalizer(data)
                if not track_completion_tokens:
                    comp_tok = 0
                cost_res: CostResult = self._pricing.compute_cost(
                    lease.account.provider,
                    lease.model,
                    prompt_tokens=prompt_tok,
                    completion_tokens=comp_tok,
                    cached_tokens=cached_tok,
                    cache_creation_tokens=create_5m_tok,
                    cache_creation_1h_tokens=create_1h_tok,
                    reasoning_tokens=reasoning_tok,
                    reasoning_separate=reasoning_sep,
                )
                cost_usd = cost_res.cost_usd
                if endpoint == "chat.completions":
                    data = enrich_usage_dict(
                        data,
                        prompt_tokens=prompt_tok,
                        completion_tokens=comp_tok,
                        cached_tokens=cached_tok,
                        cache_creation_tokens=create_5m_tok + create_1h_tok,
                        reasoning_tokens=reasoning_tok,
                        reasoning_separate=reasoning_sep,
                        cost_result=cost_res,
                    )
                if self._config.server.dlp_enabled or bool(principal and principal.dlp_enabled):
                    data, _ = redact_payload(data, known_secrets=self._known_secrets)
                req_events = list(span_events) if span_events else []
                req_events.append(
                    (
                        "cost.computed",
                        {"cost_usd": cost_usd, "cost_source": cost_res.cost_source},
                    )
                )
                finish_reason_val: str | None = None
                choices_val = data.get("choices")
                if isinstance(choices_val, list) and choices_val and isinstance(choices_val[0], dict):
                    raw_fr = choices_val[0].get("finish_reason")
                    if isinstance(raw_fr, str) and raw_fr:
                        finish_reason_val = raw_fr
                dt_ms = (time.perf_counter() - t_start) * 1000.0
                with anyio.CancelScope(shield=True):
                    await self._ledger.commit_success(
                        lease,
                        actual_tokens=total_tok or None,
                        latency_ms=dt_ms,
                        cost_usd=cost_usd,
                    )
                    await self._record_principal_tokens(
                        principal,
                        total_tok,
                        reservation_id=reservation_id,
                        cost_usd=cost_usd,
                    )
                    lease_settled = True
                self._record_outcome(
                    endpoint=endpoint,
                    telemetry_name=telemetry_name,
                    request_id=request_id,
                    lease=lease,
                    requested_model=requested_model,
                    input_payload=input_payload,
                    output_payload=output_extractor(data),
                    prompt_tokens=prompt_tok,
                    completion_tokens=comp_tok,
                    total_tokens=total_tok,
                    latency_ms=dt_ms,
                    ttft_ms=None,
                    ttft_wall=None,
                    start_ns=start_ns,
                    end_ns=start_ns + max(0, int(round(dt_ms * 1_000_000.0))),
                    attempts=attempt,
                    stream=False,
                    status_code=200,
                    outcome="success",
                    error=None,
                    cost_usd=cost_usd,
                    cost_source=cost_res.cost_source,
                    cached_tokens=cached_tok,
                    reasoning_tokens=reasoning_tok,
                    finish_reason=finish_reason_val,
                    trace_context=trace_context,
                    span_events=req_events,
                    zdr_suppressed=zdr_suppressed,
                    org_id=(principal.org_id if principal is not None else ""),
                )
                return (
                    JSONResponse(
                        content=data,
                        status_code=200,
                        headers=self._response_headers(lease, attempt),
                    ),
                    200,
                    "",
                )

            if 300 <= resp.status_code < 400:
                redirect_err = f"Unexpected upstream redirect HTTP {resp.status_code}"
                with anyio.CancelScope(shield=True):
                    cooldown = await self._ledger.mark_failure(lease, status_code=502, error_text=redirect_err)
                    lease_settled = True
                self._emit_failover(
                    request_id=request_id,
                    lease=lease,
                    status_code=502,
                    reason="upstream_redirect",
                    attempt=attempt,
                    stream=False,
                    cooldown_seconds=cooldown,
                )
                return None, 502, redirect_err

            safe_err = self._scrub(resp.text[:500])
            should_retry, is_acct_wide, fail_reason = _classify_retryable_failure(resp.status_code, safe_err)
            if should_retry:
                retry_after = parse_retry_after(resp.headers.get("retry-after"))
                with anyio.CancelScope(shield=True):
                    cooldown = await self._ledger.mark_failure(
                        lease,
                        status_code=resp.status_code,
                        error_text=safe_err,
                        retry_after_seconds=retry_after,
                        account_wide=is_acct_wide,
                    )
                    lease_settled = True
                self._emit_failover(
                    request_id=request_id,
                    lease=lease,
                    status_code=resp.status_code,
                    reason=fail_reason,
                    attempt=attempt,
                    stream=False,
                    cooldown_seconds=cooldown,
                )
                return None, resp.status_code, safe_err

            with anyio.CancelScope(shield=True):
                await self._ledger.release_without_commit(lease)
                await self._record_principal_tokens(
                    principal,
                    0,
                    reservation_id=reservation_id,
                )
                lease_settled = True
            dt_ms = (time.perf_counter() - t_start) * 1000.0
            self._record_outcome(
                endpoint=endpoint,
                telemetry_name=telemetry_name,
                request_id=request_id,
                lease=lease,
                requested_model=requested_model,
                input_payload=input_payload,
                output_payload=None,
                prompt_tokens=0,
                completion_tokens=0,
                total_tokens=0,
                latency_ms=dt_ms,
                ttft_ms=None,
                ttft_wall=None,
                start_ns=start_ns,
                end_ns=start_ns + max(0, int(round(dt_ms * 1_000_000.0))),
                attempts=attempt,
                stream=False,
                status_code=resp.status_code,
                outcome="error",
                error=safe_err,
            )
            return (
                JSONResponse(
                    content=self._safe_error_json(resp),
                    status_code=resp.status_code,
                    headers=self._response_headers(lease, attempt),
                ),
                resp.status_code,
                safe_err,
            )
        except BaseException:
            if not lease_settled:
                with anyio.CancelScope(shield=True):
                    await self._ledger.release_without_commit(lease)
                    lease_settled = True
            raise

    async def _execute_non_streaming_chat(
        self,
        *,
        payload: dict[str, Any],
        lease: CandidateLease,
        requested_model: str,
        request_id: str,
        attempt: int,
        t_start: float,
        start_ns: int,
        principal: ClientPrincipal | None = None,
        reservation_id: str | None = None,
        trace_context: TraceContext | None = None,
        span_events: list[tuple[str, dict[str, Any]]] | None = None,
        zdr_suppressed: bool = False,
    ) -> tuple[JSONResponse | None, int | None, str]:
        try:
            adapter = self._registry.get_adapter(lease.account.protocol)
            spec = self._spec_for_lease(lease)
            upstream_req = adapter.build_chat_request(
                payload,
                lease.account,
                spec,
                lease.model,
                include_stream_usage=False,
            )
        except BaseException:
            with anyio.CancelScope(shield=True):
                await self._ledger.release_without_commit(lease)
            raise
        allowed_tools = extract_allowed_tool_names(payload.get("tools"))
        response_normalizer: Callable[[dict[str, Any]], dict[str, Any]] | None = None
        if isinstance(adapter, CloudflareAIAdapter) and allowed_tools:
            def response_normalizer(data: dict[str, Any]) -> dict[str, Any]:
                return adapter.normalize_chat_response(data, allowed_tools)
        return await self._execute_non_streaming_attempt(
            endpoint="chat.completions",
            telemetry_name="chat.completions",
            upstream_req=upstream_req,
            lease=lease,
            requested_model=requested_model,
            request_id=request_id,
            attempt=attempt,
            t_start=t_start,
            start_ns=start_ns,
            input_payload=payload.get("messages"),
            output_extractor=lambda data: data.get("choices"),
            track_completion_tokens=True,
            principal=principal,
            reservation_id=reservation_id,
            response_normalizer=response_normalizer,
            trace_context=trace_context,
            span_events=span_events,
            zdr_suppressed=zdr_suppressed,
        )

    async def _execute_streaming_chat_handshake(
        self,
        *,
        payload: dict[str, Any],
        request: Request | None,
        lease: CandidateLease,
        requested_model: str,
        request_id: str,
        attempt: int,
        t_start: float,
        start_ns: int,
        principal: ClientPrincipal | None = None,
        reservation_id: str | None = None,
        prompt_tokens_est: int = 0,
        trace_context: TraceContext | None = None,
        span_events: list[tuple[str, dict[str, Any]]] | None = None,
        zdr_suppressed: bool = False,
    ) -> tuple[SafeStreamingResponse | JSONResponse | None, int | None, str]:
        adapter = self._registry.get_adapter(lease.account.protocol)
        spec = self._spec_for_lease(lease)
        include_stream_usage = self._supports_stream_options_cached(lease.account.provider, lease.model)
        lease_settled = False
        lease_handed_off = False
        upstream_resp: httpx.Response | None = None

        try:
            while True:
                upstream_req = adapter.build_chat_request(
                    payload,
                    lease.account,
                    spec,
                    lease.model,
                    include_stream_usage=include_stream_usage,
                )
                req = self._client.build_request(
                    upstream_req.method,
                    upstream_req.url,
                    headers=upstream_req.headers,
                    json=upstream_req.json_body,
                )
                try:
                    upstream_resp = await self._send_with_disconnect_watch(req, request)
                except httpx.PoolTimeout as exc:
                    safe_err = self._scrub(f"Local HTTP pool saturated: {exc}")
                    with anyio.CancelScope(shield=True):
                        await self._ledger.release_without_commit(lease)
                        lease_settled = True
                    return None, 503, safe_err
                except httpx.HTTPError as exc:
                    safe_err = self._scrub(str(exc))
                    with anyio.CancelScope(shield=True):
                        cooldown = await self._ledger.mark_failure(lease, status_code=0, error_text=safe_err)
                        lease_settled = True
                    self._emit_failover(
                        request_id=request_id,
                        lease=lease,
                        status_code=0,
                        reason="http_error",
                        attempt=attempt,
                        stream=True,
                        cooldown_seconds=cooldown,
                    )
                    return None, 503, safe_err

                if upstream_resp is None:
                    with anyio.CancelScope(shield=True):
                        await self._ledger.release_without_commit(lease)
                        await self._record_principal_tokens(
                            principal,
                            0,
                            reservation_id=reservation_id,
                        )
                        lease_settled = True
                    dt_ms = (time.perf_counter() - t_start) * 1000.0
                    self._record_outcome(
                        endpoint="chat.completions",
                        telemetry_name="chat.completions.stream",
                        request_id=request_id,
                        lease=lease,
                        requested_model=requested_model,
                        input_payload=payload.get("messages"),
                        output_payload=None,
                        prompt_tokens=0,
                        completion_tokens=0,
                        total_tokens=0,
                        latency_ms=dt_ms,
                        ttft_ms=None,
                        ttft_wall=None,
                        start_ns=start_ns,
                        end_ns=start_ns + max(0, int(round(dt_ms * 1_000_000.0))),
                        attempts=attempt,
                        stream=True,
                        status_code=499,
                        outcome="client_disconnect",
                        error="client_disconnected",
                        finish_reason="client_disconnected",
                        trace_context=trace_context,
                        span_events=span_events,
                        zdr_suppressed=zdr_suppressed,
                        org_id=(principal.org_id if principal is not None else ""),
                    )
                    return (
                        JSONResponse(
                            content={
                                "error": {
                                    "message": "Client disconnected before stream start.",
                                    "type": "client_disconnect",
                                    "code": "client_disconnect",
                                }
                            },
                            status_code=499,
                        ),
                        499,
                        "client_disconnected",
                    )

                if upstream_resp.status_code == 200:
                    if request is not None and await request.is_disconnected():
                        with anyio.CancelScope(shield=True):
                            try:
                                await upstream_resp.aclose()
                            except Exception:
                                pass
                            await self._ledger.release_without_commit(lease)
                            await self._record_principal_tokens(
                                principal,
                                0,
                                reservation_id=reservation_id,
                            )
                            lease_settled = True
                        dt_ms = (time.perf_counter() - t_start) * 1000.0
                        self._record_outcome(
                            endpoint="chat.completions",
                            telemetry_name="chat.completions.stream",
                            request_id=request_id,
                            lease=lease,
                            requested_model=requested_model,
                            input_payload=payload.get("messages"),
                            output_payload=None,
                            prompt_tokens=0,
                            completion_tokens=0,
                            total_tokens=0,
                            latency_ms=dt_ms,
                            ttft_ms=None,
                            ttft_wall=None,
                            start_ns=start_ns,
                            end_ns=start_ns + max(0, int(round(dt_ms * 1_000_000.0))),
                            attempts=attempt,
                            stream=True,
                            status_code=499,
                            outcome="client_disconnect",
                            error="client_disconnected",
                            finish_reason="client_disconnected",
                            trace_context=trace_context,
                            span_events=span_events,
                            zdr_suppressed=zdr_suppressed,
                            org_id=(principal.org_id if principal is not None else ""),
                        )
                        return (
                            JSONResponse(
                                content={
                                    "error": {
                                        "message": "Client disconnected before stream start.",
                                        "type": "client_disconnect",
                                        "code": "client_disconnect",
                                    }
                                },
                                status_code=499,
                            ),
                            499,
                            "client_disconnected",
                        )

                    response = self._build_streaming_response(
                        upstream_resp=upstream_resp,
                        lease=lease,
                        requested_model=requested_model,
                        request_id=request_id,
                        input_messages=payload.get("messages"),
                        t_start=t_start,
                        start_ns=start_ns,
                        attempts=attempt,
                        request=request,
                        principal=principal,
                        reservation_id=reservation_id,
                        prompt_tokens_est=prompt_tokens_est,
                        allowed_tools=(
                            extract_allowed_tool_names(payload.get("tools"))
                            if isinstance(adapter, CloudflareAIAdapter)
                            else frozenset()
                        ),
                        trace_context=trace_context,
                        span_events=span_events,
                        zdr_suppressed=zdr_suppressed,
                    )
                    lease_handed_off = True
                    return response, 200, ""

                err_status = upstream_resp.status_code
                err_headers = upstream_resp.headers
                try:
                    err_bytes = await upstream_resp.aread()
                finally:
                    with anyio.CancelScope(shield=True):
                        await upstream_resp.aclose()
                        upstream_resp = None

                safe_err = self._scrub(err_bytes.decode("utf-8", errors="replace")[:500])

                if 300 <= err_status < 400:
                    redirect_err = f"Unexpected upstream redirect HTTP {err_status}"
                    with anyio.CancelScope(shield=True):
                        cooldown = await self._ledger.mark_failure(lease, status_code=502, error_text=redirect_err)
                        lease_settled = True
                    self._emit_failover(
                        request_id=request_id,
                        lease=lease,
                        status_code=502,
                        reason="upstream_redirect",
                        attempt=attempt,
                        stream=True,
                        cooldown_seconds=cooldown,
                    )
                    return None, 502, redirect_err

                if include_stream_usage and _is_stream_options_rejection(err_status, safe_err):
                    self._mark_stream_options_unsupported(lease.account.provider, lease.model)
                    include_stream_usage = False
                    continue

                should_retry, is_acct_wide, fail_reason = _classify_retryable_failure(err_status, safe_err)
                if should_retry:
                    retry_after = parse_retry_after(err_headers.get("retry-after"))
                    with anyio.CancelScope(shield=True):
                        cooldown = await self._ledger.mark_failure(
                            lease,
                            status_code=err_status,
                            error_text=safe_err,
                            retry_after_seconds=retry_after,
                            account_wide=is_acct_wide,
                        )
                        lease_settled = True
                    self._emit_failover(
                        request_id=request_id,
                        lease=lease,
                        status_code=err_status,
                        reason=fail_reason,
                        attempt=attempt,
                        stream=True,
                        cooldown_seconds=cooldown,
                    )
                    return None, err_status, safe_err

                with anyio.CancelScope(shield=True):
                    await self._ledger.release_without_commit(lease)
                    await self._record_principal_tokens(
                        principal,
                        0,
                        reservation_id=reservation_id,
                    )
                    lease_settled = True
                dt_ms = (time.perf_counter() - t_start) * 1000.0
                self._record_outcome(
                    endpoint="chat.completions",
                    telemetry_name="chat.completions.stream",
                    request_id=request_id,
                    lease=lease,
                    requested_model=requested_model,
                    input_payload=payload.get("messages"),
                    output_payload=None,
                    prompt_tokens=0,
                    completion_tokens=0,
                    total_tokens=0,
                    latency_ms=dt_ms,
                    ttft_ms=None,
                    ttft_wall=None,
                    start_ns=start_ns,
                    end_ns=start_ns + max(0, int(round(dt_ms * 1_000_000.0))),
                    attempts=attempt,
                    stream=True,
                    status_code=err_status,
                    outcome="error",
                    error=safe_err,
                )
                return (
                    JSONResponse(
                        content=self._parse_error_bytes(err_bytes, safe_err),
                        status_code=err_status,
                        headers=self._response_headers(lease, attempt),
                    ),
                    err_status,
                    safe_err,
                )
        except BaseException:
            if not lease_handed_off and not lease_settled:
                with anyio.CancelScope(shield=True):
                    if upstream_resp is not None:
                        try:
                            await upstream_resp.aclose()
                        except Exception:
                            pass
                    await self._ledger.release_without_commit(lease)
                    lease_settled = True
            raise

    def _build_streaming_response(
        self,
        *,
        upstream_resp: httpx.Response,
        lease: CandidateLease,
        requested_model: str,
        request_id: str,
        input_messages: Any,
        t_start: float,
        start_ns: int,
        attempts: int,
        request: Request | None,
        principal: ClientPrincipal | None = None,
        reservation_id: str | None = None,
        prompt_tokens_est: int = 0,
        allowed_tools: frozenset[str] = frozenset(),
        trace_context: TraceContext | None = None,
        span_events: list[tuple[str, dict[str, Any]]] | None = None,
        zdr_suppressed: bool = False,
    ) -> SafeStreamingResponse:
        state = _SSEState(t_start=t_start)
        cleanup_state: dict[str, Any] = {
            "finalized": False,
            "clean_eof": False,
            "stream_error": None,
            "stream_error_status": 502,
            "client_disconnected": False,
            "gauge_active": False,
        }

        async def _finalize_stream(disconnected: bool = False) -> None:
            if cleanup_state["finalized"]:
                return
            cleanup_state["finalized"] = True
            if disconnected:
                cleanup_state["client_disconnected"] = True

            with anyio.CancelScope(shield=True):
                if cleanup_state["gauge_active"] and self._metrics is not None:
                    self._metrics.active_streams_gauge.labels(provider=lease.account.provider).dec()
                    cleanup_state["gauge_active"] = False

                try:
                    await upstream_resp.aclose()
                except Exception:
                    pass

                clean_eof = bool(cleanup_state["clean_eof"])
                err_msg: str | None = cleanup_state["stream_error"] or state.stream_error
                is_disconnected = bool(cleanup_state["client_disconnected"])
                observed_tokens = state.total_tokens or (
                    state.prompt_tokens
                    + state.completion_tokens
                    + (state.reasoning_tokens if state.reasoning_separate else 0)
                )

                if observed_tokens > 0:
                    billed_tokens = observed_tokens
                elif clean_eof and err_msg is None and not is_disconnected:
                    billed_tokens = max(1, prompt_tokens_est + (state.output_chars // 4))
                elif is_disconnected and state.output_chars > 0:
                    # Rationale: Upstream already streamed billed output before disconnect;
                    # only 0-byte disconnects (no usage, no output chars) charge 0.
                    billed_tokens = max(1, prompt_tokens_est + (state.output_chars // 4))
                else:
                    # Rationale: 0-byte disconnects charge 0 tokens and $0.00 (matching pre-header 499).
                    billed_tokens = 0

                stream_cost_usd = 0.0
                stream_cost_source = "unconfigured"
                effective_finish_reason = state.finish_reason
                if clean_eof and err_msg is None and not is_disconnected:
                    stream_cost_res = self._pricing.compute_cost(
                        lease.account.provider,
                        lease.model,
                        prompt_tokens=state.prompt_tokens,
                        completion_tokens=state.completion_tokens,
                        cached_tokens=state.cached_tokens,
                        cache_creation_tokens=state.cache_creation_tokens,
                        cache_creation_1h_tokens=state.cache_creation_1h_tokens,
                        reasoning_tokens=state.reasoning_tokens,
                        reasoning_separate=state.reasoning_separate,
                    )
                    stream_cost_usd = stream_cost_res.cost_usd
                    stream_cost_source = stream_cost_res.cost_source
                    await self._ledger.commit_success(
                        lease,
                        actual_tokens=(observed_tokens or billed_tokens) or None,
                        ttft_ms=state.ttft_ms,
                        cost_usd=stream_cost_usd,
                    )
                    outcome = "success"
                    status_code = 200
                elif is_disconnected and observed_tokens > 0:
                    stream_cost_res = self._pricing.compute_cost(
                        lease.account.provider,
                        lease.model,
                        prompt_tokens=state.prompt_tokens,
                        completion_tokens=state.completion_tokens,
                        cached_tokens=state.cached_tokens,
                        cache_creation_tokens=state.cache_creation_tokens,
                        cache_creation_1h_tokens=state.cache_creation_1h_tokens,
                        reasoning_tokens=state.reasoning_tokens,
                        reasoning_separate=state.reasoning_separate,
                    )
                    stream_cost_usd = stream_cost_res.cost_usd
                    stream_cost_source = stream_cost_res.cost_source
                    # Rationale: Upstream already emitted usage tokens before disconnect;
                    # commit GCRA and USD cost instead of refunding upstream quota.
                    await self._ledger.commit_success(
                        lease,
                        actual_tokens=observed_tokens,
                        ttft_ms=state.ttft_ms,
                        cost_usd=stream_cost_usd,
                    )
                    outcome = "client_disconnect"
                    status_code = 499
                    effective_finish_reason = "client_disconnected"
                    if err_msg is None:
                        err_msg = "client_disconnected"
                elif is_disconnected and state.output_chars > 0:
                    # Rationale: Streamed output without a trailing usage frame bills the
                    # principal to prevent mid-stream disconnect budget bypass while
                    # releasing the upstream lease.
                    stream_cost_res = self._pricing.compute_cost(
                        lease.account.provider,
                        lease.model,
                        prompt_tokens=prompt_tokens_est,
                        completion_tokens=state.output_chars // 4,
                        cached_tokens=state.cached_tokens,
                        cache_creation_tokens=state.cache_creation_tokens,
                        cache_creation_1h_tokens=state.cache_creation_1h_tokens,
                        reasoning_tokens=state.reasoning_tokens,
                        reasoning_separate=state.reasoning_separate,
                    )
                    stream_cost_usd = stream_cost_res.cost_usd
                    stream_cost_source = stream_cost_res.cost_source
                    await self._ledger.release_without_commit(lease)
                    outcome = "client_disconnect"
                    status_code = 499
                    effective_finish_reason = "client_disconnected"
                    if err_msg is None:
                        err_msg = "client_disconnected"
                elif err_msg is not None:
                    err_status = int(cleanup_state["stream_error_status"] or state.stream_error_status or 502)
                    await self._ledger.mark_failure(
                        lease,
                        status_code=err_status,
                        error_text=self._scrub(err_msg),
                    )
                    outcome = "error"
                    status_code = err_status
                    effective_finish_reason = effective_finish_reason or "error"
                else:
                    await self._ledger.release_without_commit(lease)
                    outcome = "client_disconnect" if is_disconnected else "error"
                    status_code = 499 if is_disconnected else 502
                    if is_disconnected:
                        effective_finish_reason = "client_disconnected"
                        if err_msg is None:
                            err_msg = "client_disconnected"
                    else:
                        effective_finish_reason = effective_finish_reason or "truncated_eof"

                await self._record_principal_tokens(
                    principal,
                    billed_tokens,
                    reservation_id=reservation_id,
                    cost_usd=stream_cost_usd,
                )

                dt_ms = (time.perf_counter() - t_start) * 1000.0
                req_events = list(span_events) if span_events else []
                req_events.append(
                    (
                        "cost.computed",
                        {"cost_usd": stream_cost_usd, "cost_source": stream_cost_source},
                    )
                )
                self._record_outcome(
                    endpoint="chat.completions",
                    telemetry_name="chat.completions.stream",
                    request_id=request_id,
                    lease=lease,
                    requested_model=requested_model,
                    input_payload=input_messages,
                    output_payload="".join(state.output_chunks) if state.output_chunks else None,
                    prompt_tokens=state.prompt_tokens,
                    completion_tokens=state.completion_tokens,
                    total_tokens=state.total_tokens,
                    latency_ms=dt_ms,
                    ttft_ms=state.ttft_ms,
                    ttft_wall=state.ttft_wall,
                    start_ns=start_ns,
                    end_ns=start_ns + max(0, int(round(dt_ms * 1_000_000.0))),
                    attempts=attempts,
                    stream=True,
                    status_code=status_code,
                    outcome=outcome,
                    error=err_msg,
                    cost_usd=stream_cost_usd,
                    cost_source=stream_cost_source,
                    cached_tokens=state.cached_tokens,
                    reasoning_tokens=state.reasoning_tokens,
                    finish_reason=effective_finish_reason,
                    trace_context=trace_context,
                    span_events=req_events,
                    zdr_suppressed=zdr_suppressed,
                    org_id=(principal.org_id if principal is not None else ""),
                )

        async def _stream_body() -> AsyncIterator[bytes]:
            byte_iter = upstream_resp.aiter_bytes().__aiter__()
            next_task: asyncio.Task[bytes] | None = None
            deadline = t_start + max(0.01, float(self._config.server.stream_total_timeout_seconds))
            done_splitter = SSEDoneSplitter()
            emitted_usage_chunk = False
            tail_bytes = b"\n\n"
            cf_translator = (
                CloudflareToolCallStreamTranslator(allowed_tools)
                if lease.account.protocol == "cloudflare-ai" and allowed_tools
                else None
            )

            def _record_tail(data: bytes) -> None:
                nonlocal tail_bytes
                if data:
                    tail_bytes = (tail_bytes + data)[-4:]

            def _usage_chunk_separator() -> bytes:
                if tail_bytes.endswith((b"\n\n", b"\r\n\r\n", b"\r\r")):
                    return b""
                if tail_bytes.endswith((b"\n", b"\r")):
                    return b"\n"
                return b"\n\n"

            def _build_usage_chunk() -> bytes:
                state.flush_pending()
                chunk_cost_res = self._pricing.compute_cost(
                    lease.account.provider,
                    lease.model,
                    prompt_tokens=state.prompt_tokens,
                    completion_tokens=state.completion_tokens,
                    cached_tokens=state.cached_tokens,
                    cache_creation_tokens=state.cache_creation_tokens,
                    cache_creation_1h_tokens=state.cache_creation_1h_tokens,
                    reasoning_tokens=state.reasoning_tokens,
                    reasoning_separate=state.reasoning_separate,
                )
                return _usage_chunk_separator() + state.build_final_usage_chunk_bytes(
                    fallback_id=request_id,
                    fallback_model=lease.model,
                    cost_usd=chunk_cost_res.cost_usd,
                    cost_source=chunk_cost_res.cost_source,
                )
            lease_ttl = (
                (lease.expires_at - lease.acquired_at)
                if lease.expires_at > lease.acquired_at
                else DEFAULT_LEASE_TTL_SECONDS
            )
            heartbeat_interval = max(
                0.01,
                min(STREAM_LEASE_HEARTBEAT_INTERVAL_SECONDS, lease_ttl * 0.4),
            )
            last_heartbeat_perf = time.perf_counter()
            last_heartbeat_wall = time.time()

            async def _maybe_heartbeat() -> None:
                nonlocal last_heartbeat_perf, last_heartbeat_wall
                now_perf = time.perf_counter()
                now_wall = time.time()
                if (
                    (now_perf - last_heartbeat_perf) < heartbeat_interval
                    and (now_wall - last_heartbeat_wall) < heartbeat_interval
                ):
                    return
                last_heartbeat_perf = now_perf
                last_heartbeat_wall = now_wall
                try:
                    renewed = await self._ledger.heartbeat_lease(
                        lease,
                        reservation_id=reservation_id,
                    )
                    if not renewed:
                        cleanup_state["stream_error"] = "lease_expired"
                        cleanup_state["stream_error_status"] = 504
                except Exception:
                    pass

            async def _next_chunk() -> bytes:
                return await anext(byte_iter)

            if self._metrics is not None:
                self._metrics.active_streams_gauge.labels(provider=lease.account.provider).inc()
                cleanup_state["gauge_active"] = True

            try:
                while True:
                    if next_task is None:
                        next_task = asyncio.create_task(_next_chunk())

                    remaining = deadline - time.perf_counter()
                    if remaining <= 0:
                        cleanup_state["stream_error"] = "stream_total_timeout_exceeded"
                        cleanup_state["stream_error_status"] = 504
                        yield (
                            b'event: error\n'
                            b'data: {"error":{"message":"Stream timeout exceeded","type":"timeout_error","code":"stream_timeout"}}\n\n'
                        )
                        break

                    wait_timeout = min(self._stream_keepalive_seconds, remaining)
                    done, _ = await asyncio.wait({next_task}, timeout=wait_timeout)
                    if not done:
                        await _maybe_heartbeat()
                        yield b": keepalive\n\n"
                        continue

                    task = next_task
                    next_task = None
                    try:
                        chunk = task.result()
                    except StopAsyncIteration:
                        eof_before, eof_done, eof_tail = done_splitter.flush_eof()
                        if eof_before:
                            state.feed_chunk(eof_before)
                            out_eof = cf_translator.feed(eof_before) if cf_translator is not None else eof_before
                            if out_eof:
                                _record_tail(out_eof)
                                yield out_eof
                        if eof_done:
                            state.saw_done = True
                        if eof_done:
                            if cf_translator is not None:
                                flushed = cf_translator.flush()
                                if flushed:
                                    _record_tail(flushed)
                                    yield flushed
                            if not emitted_usage_chunk and state.stream_error is None:
                                emitted_usage_chunk = True
                                usage_chunk = _build_usage_chunk()
                                _record_tail(usage_chunk)
                                yield usage_chunk
                            if eof_tail:
                                state.feed_chunk(eof_tail)
                                _record_tail(eof_tail)
                                yield eof_tail
                            state.finish_eof()
                        else:
                            state.finish_eof()
                            if cf_translator is not None:
                                flushed = cf_translator.flush()
                                if flushed:
                                    _record_tail(flushed)
                                    yield flushed
                            if (
                                not emitted_usage_chunk
                                and state.stream_error is None
                                and (
                                    state.prompt_tokens > 0
                                    or state.completion_tokens > 0
                                    or state.total_tokens > 0
                                )
                            ):
                                emitted_usage_chunk = True
                                usage_chunk = _build_usage_chunk()
                                _record_tail(usage_chunk)
                                yield usage_chunk
                        cleanup_state["clean_eof"] = bool(
                            state.clean_protocol_eof
                            or (
                                state.stream_error is None
                                and (
                                    state.prompt_tokens > 0
                                    or state.completion_tokens > 0
                                    or state.total_tokens > 0
                                )
                            )
                        )
                        break

                    if not chunk:
                        continue
                    before, saw_done, done_tail = done_splitter.feed(chunk)
                    if before:
                        state.feed_chunk(before)
                        out_before = cf_translator.feed(before) if cf_translator is not None else before
                        await _maybe_heartbeat()
                        if out_before:
                            _record_tail(out_before)
                            yield out_before
                    if saw_done:
                        state.saw_done = True
                        if cf_translator is not None:
                            flushed = cf_translator.flush()
                            if flushed:
                                _record_tail(flushed)
                                yield flushed
                        if not emitted_usage_chunk and state.stream_error is None:
                            emitted_usage_chunk = True
                            usage_chunk = _build_usage_chunk()
                            _record_tail(usage_chunk)
                            yield usage_chunk
                        if done_tail:
                            state.feed_chunk(done_tail)
                            _record_tail(done_tail)
                            await _maybe_heartbeat()
                            yield done_tail
            except (asyncio.CancelledError, GeneratorExit, ClientDisconnect):
                cleanup_state["client_disconnected"] = True
                raise
            except _SSELineTooLongError as exc:
                cleanup_state["stream_error"] = str(exc)
                cleanup_state["stream_error_status"] = 502
            except Exception as exc:
                cleanup_state["stream_error"] = self._scrub(str(exc)) or type(exc).__name__
                cleanup_state["stream_error_status"] = 502
            finally:
                with anyio.CancelScope(shield=True):
                    if next_task is not None:
                        if not next_task.done():
                            next_task.cancel()
                        try:
                            await next_task
                        except BaseException:
                            pass
                    await _finalize_stream(disconnected=bool(cleanup_state["client_disconnected"]))

        headers: dict[str, str] = {
            "Cache-Control": "no-cache, no-transform",
            "X-Accel-Buffering": "no",
            **self._response_headers(lease, attempts),
        }
        http_version = str(request.scope.get("http_version", "1.1")) if request is not None else "1.1"
        if not http_version.startswith("2"):
            headers["Connection"] = "keep-alive"

        return SafeStreamingResponse(
            _stream_body(),
            on_close=_finalize_stream,
            media_type="text/event-stream",
            headers=headers,
        )

    async def handle_embeddings(
        self,
        payload: dict[str, Any],
        request: Request | None = None,
        *,
        principal: ClientPrincipal | None = None,
    ) -> JSONResponse:
        """Route an embeddings request across eligible keys of the resolved provider."""
        requested_model = _validate_inference_payload(payload, require_model=True)

        await self._catalog.ensure_fresh(self._config.accounts, self._client)
        targets = self.resolve_targets(requested_model)
        if not targets:
            self._raise_exhausted(
                requested_model=requested_model,
                targets=[],
                last_status=400,
                last_error="No provider configured",
            )

        if self._config.server.dlp_enabled or bool(principal and principal.dlp_enabled):
            payload, _ = redact_payload(payload, known_secrets=self._known_secrets)
        compliance_policy = self._parse_compliance_or_400(request)
        zdr_suppressed = bool(compliance_policy.require_zdr or compliance_policy.require_hipaa)
        excluded = self._resolve_compliance_exclusions(policy=compliance_policy, targets=targets)

        if _is_heavy_token_estimation_payload(payload):
            est_tokens = await asyncio.to_thread(estimate_request_tokens, payload, include_output=False)
        else:
            est_tokens = estimate_request_tokens(payload, include_output=False)
        targets, reserved_pt_date, reservation_id = await self._enforce_principal_access_and_limits(
            principal=principal,
            targets=targets,
            requested_model=requested_model,
            estimated_tokens=est_tokens,
        )

        request_id = _request_id_from(request)
        max_attempts = max(1, self._config.server.max_failover_attempts)
        last_status: int | None = None
        last_error = ""
        last_lease: CandidateLease | None = None
        attempts_made = 0
        t_start = time.perf_counter()
        start_ns = time.time_ns()
        reservation_settled = False

        try:
            for attempt in range(1, max_attempts + 1):
                lease = await self._ledger.acquire_next_lease(
                    targets=targets,
                    config=self._config,
                    estimated_tokens=est_tokens,
                    excluded_pairs=excluded,
                    routing_strategy=self._config.server.routing_strategy,
                )
                if lease is None:
                    break

                attempts_made = attempt
                last_lease = lease
                excluded.add((lease.account.id, lease.model))
                try:
                    adapter = self._registry.get_adapter(lease.account.protocol)
                    spec = self._spec_for_lease(lease)
                    upstream_req = adapter.build_embeddings_request(payload, lease.account, spec, lease.model)
                except BaseException:
                    with anyio.CancelScope(shield=True):
                        await self._ledger.release_without_commit(lease)
                    raise
                result, last_status, last_error = await self._execute_non_streaming_attempt(
                    endpoint="embeddings",
                    telemetry_name="embeddings",
                    upstream_req=upstream_req,
                    lease=lease,
                    requested_model=requested_model,
                    request_id=request_id,
                    attempt=attempt,
                    t_start=t_start,
                    start_ns=start_ns,
                    input_payload=payload.get("input"),
                    output_extractor=lambda data: {
                        "embedding_count": len(data["data"]) if isinstance(data.get("data"), list) else 0
                    },
                    track_completion_tokens=False,
                    principal=principal,
                    reservation_id=reservation_id,
                    zdr_suppressed=zdr_suppressed,
                )
                if result is not None:
                    reservation_settled = True
                    return result

            await self._release_principal_reservation(
                principal,
                pt_date=reserved_pt_date,
                reservation_id=reservation_id,
                rollback_request_count=(attempts_made == 0),
            )
            reservation_settled = True
        except BaseException:
            if not reservation_settled:
                with anyio.CancelScope(shield=True):
                    await self._release_principal_reservation(
                        principal,
                        pt_date=reserved_pt_date,
                        reservation_id=reservation_id,
                        rollback_request_count=(attempts_made == 0),
                    )
                    reservation_settled = True
            raise

        dt_ms = (time.perf_counter() - t_start) * 1000.0
        self._record_outcome(
            endpoint="embeddings",
            telemetry_name="embeddings",
            request_id=request_id,
            lease=last_lease,
            requested_model=requested_model,
            input_payload=payload.get("input"),
            output_payload=None,
            prompt_tokens=0,
            completion_tokens=0,
            total_tokens=0,
            latency_ms=dt_ms,
            ttft_ms=None,
            ttft_wall=None,
            start_ns=start_ns,
            end_ns=start_ns + max(0, int(round(dt_ms * 1_000_000.0))),
            attempts=attempts_made,
            stream=False,
            status_code=last_status or 503,
            outcome="error",
            error=last_error or "keys_exhausted",
        )
        self._raise_exhausted(
            requested_model=requested_model,
            targets=targets,
            last_status=last_status,
            last_error=last_error,
            last_lease=last_lease,
            attempts_made=attempts_made,
        )
        raise AssertionError("unreachable")

    async def _handle_generic_json_endpoint(
        self,
        payload: dict[str, Any],
        *,
        endpoint: str,
        request_builder_name: str,
        input_field: str,
        output_extractor: Callable[[dict[str, Any]], Any],
        track_completion_tokens: bool,
        request: Request | None = None,
        principal: ClientPrincipal | None = None,
    ) -> JSONResponse:
        requested_model = _validate_inference_payload(payload, require_model=True)
        await self._catalog.ensure_fresh(self._config.accounts, self._client)
        targets = self.resolve_targets(requested_model)
        if not targets:
            self._raise_exhausted(
                requested_model=requested_model,
                targets=[],
                last_status=400,
                last_error="No provider configured",
            )
        if self._config.server.dlp_enabled or bool(principal and principal.dlp_enabled):
            payload, _ = redact_payload(payload, known_secrets=self._known_secrets)
        compliance_policy = self._parse_compliance_or_400(request)
        zdr_suppressed = bool(compliance_policy.require_zdr or compliance_policy.require_hipaa)
        excluded = self._resolve_compliance_exclusions(policy=compliance_policy, targets=targets)
        est_tokens = max(1, estimate_request_tokens(payload, include_output=track_completion_tokens))
        targets, reserved_pt_date, reservation_id = await self._enforce_principal_access_and_limits(
            principal=principal,
            targets=targets,
            requested_model=requested_model,
            estimated_tokens=est_tokens,
        )
        request_id = _request_id_from(request)
        max_attempts = max(1, self._config.server.max_failover_attempts)
        last_status: int | None = None
        last_error = ""
        last_lease: CandidateLease | None = None
        attempts_made = 0
        t_start = time.perf_counter()
        start_ns = time.time_ns()
        reservation_settled = False

        try:
            for attempt in range(1, max_attempts + 1):
                lease = await self._ledger.acquire_next_lease(
                    targets=targets,
                    config=self._config,
                    estimated_tokens=est_tokens,
                    excluded_pairs=excluded,
                    routing_strategy=self._config.server.routing_strategy,
                )
                if lease is None:
                    break
                attempts_made = attempt
                last_lease = lease
                excluded.add((lease.account.id, lease.model))
                try:
                    adapter = self._registry.get_adapter(lease.account.protocol)
                    builder = getattr(adapter, request_builder_name, None)
                    if builder is None:
                        raise HTTPException(
                            status_code=501,
                            detail={
                                "error": {
                                    "message": f"Provider protocol '{lease.account.protocol}' does not support {endpoint}.",
                                    "type": "invalid_request_error",
                                    "code": "unsupported_endpoint",
                                }
                            },
                        )
                    spec = self._spec_for_lease(lease)
                    upstream_req = builder(payload, lease.account, spec, lease.model)
                except BaseException:
                    with anyio.CancelScope(shield=True):
                        await self._ledger.release_without_commit(lease)
                    raise
                result, last_status, last_error = await self._execute_non_streaming_attempt(
                    endpoint=endpoint,
                    telemetry_name=endpoint,
                    upstream_req=upstream_req,
                    lease=lease,
                    requested_model=requested_model,
                    request_id=request_id,
                    attempt=attempt,
                    t_start=t_start,
                    start_ns=start_ns,
                    input_payload=payload.get(input_field),
                    output_extractor=output_extractor,
                    track_completion_tokens=track_completion_tokens,
                    principal=principal,
                    reservation_id=reservation_id,
                    zdr_suppressed=zdr_suppressed,
                )
                if result is not None:
                    reservation_settled = True
                    return result

            await self._release_principal_reservation(
                principal,
                pt_date=reserved_pt_date,
                reservation_id=reservation_id,
                rollback_request_count=(attempts_made == 0),
            )
            reservation_settled = True
        except BaseException:
            if not reservation_settled:
                with anyio.CancelScope(shield=True):
                    await self._release_principal_reservation(
                        principal,
                        pt_date=reserved_pt_date,
                        reservation_id=reservation_id,
                        rollback_request_count=(attempts_made == 0),
                    )
                    reservation_settled = True
            raise

        self._raise_exhausted(
            requested_model=requested_model,
            targets=targets,
            last_status=last_status,
            last_error=last_error,
            last_lease=last_lease,
            attempts_made=attempts_made,
        )
        raise AssertionError("unreachable")

    async def handle_rerank(
        self,
        payload: dict[str, Any],
        request: Request | None = None,
        *,
        principal: ClientPrincipal | None = None,
    ) -> JSONResponse:
        """Route a /v1/rerank request across eligible keys."""
        return await self._handle_generic_json_endpoint(
            payload,
            endpoint="rerank",
            request_builder_name="build_rerank_request",
            input_field="query",
            output_extractor=lambda data: {
                "result_count": len(data["results"]) if isinstance(data.get("results"), list) else 0
            },
            track_completion_tokens=False,
            request=request,
            principal=principal,
        )

    async def handle_images_generations(
        self,
        payload: dict[str, Any],
        request: Request | None = None,
        *,
        principal: ClientPrincipal | None = None,
    ) -> JSONResponse:
        """Route a /v1/images/generations request across eligible keys."""
        return await self._handle_generic_json_endpoint(
            payload,
            endpoint="images.generations",
            request_builder_name="build_images_request",
            input_field="prompt",
            output_extractor=lambda data: {
                "image_count": len(data["data"]) if isinstance(data.get("data"), list) else 0
            },
            track_completion_tokens=False,
            request=request,
            principal=principal,
        )

    async def handle_audio_transcriptions(
        self,
        *,
        model: str,
        file_bytes: bytes,
        filename: str,
        content_type: str,
        form_fields: dict[str, str],
        request: Request | None = None,
        principal: ClientPrincipal | None = None,
    ) -> JSONResponse:
        """Route a multipart /v1/audio/transcriptions upload across eligible keys."""
        requested_model = model.strip()
        if not requested_model:
            raise HTTPException(
                status_code=400,
                detail={
                    "error": {
                        "message": "Missing required form field 'model'.",
                        "type": "invalid_request_error",
                        "code": "invalid_request_body",
                    }
                },
            )
        await self._catalog.ensure_fresh(self._config.accounts, self._client)
        targets = self.resolve_targets(requested_model)
        if not targets:
            self._raise_exhausted(
                requested_model=requested_model,
                targets=[],
                last_status=400,
                last_error="No provider configured",
            )
        if self._config.server.dlp_enabled or bool(principal and principal.dlp_enabled):
            form_fields, _ = redact_payload(form_fields, known_secrets=self._known_secrets)
        compliance_policy = self._parse_compliance_or_400(request)
        zdr_suppressed = bool(compliance_policy.require_zdr or compliance_policy.require_hipaa)
        excluded = self._resolve_compliance_exclusions(policy=compliance_policy, targets=targets)
        est_tokens = max(64, int((len(file_bytes) / 16000.0) * 32.0))
        targets, reserved_pt_date, reservation_id = await self._enforce_principal_access_and_limits(
            principal=principal,
            targets=targets,
            requested_model=requested_model,
            estimated_tokens=est_tokens,
        )
        request_id = _request_id_from(request)
        max_attempts = max(1, self._config.server.max_failover_attempts)
        last_status: int | None = None
        last_error = ""
        last_lease: CandidateLease | None = None
        attempts_made = 0
        t_start = time.perf_counter()
        start_ns = time.time_ns()
        reservation_settled = False

        try:
            for attempt in range(1, max_attempts + 1):
                lease = await self._ledger.acquire_next_lease(
                    targets=targets,
                    config=self._config,
                    estimated_tokens=est_tokens,
                    excluded_pairs=excluded,
                    routing_strategy=self._config.server.routing_strategy,
                )
                if lease is None:
                    break
                attempts_made = attempt
                last_lease = lease
                excluded.add((lease.account.id, lease.model))
                lease_settled = False
                try:
                    adapter = self._registry.get_adapter(lease.account.protocol)
                    builder = getattr(adapter, "build_audio_transcription_request", None)
                    if builder is None:
                        await self._ledger.release_without_commit(lease)
                        lease_settled = True
                        raise HTTPException(
                            status_code=501,
                            detail={
                                "error": {
                                    "message": f"Protocol '{lease.account.protocol}' does not support audio transcriptions.",
                                    "type": "invalid_request_error",
                                    "code": "unsupported_endpoint",
                                }
                            },
                        )
                    spec = self._spec_for_lease(lease)
                    upstream_req = builder(lease.account, spec)
                    outbound_data = {**form_fields, "model": lease.model}
                    outbound_files = {"file": (filename or "audio.wav", file_bytes, content_type or "application/octet-stream")}
                    resp = await self._client.post(
                        upstream_req.url,
                        headers=upstream_req.headers,
                        data=outbound_data,
                        files=outbound_files,
                    )
                    if resp.status_code == 200:
                        data = resp.json()
                        if self._config.server.dlp_enabled or bool(principal and principal.dlp_enabled):
                            data, _ = redact_payload(data, known_secrets=self._known_secrets)
                        duration_s = data.get("duration") if isinstance(data, dict) else None
                        actual_tokens = (
                            max(1, int(round(float(duration_s) * 32.0)))
                            if isinstance(duration_s, (int, float)) and not isinstance(duration_s, bool) and duration_s > 0
                            else est_tokens
                        )
                        dt_ms = (time.perf_counter() - t_start) * 1000.0
                        audio_cost = self._pricing.compute_cost(
                            lease.account.provider,
                            lease.model,
                            prompt_tokens=actual_tokens,
                            completion_tokens=0,
                        )
                        with anyio.CancelScope(shield=True):
                            await self._ledger.commit_success(
                                lease,
                                actual_tokens=actual_tokens,
                                latency_ms=dt_ms,
                                cost_usd=audio_cost.cost_usd,
                            )
                            await self._record_principal_tokens(
                                principal,
                                actual_tokens,
                                reservation_id=reservation_id,
                                cost_usd=audio_cost.cost_usd,
                            )
                            lease_settled = True
                            reservation_settled = True
                        self._record_outcome(
                            endpoint="audio.transcriptions",
                            telemetry_name="audio.transcriptions",
                            request_id=request_id,
                            lease=lease,
                            requested_model=requested_model,
                            input_payload=None,
                            output_payload=None,
                            prompt_tokens=actual_tokens,
                            completion_tokens=0,
                            total_tokens=actual_tokens,
                            latency_ms=dt_ms,
                            ttft_ms=None,
                            ttft_wall=None,
                            start_ns=start_ns,
                            end_ns=start_ns + max(0, int(round(dt_ms * 1_000_000.0))),
                            attempts=attempt,
                            stream=False,
                            status_code=200,
                            outcome="success",
                            error=None,
                            cost_usd=audio_cost.cost_usd,
                            cost_source=audio_cost.cost_source,
                            zdr_suppressed=zdr_suppressed,
                            org_id=(principal.org_id if principal is not None else ""),
                        )
                        return JSONResponse(content=data, status_code=200, headers=self._response_headers(lease, attempt))
                    if 300 <= resp.status_code < 400:
                        redirect_err = f"Unexpected upstream redirect HTTP {resp.status_code}"
                        with anyio.CancelScope(shield=True):
                            cd = await self._ledger.mark_failure(lease, status_code=502, error_text=redirect_err)
                            lease_settled = True
                        self._emit_failover(
                            request_id=request_id,
                            lease=lease,
                            status_code=502,
                            reason="upstream_redirect",
                            attempt=attempt,
                            stream=False,
                            cooldown_seconds=cd,
                        )
                        last_status, last_error = 502, redirect_err
                        continue
                    safe_err = self._scrub(resp.text[:500])
                    should_retry, is_acct_wide, fail_reason = _classify_retryable_failure(resp.status_code, safe_err)
                    if should_retry:
                        retry_after = parse_retry_after(resp.headers.get("retry-after"))
                        with anyio.CancelScope(shield=True):
                            cd = await self._ledger.mark_failure(
                                lease,
                                status_code=resp.status_code,
                                error_text=safe_err,
                                retry_after_seconds=retry_after,
                                account_wide=is_acct_wide,
                            )
                            lease_settled = True
                        self._emit_failover(request_id=request_id, lease=lease, status_code=resp.status_code, reason=fail_reason, attempt=attempt, stream=False, cooldown_seconds=cd)
                        last_status, last_error = resp.status_code, safe_err
                        continue
                    with anyio.CancelScope(shield=True):
                        await self._ledger.release_without_commit(lease)
                        await self._record_principal_tokens(principal, 0, reservation_id=reservation_id)
                        lease_settled = True
                        reservation_settled = True
                    return JSONResponse(content=self._safe_error_json(resp), status_code=resp.status_code, headers=self._response_headers(lease, attempt))
                except httpx.PoolTimeout as exc:
                    safe_err = self._scrub(f"Local HTTP pool saturated: {exc}")
                    with anyio.CancelScope(shield=True):
                        await self._ledger.release_without_commit(lease)
                        lease_settled = True
                    last_status, last_error = 503, safe_err
                except httpx.HTTPError as exc:
                    safe_err = self._scrub(str(exc))
                    with anyio.CancelScope(shield=True):
                        cd = await self._ledger.mark_failure(lease, status_code=0, error_text=safe_err)
                        lease_settled = True
                    self._emit_failover(request_id=request_id, lease=lease, status_code=0, reason="http_error", attempt=attempt, stream=False, cooldown_seconds=cd)
                    last_status, last_error = 503, safe_err
                except BaseException:
                    if not lease_settled:
                        with anyio.CancelScope(shield=True):
                            await self._ledger.release_without_commit(lease)
                    raise
            await self._release_principal_reservation(
                principal,
                pt_date=reserved_pt_date,
                reservation_id=reservation_id,
                rollback_request_count=(attempts_made == 0),
            )
            reservation_settled = True
        except BaseException:
            if not reservation_settled:
                with anyio.CancelScope(shield=True):
                    await self._release_principal_reservation(
                        principal,
                        pt_date=reserved_pt_date,
                        reservation_id=reservation_id,
                        rollback_request_count=(attempts_made == 0),
                    )
            raise
        self._raise_exhausted(
            requested_model=requested_model,
            targets=targets,
            last_status=last_status,
            last_error=last_error,
            last_lease=last_lease,
            attempts_made=attempts_made,
        )
        raise AssertionError("unreachable")

    async def list_models_payload(
        self,
        *,
        refresh: bool = False,
        allowed_models: Iterable[str] | None = None,
        allowed_providers: Iterable[str] | None = None,
    ) -> dict[str, Any]:
        """Return the live model catalog across all configured providers."""
        await self._catalog.ensure_fresh(self._config.accounts, self._client, force=refresh)
        return self._catalog.list_openai_payload(
            self._config.accounts,
            fallback_models=list(self._config.model_limits.keys()),
            allowed_models=allowed_models,
            allowed_providers=allowed_providers,
            config=self._config,
        )

    async def get_model_payload(
        self,
        model_id: str,
        *,
        refresh: bool = False,
        allowed_models: Iterable[str] | None = None,
        allowed_providers: Iterable[str] | None = None,
    ) -> dict[str, Any] | None:
        """Return a single model entry by exact id or models/{id} shorthand."""
        await self._catalog.ensure_fresh(self._config.accounts, self._client, force=refresh)
        return self._catalog.get_model(
            model_id,
            self._config.accounts,
            allowed_models=allowed_models,
            allowed_providers=allowed_providers,
            config=self._config,
        )
