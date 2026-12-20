"""Hardened FastAPI control plane and ASGI application factory for minusgateway."""

from __future__ import annotations

import asyncio
import json
import logging
import re
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.sse import EventSourceResponse, ServerSentEvent
from starlette.datastructures import MutableHeaders
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from minusgateway import __version__
from minusgateway.auth import try_verify_gateway_key, verify_admin_key, verify_gateway_key
from minusgateway.batch_worker import (
    BatchWorkerManager,
    compute_batch_idempotency_key,
    validate_batch_id,
)
from minusgateway.catalog import ModelCatalog
from minusgateway.config import load_config
from minusgateway.db_lock import SqliteProcessLock
from minusgateway.env_parser import merge_env
from minusgateway.events import GatewayEventBus, GatewayMetrics
from minusgateway.guardrails import DeclarativeGuardrails
from minusgateway.mcp_proxy import (
    McpProxy,
    ToolSchemaPinStore,
    build_protected_resource_metadata,
    build_www_authenticate_header,
    check_mcp_oauth_scopes,
    extract_mcp_oauth_bearer,
    extract_oauth_token_scopes,
)
from minusgateway.models import DegradedProvider, GatewayConfig
from minusgateway.pricing import PricingTable
from minusgateway.protocols import (
    ChatToAnthropicStreamTranslator,
    ChatToResponsesStreamTranslator,
    anthropic_to_chat_request,
    chat_to_anthropic_response,
    chat_to_responses_response,
    responses_to_chat_request,
)
from minusgateway.providers.registry import ProviderRegistry
from minusgateway.quota_ledger import QuotaLedger
from minusgateway.response_cache import ExactResponseCache
from minusgateway.router import (
    GatewayRouter,
    SafeStreamingResponse,
)
from minusgateway.router import collect_known_secrets as _collect_known_secrets
from minusgateway.router import invoke_on_close as _call_on_close
from minusgateway.security import (
    ClientKeyStore,
    ClientPrincipal,
    MaxBodySizeMiddleware,
    build_hardened_async_client,
    is_loopback_bind_host,
    scrub_secrets,
)
from minusgateway.semantic_cache import SemanticResponseCache
from minusgateway.telemetry import TelemetryRecorder
from minusgateway.tenant_rbac import JwksKeyCache, verify_rfc9068_jwt
from minusgateway.token_http import (
    SHORT_TOKEN_DEFAULT_TTL_SECONDS as _SHORT_TOKEN_DEFAULT_TTL_SECONDS,  # noqa: F401
)
from minusgateway.token_http import parse_create_token_payload as _parse_create_token_payload
from minusgateway.token_http import validation_error as _validation_error
from minusgateway.trace_context import extract_trace_context
from minusgateway.trace_replay import TraceReplayRecorder
from minusgateway.web_assets import WEB_ASSETS as _WEB_ASSETS
from minusgateway.web_assets import WEB_CSP as _WEB_CSP  # noqa: F401
from minusgateway.web_assets import WEB_DIR as _WEB_DIR  # noqa: F401
from minusgateway.web_assets import WEB_FONTS as _WEB_FONTS
from minusgateway.web_assets import WEB_FONTS_DIR as _WEB_FONTS_DIR  # noqa: F401
from minusgateway.web_assets import WEB_SECURITY_HEADERS as _WEB_SECURITY_HEADERS
from minusgateway.web_assets import WEB_UI_ROUTES as _WEB_UI_ROUTES
from minusgateway.web_assets import read_safe_static_file as _read_safe_static_file  # noqa: F401
from minusgateway.web_assets import read_web_asset as _read_web_asset
from minusgateway.web_assets import read_web_font as _read_web_font
from minusgateway.web_assets import serve_web_static as _serve_web_static
from minusgateway.webhooks import BudgetWebhookDispatcher

_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
logger = logging.getLogger("minusgateway.app")


@dataclass(slots=True)
class GatewayRuntime:
    """Holds live runtime dependencies and tracks in-flight requests for graceful drain."""

    config: GatewayConfig
    registry: ProviderRegistry
    catalog: ModelCatalog
    ledger: QuotaLedger
    http_client: httpx.AsyncClient
    telemetry: TelemetryRecorder
    router: GatewayRouter
    event_bus: GatewayEventBus
    metrics: GatewayMetrics
    key_store: ClientKeyStore
    response_cache: ExactResponseCache | None = None
    semantic_cache: SemanticResponseCache | None = None
    semantic_embedder: Callable[[str], Awaitable[Sequence[float] | None]] | None = None
    pricing_table: PricingTable | None = None
    mcp_proxy: McpProxy | None = None
    mcp_auth_tokens: dict[str, str] = field(default_factory=dict)
    mcp_schema_pins: ToolSchemaPinStore = field(default_factory=ToolSchemaPinStore)
    mcp_oauth_jwks_cache: JwksKeyCache | None = None
    batch_worker: BatchWorkerManager = field(default_factory=BatchWorkerManager)
    db_lock: SqliteProcessLock | None = None
    trace_replay: TraceReplayRecorder | None = None
    webhook_dispatcher: BudgetWebhookDispatcher | None = None
    batch_tasks: set[asyncio.Task[None]] = field(default_factory=set)
    shutting_down: bool = False
    active_requests: int = 0
    _drained: asyncio.Event = field(default_factory=asyncio.Event, repr=False)

    def __post_init__(self) -> None:
        if self.active_requests <= 0:
            self.active_requests = 0
            self._drained.set()
        else:
            self._drained.clear()

    def acquire(self) -> None:
        """Register an active inference request and mark the runtime undrained."""
        self.active_requests += 1
        self._drained.clear()

    def release(self) -> None:
        """Unregister an active inference request and signal drain when count hits zero."""
        if self.active_requests > 0:
            self.active_requests -= 1
        if self.active_requests <= 0:
            self.active_requests = 0
            self._drained.set()

    async def wait_drained(self, timeout: float = 25.0) -> bool:
        """Wait up to timeout seconds for active requests to reach zero."""
        if self.active_requests <= 0:
            self._drained.set()
            return True
        try:
            await asyncio.wait_for(self._drained.wait(), timeout=max(0.0, float(timeout)))
            return True
        except TimeoutError:
            return False


class RequestIDMiddleware:
    """Pure-ASGI middleware validating or generating X-Request-ID without buffering streams."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        valid_id: str | None = None
        for key, value in scope.get("headers", ()):
            if key.lower() == b"x-request-id":
                try:
                    candidate = value.decode("ascii")
                except UnicodeDecodeError:
                    candidate = ""
                if _REQUEST_ID_RE.fullmatch(candidate):
                    valid_id = candidate
                break

        request_id = valid_id or f"req_{uuid.uuid4().hex[:12]}"
        state = scope.get("state")
        if not isinstance(state, dict):
            state = {}
            scope["state"] = state
        state["request_id"] = request_id

        async def send_with_request_id(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers["X-Request-ID"] = request_id
                if scope.get("path") == "/v1/events" and message.get("status") == 200:
                    asgi_app = scope.get("app")
                    runtime = getattr(getattr(asgi_app, "state", None), "runtime", None)
                    event_bus = getattr(runtime, "event_bus", None)
                    boot_id = getattr(event_bus, "boot_id", None)
                    if boot_id:
                        headers["X-MinusGateway-Boot-Id"] = str(boot_id)
            await send(message)

        await self.app(scope, receive, send_with_request_id)


def _serialize_degraded_providers(
    degraded: list[DegradedProvider],
    known_secrets: tuple[str, ...] = (),
) -> list[dict[str, Any]]:
    return [
        {
            "provider": item.provider,
            "reason": scrub_secrets(item.reason, known_secrets=known_secrets),
            "missing_vars": list(item.missing_vars),
            "source_var": item.source_var,
        }
        for item in degraded
    ]


def _notify_sse_shutdown(event_bus: GatewayEventBus) -> None:
    for sub in tuple(event_bus._subscribers):
        try:
            sub.queue.put_nowait(None)
        except asyncio.QueueFull:
            try:
                sub.queue.get_nowait()
                sub.queue.put_nowait(None)
            except (asyncio.QueueEmpty, asyncio.QueueFull):
                pass


def _parse_last_event_id(raw: str | None) -> int | None:
    if raw is None:
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    try:
        return int(cleaned)
    except ValueError:
        return None


def _reject_forwarding_loop(request: Request) -> None:
    if "x-minusgateway-hop" in request.headers:
        raise HTTPException(
            status_code=508,
            detail={
                "error": {
                    "message": "Gateway forwarding loop detected (X-MinusGateway-Hop header present).",
                    "type": "invalid_request_error",
                    "code": "loop_detected",
                }
            },
        )


async def _parse_json_object(request: Request) -> dict[str, Any]:
    raw_body = await request.body()
    try:
        text = raw_body.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HTTPException(
            status_code=400,
            detail={
                "error": {
                    "message": "Request body must be valid UTF-8 JSON.",
                    "type": "invalid_request_error",
                    "code": "invalid_json",
                }
            },
        ) from exc

    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise HTTPException(
            status_code=400,
            detail={
                "error": {
                    "message": f"Malformed JSON request body: {exc.msg}",
                    "type": "invalid_request_error",
                    "code": "invalid_json",
                }
            },
        ) from exc

    if not isinstance(payload, dict):
        raise HTTPException(
            status_code=400,
            detail={
                "error": {
                    "message": "Request body must be a JSON object.",
                    "type": "invalid_request_error",
                    "code": "invalid_request_body",
                }
            },
        )
    return payload


def _chain_runtime_release(response: SafeStreamingResponse, runtime: GatewayRuntime) -> None:
    previous_on_close = response._on_close
    released = False

    async def _on_close_with_release(disconnected: bool = False) -> None:
        nonlocal released
        try:
            if previous_on_close is not None:
                await _call_on_close(previous_on_close, disconnected)
        finally:
            if not released:
                released = True
                runtime.release()

    response._on_close = _on_close_with_release


async def _execute_tracked_inference(
    runtime: GatewayRuntime,
    call: Callable[[], Awaitable[Response]],
) -> Response:
    runtime.acquire()
    handed_off = False
    try:
        response = await call()
        if isinstance(response, SafeStreamingResponse):
            _chain_runtime_release(response, runtime)
            handed_off = True
        return response
    finally:
        if not handed_off:
            runtime.release()


def _sync_app_state(app: FastAPI, runtime: GatewayRuntime) -> None:
    app.state.runtime = runtime
    app.state.config = runtime.config
    app.state.catalog = runtime.catalog
    app.state.ledger = runtime.ledger
    app.state.http_client = runtime.http_client
    app.state.telemetry = runtime.telemetry
    app.state.router = runtime.router


def create_app(
    *,
    config: GatewayConfig | None = None,
    config_path: Path | str = Path("gateway.yaml"),
    env_path: Path | str | None = Path(".env"),
    transport: httpx.AsyncBaseTransport | None = None,
    semantic_embedder: Callable[[str], Awaitable[Sequence[float] | None]] | None = None,
    mcp_oauth_jwks_cache: JwksKeyCache | None = None,
) -> FastAPI:
    """Create a hardened minusgateway FastAPI ASGI application."""
    resolved_config = config or load_config(config_path=config_path, env_path=env_path)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        registry = (
            ProviderRegistry(specs=resolved_config.providers)
            if resolved_config.providers
            else ProviderRegistry.builtin()
        )
        event_bus = GatewayEventBus()
        metrics = GatewayMetrics()
        db_lock = SqliteProcessLock(resolved_config.server.sqlite_path)
        if not db_lock.acquire():
            logger.warning(
                "Another minusgateway process holds SQLite lock %s; concurrent writers may contend.",
                db_lock.lock_path,
            )
        batch_worker = BatchWorkerManager()
        ledger = QuotaLedger(
            sqlite_path=resolved_config.server.sqlite_path,
            event_bus=event_bus,
        )
        ledger.apply_runtime_overrides_sync(resolved_config)
        max_connections = max(1, int(resolved_config.server.http_max_connections))
        http_client = build_hardened_async_client(
            timeout=httpx.Timeout(
                connect=10.0,
                read=resolved_config.server.request_timeout_seconds,
                write=30.0,
                pool=10.0,
            ),
            allow_local=resolved_config.server.allow_local_providers,
            allowed_cidrs=resolved_config.server.allowed_local_cidrs,
            gateway_port=resolved_config.server.port,
            max_connections=max_connections,
            max_keepalive_connections=min(256, max_connections),
            transport=transport,
        )
        catalog = ModelCatalog(
            ttl_seconds=resolved_config.server.catalog_ttl_seconds,
            fetch_timeout_seconds=resolved_config.server.catalog_fetch_timeout_seconds,
            registry=registry,
        )
        telemetry = TelemetryRecorder(
            resolved_config.langfuse,
            known_secrets=_collect_known_secrets(resolved_config),
            metrics=metrics,
            allow_local=resolved_config.server.allow_local_providers,
            gateway_port=resolved_config.server.port,
            allowed_cidrs=resolved_config.server.allowed_local_cidrs,
            otlp_traces_endpoint=resolved_config.server.otel_otlp_traces_endpoint,
        )
        response_cache = ExactResponseCache(
            max_entries=resolved_config.server.response_cache_max_entries,
            ttl_seconds=resolved_config.server.response_cache_ttl_seconds,
            max_entry_bytes=resolved_config.server.response_cache_max_entry_bytes,
        )
        semantic_cache: SemanticResponseCache | None = None
        if resolved_config.server.semantic_cache_enabled:
            semantic_cache = SemanticResponseCache(
                similarity_threshold=resolved_config.server.semantic_cache_similarity_threshold,
                max_entries=resolved_config.server.semantic_cache_max_entries,
                per_tenant_max_entries=resolved_config.server.semantic_cache_per_tenant_max_entries,
                ttl_seconds=resolved_config.server.semantic_cache_ttl_seconds,
                min_query_chars=resolved_config.server.semantic_cache_min_query_chars,
                known_secrets=_collect_known_secrets(resolved_config),
            )
        pricing_table = PricingTable(resolved_config.model_pricing)
        known_secrets = _collect_known_secrets(resolved_config)
        trace_replay: TraceReplayRecorder | None = None
        if resolved_config.server.trace_replay_enabled:
            trace_replay = TraceReplayRecorder(
                max_entries=resolved_config.server.trace_replay_max_entries,
                success_sample_rate=resolved_config.server.trace_replay_success_sample_rate,
                error_sample_rate=resolved_config.server.trace_replay_error_sample_rate,
                jsonl_path=resolved_config.server.trace_replay_jsonl_path or None,
                known_secrets=known_secrets,
            )
        guardrails = (
            DeclarativeGuardrails(resolved_config.guardrails_policy)
            if resolved_config.guardrails_policy is not None
            else None
        )
        webhook_dispatcher: BudgetWebhookDispatcher | None = None
        if resolved_config.server.budget_webhook_url:
            webhook_dispatcher = BudgetWebhookDispatcher(
                resolved_config.server.budget_webhook_url,
                signing_secret=resolved_config.server.budget_webhook_signing_secret,
                require_signing_secret=resolved_config.server.budget_webhook_require_signing_secret,
                cooldown_seconds=resolved_config.server.budget_webhook_cooldown_seconds,
                allow_local=resolved_config.server.allow_local_providers,
                allowed_cidrs=resolved_config.server.allowed_local_cidrs,
                gateway_port=resolved_config.server.port,
                known_secrets=known_secrets,
            )
        mcp_specs = list(resolved_config.mcp_servers.values())
        mcp_proxy = McpProxy(
            mcp_specs,
            allowed_cidrs=resolved_config.server.allowed_local_cidrs,
            gateway_port=resolved_config.server.port,
        )
        mcp_auth_tokens: dict[str, str] = {}
        if mcp_specs:
            auth_var_names = tuple(
                dict.fromkeys(spec.auth_env_var for spec in mcp_specs if spec.auth_env_var)
            )
            if auth_var_names:
                resolved_env_path = Path(env_path) if env_path is not None else None
                mcp_env = merge_env(resolved_env_path, extra_runtime_vars=auth_var_names)
                for spec in mcp_specs:
                    if spec.auth_env_var and mcp_env.get(spec.auth_env_var):
                        mcp_auth_tokens[spec.slug] = mcp_env[spec.auth_env_var]
        runtime: GatewayRuntime | None = None
        try:
            await catalog.ensure_fresh(resolved_config.accounts, http_client)
            await telemetry.start()
            router = GatewayRouter(
                config=resolved_config,
                catalog=catalog,
                ledger=ledger,
                http_client=http_client,
                telemetry=telemetry,
                registry=registry,
                event_bus=event_bus,
                metrics=metrics,
                response_cache=response_cache,
                semantic_cache=semantic_cache,
                semantic_embedder=semantic_embedder,
                pricing_table=pricing_table,
                trace_replay=trace_replay,
                guardrails=guardrails,
                webhook_dispatcher=webhook_dispatcher,
            )
            key_store = ClientKeyStore(
                client_keys=resolved_config.client_keys,
                admin_keys=resolved_config.admin_keys,
                allow_loopback_admin_fallback=is_loopback_bind_host(resolved_config.server.host),
                dynamic_lookup=ledger.verify_and_record_dynamic_token_sync,
                dynamic_touch=ledger.touch_api_token_last_used,
                dynamic_status_check=ledger.get_dynamic_token_state_sync,
            )
            key_store.load_dynamic_tokens(ledger.load_active_tokens_sync())
            recovered_batches = await batch_worker.recover_interrupted_batches(ledger)
            if recovered_batches:
                logger.warning(
                    "Recovered %d interrupted batch job(s) on startup.",
                    len(recovered_batches),
                )
            runtime = GatewayRuntime(
                config=resolved_config,
                registry=registry,
                catalog=catalog,
                ledger=ledger,
                http_client=http_client,
                telemetry=telemetry,
                router=router,
                event_bus=event_bus,
                metrics=metrics,
                key_store=key_store,
                response_cache=response_cache,
                semantic_cache=semantic_cache,
                semantic_embedder=semantic_embedder,
                pricing_table=pricing_table,
                mcp_proxy=mcp_proxy,
                mcp_auth_tokens=mcp_auth_tokens,
                mcp_oauth_jwks_cache=mcp_oauth_jwks_cache,
                batch_worker=batch_worker,
                db_lock=db_lock,
                trace_replay=trace_replay,
                webhook_dispatcher=webhook_dispatcher,
            )
            _sync_app_state(app, runtime)
            try:
                yield
            finally:
                runtime.shutting_down = True
                _notify_sse_shutdown(event_bus)
                for task in tuple(runtime.batch_tasks):
                    if not task.done():
                        task.cancel()
                if runtime.batch_tasks:
                    await asyncio.gather(*tuple(runtime.batch_tasks), return_exceptions=True)
                await runtime.wait_drained(
                    timeout=min(25.0, resolved_config.server.request_timeout_seconds)
                )
                if webhook_dispatcher is not None:
                    await webhook_dispatcher.aclose()
                await catalog.aclose()
                await telemetry.aclose(timeout=5.0, final_exit=True)
                await http_client.aclose()
                ledger.close()
                db_lock.release()
        except BaseException:
            if runtime is None:
                if webhook_dispatcher is not None:
                    await webhook_dispatcher.aclose()
                await catalog.aclose()
                await telemetry.aclose(timeout=1.0, final_exit=True)
                await http_client.aclose()
                ledger.close()
                db_lock.release()
            raise

    app = FastAPI(
        title="minusgateway",
        version=__version__,
        description="Unified OpenAI-compatible multi-key pooling gateway",
        lifespan=lifespan,
    )
    app.state.config = resolved_config

    app.add_middleware(
        MaxBodySizeMiddleware,
        max_body_bytes=resolved_config.server.max_request_body_bytes,
    )
    app.add_middleware(RequestIDMiddleware)
    if resolved_config.server.cors_origins:
        cors_origins = list(resolved_config.server.cors_origins)
        app.add_middleware(
            CORSMiddleware,
            allow_origins=cors_origins,
            allow_credentials="*" not in cors_origins,
            allow_methods=["*"],
            allow_headers=["*"],
        )

    @app.exception_handler(StarletteHTTPException)
    async def http_exception_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        if isinstance(exc.detail, dict) and "error" in exc.detail:
            return JSONResponse(
                status_code=exc.status_code,
                content=exc.detail,
                headers=exc.headers,
            )
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "error": {
                    "message": str(exc.detail),
                    "type": "invalid_request_error",
                    "code": f"http_{exc.status_code}",
                }
            },
            headers=exc.headers,
        )

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request,
        exc: RequestValidationError,
    ) -> JSONResponse:
        parts: list[str] = []
        for err in exc.errors()[:5]:
            loc = ".".join(str(part) for part in err.get("loc", ()))
            msg = str(err.get("msg", "Invalid value"))
            parts.append(f"{loc}: {msg}" if loc else msg)
        return JSONResponse(
            status_code=422,
            content={
                "error": {
                    "message": "; ".join(parts) or "Request validation failed.",
                    "type": "invalid_request_error",
                    "code": "validation_error",
                }
            },
        )

    async def _render_web_index() -> Response:
        content = _read_web_asset("index.html")
        if content is None:
            raise HTTPException(
                status_code=404,
                detail={
                    "error": {
                        "message": "Web console index asset not found.",
                        "type": "not_found_error",
                        "code": "web_asset_missing",
                    }
                },
            )
        return HTMLResponse(
            content=content.decode("utf-8"),
            headers=_WEB_SECURITY_HEADERS,
        )

    for _ui_route in _WEB_UI_ROUTES:
        app.add_api_route(
            _ui_route,
            _render_web_index,
            methods=["GET"],
            include_in_schema=False,
        )

    @app.get("/ui/fonts/{font_name}", include_in_schema=False)
    async def web_console_font(font_name: str) -> Response:
        return _serve_web_static(font_name, _WEB_FONTS, _read_web_font)

    @app.get("/ui/{asset_name}", include_in_schema=False)
    async def web_console_asset(asset_name: str) -> Response:
        return _serve_web_static(asset_name, _WEB_ASSETS, _read_web_asset)

    @app.get("/livez")
    async def livez() -> dict[str, Any]:
        return {"status": "alive", "version": __version__}

    @app.get("/readyz")
    async def readyz(request: Request) -> JSONResponse:
        runtime: GatewayRuntime | None = getattr(request.app.state, "runtime", None)
        if runtime is None or runtime.shutting_down:
            return JSONResponse(
                status_code=503,
                content={"status": "shutting_down" if runtime is not None else "not_initialized"},
            )
        if not any(acc.enabled for acc in runtime.config.accounts):
            return JSONResponse(
                status_code=503,
                content={"status": "not_ready", "reason": "no_enabled_accounts"},
            )
        return JSONResponse(
            status_code=200,
            content={"status": "ready", "active_requests": runtime.active_requests},
        )

    @app.get("/health")
    async def health(
        request: Request,
        authorization: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None),
    ) -> dict[str, Any]:
        principal = await asyncio.to_thread(
            try_verify_gateway_key,
            request,
            authorization,
            x_api_key,
        )
        if principal is None:
            return {"status": "ok", "version": __version__}

        runtime: GatewayRuntime = request.app.state.runtime
        cfg = runtime.config
        allowed_providers_set = (
            set(principal.allowed_providers)
            if principal.allowed_providers is not None
            else None
        )
        providers: dict[str, int] = {}
        for acc in cfg.accounts:
            if acc.enabled and (allowed_providers_set is None or acc.provider in allowed_providers_set):
                providers[acc.provider] = providers.get(acc.provider, 0) + 1
        visible_degraded = (
            [item for item in cfg.degraded_providers if item.provider in allowed_providers_set]
            if allowed_providers_set is not None
            else cfg.degraded_providers
        )
        catalog_payload = runtime.catalog.list_openai_payload(
            cfg.accounts,
            [],
            allowed_models=principal.allowed_models,
            allowed_providers=principal.allowed_providers,
            config=cfg,
        )
        known_secrets = _collect_known_secrets(cfg)
        include_admin_telemetry = principal.role == "admin" or not cfg.server.strict_admin_telemetry
        health_payload: dict[str, Any] = {
            "status": "ok",
            "version": __version__,
            "role": principal.role,
            "providers": providers,
            "catalog_model_count": len(catalog_payload["data"]),
        }
        if include_admin_telemetry:
            health_payload["degraded_providers"] = _serialize_degraded_providers(
                visible_degraded,
                known_secrets=known_secrets,
            )
            health_payload["uptime_seconds"] = round(
                max(0.0, time.monotonic() - runtime.metrics.started_at), 2
            )
            health_payload["requests_total"] = runtime.metrics.total_requests
            health_payload["failovers_total"] = runtime.metrics.total_failovers
            health_payload["active_requests"] = runtime.active_requests
            health_payload["langfuse_enabled"] = runtime.telemetry.enabled
        if (
            principal.allowed_models is not None
            or principal.allowed_providers is not None
            or principal.rpm_limit is not None
            or principal.rpd_limit is not None
            or principal.max_tokens_budget is not None
        ):
            health_payload["token_constraints"] = {
                "allowed_models": list(principal.allowed_models) if principal.allowed_models is not None else None,
                "allowed_providers": (
                    list(principal.allowed_providers) if principal.allowed_providers is not None else None
                ),
                "rpm_limit": principal.rpm_limit,
                "rpd_limit": principal.rpd_limit,
                "max_tokens_budget": principal.max_tokens_budget,
            }
        return health_payload

    @app.get("/metrics")
    async def prometheus_metrics(
        request: Request,
        principal: ClientPrincipal = Depends(verify_gateway_key),
    ) -> Response:
        runtime: GatewayRuntime = request.app.state.runtime
        if runtime.config.server.strict_admin_telemetry and principal.role != "admin":
            raise HTTPException(
                status_code=403,
                detail={
                    "error": {
                        "message": "Admin privileges required for this endpoint.",
                        "type": "authentication_error",
                        "code": "admin_required",
                    }
                },
            )
        if not runtime.config.server.metrics_enabled:
            raise HTTPException(
                status_code=404,
                detail={
                    "error": {
                        "message": "Metrics endpoint is disabled.",
                        "type": "invalid_request_error",
                        "code": "metrics_disabled",
                    }
                },
            )
        payload, content_type = runtime.metrics.render_prometheus()
        return Response(content=payload, media_type=content_type)

    @app.get("/v1/models")
    async def list_models(
        request: Request,
        refresh: bool = Query(default=False),
        principal: ClientPrincipal = Depends(verify_gateway_key),
    ) -> dict[str, Any]:
        runtime: GatewayRuntime = request.app.state.runtime
        force_refresh = refresh and (principal.role == "admin")
        return await runtime.router.list_models_payload(
            refresh=force_refresh,
            allowed_models=principal.allowed_models,
            allowed_providers=principal.allowed_providers,
        )

    @app.get("/v1/models/{model_id:path}")
    async def get_model(
        model_id: str,
        request: Request,
        refresh: bool = Query(default=False),
        principal: ClientPrincipal = Depends(verify_gateway_key),
    ) -> dict[str, Any]:
        if not model_id.strip():
            return await list_models(request=request, refresh=refresh, principal=principal)
        runtime: GatewayRuntime = request.app.state.runtime
        if refresh and principal.role == "admin":
            await runtime.catalog.ensure_fresh(
                runtime.config.accounts,
                runtime.http_client,
                force=True,
            )
        entry = runtime.catalog.get_model(
            model_id,
            runtime.config.accounts,
            allowed_models=principal.allowed_models,
            allowed_providers=principal.allowed_providers,
            config=runtime.config,
        )
        if entry is None:
            if (
                principal.allowed_models is not None or principal.allowed_providers is not None
            ) and runtime.catalog.get_model(model_id, runtime.config.accounts) is not None:
                raise HTTPException(
                    status_code=403,
                    detail={
                        "error": {
                            "message": "API token is not allowed to access this model.",
                            "type": "permission_error",
                            "code": "model_not_allowed",
                        }
                    },
                )
            safe_model = scrub_secrets(
                model_id.strip()[:200],
                known_secrets=_collect_known_secrets(runtime.config),
            )
            raise HTTPException(
                status_code=404,
                detail={
                    "error": {
                        "message": f"Model '{safe_model}' not found.",
                        "type": "invalid_request_error",
                        "code": "model_not_found",
                    }
                },
            )
        return entry

    @app.get("/v1/quotas", dependencies=[Depends(verify_admin_key)])
    async def get_quotas(request: Request) -> dict[str, Any]:
        runtime: GatewayRuntime = request.app.state.runtime
        cfg = runtime.config
        snap = await runtime.ledger.snapshot(cfg, catalog=runtime.catalog)
        known_secrets = _collect_known_secrets(cfg)
        snap["degraded_providers"] = _serialize_degraded_providers(
            cfg.degraded_providers,
            known_secrets=known_secrets,
        )
        snap["model_latencies"] = {
            model_id: runtime.metrics.model_latency_summary(model_id)
            for model_id in snap.get("pooled_models", {})
        }
        snap["uptime_seconds"] = round(max(0.0, time.monotonic() - runtime.metrics.started_at), 2)
        snap["requests_total"] = runtime.metrics.total_requests
        snap["failovers_total"] = runtime.metrics.total_failovers
        return snap

    @app.get("/v1/tokens", dependencies=[Depends(verify_admin_key)])
    async def list_tokens(request: Request) -> dict[str, Any]:
        runtime: GatewayRuntime = request.app.state.runtime
        return {"object": "list", "data": await runtime.ledger.list_api_tokens()}

    @app.post("/v1/tokens", status_code=201)
    async def create_token(
        request: Request,
        principal: ClientPrincipal = Depends(verify_admin_key),
    ) -> dict[str, Any]:
        parsed = _parse_create_token_payload(await _parse_json_object(request))
        runtime: GatewayRuntime = request.app.state.runtime
        try:
            created = await runtime.ledger.create_api_token(
                name=parsed["name"],
                role=parsed["role"],
                lifetime_kind=parsed["lifetime"],
                ttl_seconds=parsed["ttl_seconds"],
                created_by=principal.key_id,
                allowed_models=parsed["allowed_models"],
                allowed_providers=parsed["allowed_providers"],
                allowed_mcp_tools=parsed["allowed_mcp_tools"],
                dlp_enabled=parsed["dlp_enabled"],
                rpm_limit=parsed["rpm_limit"],
                rpd_limit=parsed["rpd_limit"],
                max_tokens_budget=parsed["max_tokens_budget"],
                max_usd_budget=parsed["max_usd_budget"],
                metadata=parsed["metadata"],
            )
        except ValueError as exc:
            raise _validation_error(str(exc)) from exc
        auth_record = created.pop("_auth_record", None)
        if isinstance(auth_record, dict):
            runtime.key_store.register_dynamic_token(**auth_record)
        await runtime.ledger.record_admin_audit(
            actor=principal.key_id,
            action="token.create",
            target=str(created.get("token_id") or ""),
            detail={
                "name": parsed["name"],
                "role": parsed["role"],
                "lifetime": parsed["lifetime"],
                "max_usd_budget": parsed["max_usd_budget"],
                "allowed_mcp_tools": parsed["allowed_mcp_tools"],
                "dlp_enabled": parsed["dlp_enabled"],
            },
            known_secrets=_collect_known_secrets(runtime.config),
        )
        created["warning"] = "Copy this token now; it will not be shown again."
        return created

    @app.delete("/v1/tokens/{token_id}")
    async def delete_token(
        token_id: str,
        request: Request,
        principal: ClientPrincipal = Depends(verify_admin_key),
    ) -> dict[str, Any]:
        clean_token_id = token_id.strip()
        if not clean_token_id:
            raise _validation_error("Token ID must not be blank.")
        runtime: GatewayRuntime = request.app.state.runtime
        revoked = await runtime.ledger.revoke_api_token(
            clean_token_id,
            revoked_by=principal.key_id,
        )
        if revoked is None:
            raise HTTPException(
                status_code=404,
                detail={
                    "error": {
                        "message": "Token not found.",
                        "type": "invalid_request_error",
                        "code": "token_not_found",
                    }
                },
            )
        runtime.key_store.revoke_dynamic_token(
            clean_token_id,
            revoked_at=revoked.get("revoked_at"),
        )
        await runtime.ledger.record_admin_audit(
            actor=principal.key_id,
            action="token.revoke",
            target=clean_token_id,
            detail={"revoked_at": revoked.get("revoked_at")},
            known_secrets=_collect_known_secrets(runtime.config),
        )
        return {
            "revoked": True,
            "token_id": clean_token_id,
            "revoked_at": revoked.get("revoked_at"),
            "token": revoked,
        }

    @app.get(
        "/v1/events",
        response_class=EventSourceResponse,
        dependencies=[Depends(verify_admin_key)],
    )
    async def stream_events(
        request: Request,
        last_event_id: str | None = Header(default=None, alias="Last-Event-ID"),
        tail: int = Query(default=50, ge=0, le=500),
        provider: str | None = Query(default=None),
        follow: bool = Query(default=True),
        max_events: int | None = Query(default=None, ge=1, le=500),
    ) -> AsyncIterator[ServerSentEvent]:
        runtime: GatewayRuntime = request.app.state.runtime
        provider_filter = provider.strip() or None if provider is not None else None
        parsed_last_id = _parse_last_event_id(last_event_id)
        if parsed_last_id is not None and parsed_last_id >= runtime.event_bus.next_seq:
            parsed_last_id = None
        sub = runtime.event_bus.subscribe(provider_filter=provider_filter)
        replayed = runtime.event_bus.replay(
            last_event_id=parsed_last_id,
            tail=tail,
            provider_filter=provider_filter,
        )

        emitted = 0
        last_seq = parsed_last_id or 0
        try:
            for ev in replayed:
                yield ServerSentEvent(id=str(ev.seq_id), event=ev.event_type, data=ev.to_dict())
                emitted += 1
                last_seq = max(last_seq, ev.seq_id)
                if max_events is not None and emitted >= max_events:
                    return

            if not follow or runtime.shutting_down:
                return

            while True:
                if runtime.shutting_down or await request.is_disconnected():
                    return
                try:
                    live_ev = await asyncio.wait_for(sub.queue.get(), timeout=1.0)
                except TimeoutError:
                    continue
                if live_ev is None:
                    return
                if live_ev.seq_id <= last_seq:
                    continue
                yield ServerSentEvent(
                    id=str(live_ev.seq_id), event=live_ev.event_type, data=live_ev.to_dict()
                )
                emitted += 1
                last_seq = live_ev.seq_id
                if max_events is not None and emitted >= max_events:
                    return
        finally:
            runtime.event_bus.unsubscribe(sub)

    @app.patch("/v1/slots/{account_id}")
    async def patch_slot(
        account_id: str,
        request: Request,
        principal: ClientPrincipal = Depends(verify_admin_key),
    ) -> dict[str, Any]:
        payload = await _parse_json_object(request)
        runtime: GatewayRuntime = request.app.state.runtime
        raw_enabled = payload.get("enabled") if "enabled" in payload else None
        raw_priority = payload.get("priority") if "priority" in payload else None
        try:
            updated = await runtime.ledger.set_slot_override(
                config=runtime.config,
                account_id=account_id,
                enabled=raw_enabled,
                priority=raw_priority,
            )
        except ValueError as exc:
            raise _validation_error(str(exc)) from exc
        if updated is None:
            raise HTTPException(
                status_code=404,
                detail={
                    "error": {
                        "message": f"Account slot '{account_id}' not found.",
                        "type": "not_found_error",
                        "code": "slot_not_found",
                    }
                },
            )
        await runtime.ledger.record_admin_audit(
            actor=principal.key_id,
            action="slot.update",
            target=account_id,
            detail={"enabled": raw_enabled, "priority": raw_priority},
            known_secrets=_collect_known_secrets(runtime.config),
        )
        return updated

    @app.put("/v1/limits")
    async def put_limits(
        request: Request,
        principal: ClientPrincipal = Depends(verify_admin_key),
    ) -> dict[str, Any]:
        payload = await _parse_json_object(request)
        runtime: GatewayRuntime = request.app.state.runtime
        raw_provider = payload.get("provider")
        try:
            updated = await runtime.ledger.set_limit_override(
                config=runtime.config,
                provider=raw_provider if isinstance(raw_provider, str) else "",
                model=payload.get("model"),
                rpm=payload.get("rpm"),
                tpm=payload.get("tpm"),
                rpd=payload.get("rpd"),
            )
        except ValueError as exc:
            raise _validation_error(str(exc)) from exc
        await runtime.ledger.record_admin_audit(
            actor=principal.key_id,
            action="limits.update",
            target=f"{updated.get('provider')}:{updated.get('model') or '*'}",
            detail={"rpm": updated.get("rpm"), "tpm": updated.get("tpm"), "rpd": updated.get("rpd")},
            known_secrets=_collect_known_secrets(runtime.config),
        )
        return updated

    @app.post("/v1/circuits/reset")
    async def reset_circuits(
        request: Request,
        principal: ClientPrincipal = Depends(verify_admin_key),
    ) -> dict[str, int]:
        raw_body = await request.body()
        payload: dict[str, Any] = {}
        if raw_body.strip():
            payload = await _parse_json_object(request)
        for field_name in ("provider", "quota_group", "model"):
            if field_name in payload and payload[field_name] is not None and not isinstance(payload[field_name], str):
                raise _validation_error(f"{field_name} must be a string or null.")
        runtime: GatewayRuntime = request.app.state.runtime
        res = await runtime.ledger.reset_circuit_breakers(
            provider=payload.get("provider"),
            quota_group=payload.get("quota_group"),
            model=payload.get("model"),
            known_providers=runtime.config.providers.keys(),
        )
        await runtime.ledger.record_admin_audit(
            actor=principal.key_id,
            action="circuits.reset",
            target=str(payload.get("provider") or "all"),
            detail={"quota_group": payload.get("quota_group"), "model": payload.get("model"), **res},
            known_secrets=_collect_known_secrets(runtime.config),
        )
        return res

    @app.get("/v1/audit", dependencies=[Depends(verify_admin_key)])
    async def get_audit_log(
        request: Request,
        limit: int = Query(default=100, ge=1, le=500),
    ) -> dict[str, Any]:
        runtime: GatewayRuntime = request.app.state.runtime
        entries = await runtime.ledger.list_admin_audit(limit=limit)
        chain = await runtime.ledger.verify_admin_audit_chain()
        return {"object": "list", "data": entries, "chain": chain}

    @app.get("/v1/cache/stats", dependencies=[Depends(verify_admin_key)])
    async def get_cache_stats(request: Request) -> dict[str, Any]:
        runtime: GatewayRuntime = request.app.state.runtime
        stats = runtime.response_cache.stats() if runtime.response_cache is not None else {}
        return {"enabled": runtime.config.server.response_cache_enabled, **stats}

    @app.post("/v1/cache/clear")
    async def clear_cache(
        request: Request,
        principal: ClientPrincipal = Depends(verify_admin_key),
    ) -> dict[str, Any]:
        runtime: GatewayRuntime = request.app.state.runtime
        if runtime.response_cache is not None:
            runtime.response_cache.clear()
        await runtime.ledger.record_admin_audit(
            actor=principal.key_id,
            action="cache.clear",
            target="response_cache",
            detail={},
            known_secrets=_collect_known_secrets(runtime.config),
        )
        return {"cleared": True}

    def _wrap_translated_stream(
        upstream_resp: SafeStreamingResponse,
        translator: Any,
    ) -> SafeStreamingResponse:
        async def _translated_iter() -> AsyncIterator[bytes]:
            body_iter = upstream_resp.body_iterator
            try:
                async for chunk in body_iter:
                    raw = chunk if isinstance(chunk, bytes) else str(chunk).encode("utf-8")
                    for event_bytes in translator.feed_sse_bytes(raw):
                        yield event_bytes
                for tail_bytes in translator.finish():
                    yield tail_bytes
            finally:
                aclose = getattr(body_iter, "aclose", None)
                if callable(aclose):
                    try:
                        await aclose()
                    except Exception:
                        pass

        headers = {
            k: v
            for k, v in upstream_resp.headers.items()
            if k.lower() not in ("content-length", "content-encoding")
        }
        return SafeStreamingResponse(
            _translated_iter(),
            on_close=upstream_resp._on_close,
            status_code=upstream_resp.status_code,
            media_type="text/event-stream",
            headers=headers,
        )

    @app.post("/v1/messages")
    async def anthropic_messages(
        request: Request,
        principal: ClientPrincipal = Depends(verify_gateway_key),
    ) -> Response:
        _reject_forwarding_loop(request)
        raw_payload = await _parse_json_object(request)
        try:
            chat_payload = anthropic_to_chat_request(raw_payload)
        except ValueError as exc:
            raise _validation_error(str(exc)) from exc
        requested_model = str(raw_payload.get("model") or "")
        runtime: GatewayRuntime = request.app.state.runtime
        resp = await _execute_tracked_inference(
            runtime,
            lambda: runtime.router.handle_chat_completions(
                chat_payload,
                request=request,
                principal=principal,
            ),
        )
        if isinstance(resp, SafeStreamingResponse):
            return _wrap_translated_stream(resp, ChatToAnthropicStreamTranslator(requested_model))
        if isinstance(resp, JSONResponse) and resp.status_code == 200:
            body_obj = json.loads(bytes(resp.body).decode("utf-8"))
            translated = chat_to_anthropic_response(body_obj, requested_model)
            return JSONResponse(
                content=translated,
                status_code=200,
                headers={k: v for k, v in resp.headers.items() if k.lower() != "content-length"},
            )
        return resp

    @app.post("/v1/responses")
    async def openai_responses(
        request: Request,
        principal: ClientPrincipal = Depends(verify_gateway_key),
    ) -> Response:
        _reject_forwarding_loop(request)
        raw_payload = await _parse_json_object(request)
        try:
            chat_payload = responses_to_chat_request(raw_payload)
        except ValueError as exc:
            raise _validation_error(str(exc)) from exc
        requested_model = str(raw_payload.get("model") or "")
        runtime: GatewayRuntime = request.app.state.runtime
        resp = await _execute_tracked_inference(
            runtime,
            lambda: runtime.router.handle_chat_completions(
                chat_payload,
                request=request,
                principal=principal,
            ),
        )
        if isinstance(resp, SafeStreamingResponse):
            return _wrap_translated_stream(resp, ChatToResponsesStreamTranslator(requested_model))
        if isinstance(resp, JSONResponse) and resp.status_code == 200:
            body_obj = json.loads(bytes(resp.body).decode("utf-8"))
            translated = chat_to_responses_response(body_obj, requested_model)
            return JSONResponse(
                content=translated,
                status_code=200,
                headers={k: v for k, v in resp.headers.items() if k.lower() != "content-length"},
            )
        return resp

    @app.post("/v1/rerank")
    async def rerank(
        request: Request,
        principal: ClientPrincipal = Depends(verify_gateway_key),
    ) -> Response:
        _reject_forwarding_loop(request)
        payload = await _parse_json_object(request)
        runtime: GatewayRuntime = request.app.state.runtime
        return await _execute_tracked_inference(
            runtime,
            lambda: runtime.router.handle_rerank(payload, request=request, principal=principal),
        )

    @app.post("/v1/images/generations")
    async def images_generations(
        request: Request,
        principal: ClientPrincipal = Depends(verify_gateway_key),
    ) -> Response:
        _reject_forwarding_loop(request)
        payload = await _parse_json_object(request)
        runtime: GatewayRuntime = request.app.state.runtime
        return await _execute_tracked_inference(
            runtime,
            lambda: runtime.router.handle_images_generations(payload, request=request, principal=principal),
        )

    @app.post("/v1/audio/transcriptions")
    async def audio_transcriptions(
        request: Request,
        principal: ClientPrincipal = Depends(verify_gateway_key),
    ) -> Response:
        _reject_forwarding_loop(request)
        form = await request.form()
        raw_model = form.get("model")
        upload = form.get("file")
        if not isinstance(raw_model, str) or not raw_model.strip():
            raise _validation_error("Missing required form field 'model'.")
        if upload is None or not hasattr(upload, "read"):
            raise _validation_error("Missing required multipart upload field 'file'.")
        file_bytes = await upload.read()
        if not file_bytes:
            raise _validation_error("Uploaded audio file must not be empty.")
        form_fields = {
            str(k): str(v)
            for k, v in form.items()
            if k not in ("model", "file") and isinstance(v, str)
        }
        runtime: GatewayRuntime = request.app.state.runtime
        return await _execute_tracked_inference(
            runtime,
            lambda: runtime.router.handle_audio_transcriptions(
                model=raw_model,
                file_bytes=file_bytes,
                filename=str(getattr(upload, "filename", "audio.wav") or "audio.wav"),
                content_type=str(getattr(upload, "content_type", "application/octet-stream") or "application/octet-stream"),
                form_fields=form_fields,
                request=request,
                principal=principal,
            ),
        )

    def _batch_scope_filters(principal: ClientPrincipal) -> tuple[str | None, str | None]:
        """Derive fail-closed (org_id, created_by) DB predicates from authenticated principal."""
        if principal.scope_role == "platform_admin":
            return None, None
        if principal.role == "admin" or principal.scope_role == "org_admin":
            return principal.org_id, None
        return principal.org_id, principal.key_id

    async def _run_batch_job(
        runtime: GatewayRuntime,
        batch_id: str,
        endpoint: str,
        model: str,
        items: list[dict[str, Any]],
        principal: ClientPrincipal,
    ) -> None:
        results: list[dict[str, Any]] = []
        completed_count = 0
        failed_count = 0
        known_secrets = _collect_known_secrets(runtime.config)
        await runtime.ledger.update_batch_job(batch_id, status="in_progress")
        runtime.acquire()

        async def _execute_item(item: dict[str, Any]) -> dict[str, Any]:
            raw_body = item.get("body")
            body: dict[str, Any] = raw_body if isinstance(raw_body, dict) else {}
            req_payload = {**body, "model": str(body.get("model") or model), "stream": False}
            try:
                resp: JSONResponse | SafeStreamingResponse
                if endpoint == "/v1/embeddings":
                    resp = await runtime.router.handle_embeddings(req_payload, principal=principal)
                else:
                    resp = await runtime.router.handle_chat_completions(req_payload, principal=principal)
                if not isinstance(resp, JSONResponse):
                    raise TypeError("Batch request unexpectedly returned a streaming response.")
                parsed = json.loads(bytes(resp.body).decode("utf-8"))
                return {"status_code": resp.status_code, "response": parsed}
            except HTTPException as exc:
                return {"status_code": exc.status_code, "error": exc.detail}

        try:
            results = await runtime.batch_worker.run_batch_items(
                batch_id,
                items,
                _execute_item,
                known_secrets=known_secrets,
            )
            for entry in results:
                sc = int(entry.get("status_code") or 500)
                if 200 <= sc < 300:
                    completed_count += 1
                elif not entry.get("cancelled"):
                    failed_count += 1
            if runtime.batch_worker.is_cancelled(batch_id):
                final_status = "cancelled"
            else:
                final_status = "completed" if failed_count < len(items) or not items else "failed"
            await runtime.ledger.update_batch_job(
                batch_id,
                status=final_status,
                results=results,
                completed_requests=completed_count,
                failed_requests=failed_count,
                completed=True,
            )
        except asyncio.CancelledError:
            await runtime.ledger.update_batch_job(
                batch_id,
                status="cancelled",
                results=results,
                completed_requests=completed_count,
                failed_requests=failed_count,
                completed=True,
            )
            raise
        finally:
            runtime.release()
            runtime.batch_worker.clear_cancel(batch_id)

    @app.post("/v1/batches", status_code=202)
    async def create_batch(
        request: Request,
        principal: ClientPrincipal = Depends(verify_gateway_key),
    ) -> dict[str, Any]:
        _reject_forwarding_loop(request)
        payload = await _parse_json_object(request)
        endpoint = str(payload.get("endpoint") or "/v1/chat/completions").strip()
        if endpoint not in ("/v1/chat/completions", "/v1/embeddings"):
            raise _validation_error("endpoint must be '/v1/chat/completions' or '/v1/embeddings'.")
        items = payload.get("requests")
        if not isinstance(items, list) or not items or len(items) > 100:
            raise _validation_error("requests must be a non-empty list of at most 100 items.")
        if not all(isinstance(it, dict) for it in items):
            raise _validation_error("Each batch request entry must be a JSON object.")
        default_model = str(payload.get("model") or "").strip()
        raw_idem = (request.headers.get("idempotency-key") or "").strip()
        idem_key = (
            raw_idem[:128]
            if raw_idem
            else compute_batch_idempotency_key(
                endpoint,
                default_model,
                items,
                caller_id=principal.key_id,
                org_id=principal.org_id,
            )
        )
        batch_id = f"batch_{uuid.uuid4().hex[:16]}"
        runtime: GatewayRuntime = request.app.state.runtime
        job = await runtime.ledger.create_batch_job(
            batch_id=batch_id,
            endpoint=endpoint,
            model=default_model,
            requests=items,
            created_by=principal.key_id,
            org_id=principal.org_id,
            idempotency_key=idem_key,
        )
        if job.get("batch_id") == batch_id:
            task = asyncio.create_task(
                _run_batch_job(runtime, batch_id, endpoint, default_model, items, principal),
                name=f"batch-{batch_id}",
            )
            runtime.batch_tasks.add(task)
            task.add_done_callback(runtime.batch_tasks.discard)
        return job

    @app.get("/v1/batches")
    async def list_batches(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        principal: ClientPrincipal = Depends(verify_gateway_key),
    ) -> dict[str, Any]:
        runtime: GatewayRuntime = request.app.state.runtime
        org_filter, owner_filter = _batch_scope_filters(principal)
        return {
            "object": "list",
            "data": await runtime.ledger.list_batch_jobs(
                limit=limit,
                org_id=org_filter,
                created_by=owner_filter,
            ),
        }

    @app.get("/v1/batches/{batch_id}")
    async def get_batch(
        batch_id: str,
        request: Request,
        principal: ClientPrincipal = Depends(verify_gateway_key),
    ) -> dict[str, Any]:
        runtime: GatewayRuntime = request.app.state.runtime
        if not validate_batch_id(batch_id):
            raise HTTPException(
                status_code=404,
                detail={
                    "error": {
                        "message": "Batch job not found.",
                        "type": "not_found_error",
                        "code": "batch_not_found",
                    }
                },
            )
        org_filter, owner_filter = _batch_scope_filters(principal)
        job = await runtime.ledger.get_batch_job(
            batch_id,
            org_id=org_filter,
            created_by=owner_filter,
        )
        if job is None:
            raise HTTPException(
                status_code=404,
                detail={
                    "error": {
                        "message": "Batch job not found.",
                        "type": "not_found_error",
                        "code": "batch_not_found",
                    }
                },
            )
        return job

    @app.post("/v1/batches/{batch_id}/cancel")
    async def cancel_batch(
        batch_id: str,
        request: Request,
        principal: ClientPrincipal = Depends(verify_gateway_key),
    ) -> dict[str, Any]:
        runtime: GatewayRuntime = request.app.state.runtime
        if not validate_batch_id(batch_id):
            raise HTTPException(
                status_code=404,
                detail={
                    "error": {
                        "message": "Batch job not found.",
                        "type": "not_found_error",
                        "code": "batch_not_found",
                    }
                },
            )
        org_filter, owner_filter = _batch_scope_filters(principal)
        job = await runtime.ledger.get_batch_job(
            batch_id,
            org_id=org_filter,
            created_by=owner_filter,
        )
        if job is None:
            raise HTTPException(
                status_code=404,
                detail={
                    "error": {
                        "message": "Batch job not found.",
                        "type": "not_found_error",
                        "code": "batch_not_found",
                    }
                },
            )
        if job.get("status") in ("completed", "failed", "cancelled"):
            return job
        runtime.batch_worker.request_cancel(batch_id)
        updated = await runtime.ledger.update_batch_job(
            batch_id,
            status="cancelled",
            completed=True,
        )
        await runtime.ledger.record_admin_audit(
            actor=principal.key_id,
            action="batch.cancel",
            target=batch_id,
            detail={"previous_status": job.get("status"), "org_id": job.get("org_id", "")},
            known_secrets=_collect_known_secrets(runtime.config),
        )
        return updated if updated is not None else {**job, "status": "cancelled"}

    @app.get("/.well-known/oauth-protected-resource")
    async def oauth_protected_resource_metadata(request: Request) -> JSONResponse:
        runtime: GatewayRuntime = request.app.state.runtime
        srv = runtime.config.server
        if not srv.mcp_oauth_enabled:
            raise HTTPException(
                status_code=404,
                detail={"error": {"message": "MCP OAuth 2.1 RS not enabled.", "type": "not_found_error", "code": "mcp_oauth_disabled"}},
            )
        resource = srv.mcp_oauth_resource or str(request.base_url).rstrip("/")
        meta = build_protected_resource_metadata(
            resource=resource,
            authorization_servers=srv.mcp_oauth_authorization_servers,
            scopes_supported=srv.mcp_oauth_scopes_supported,
        )
        return JSONResponse(content=meta)

    @app.get("/.well-known/oauth-protected-resource/v1/mcp/{server_slug}")
    async def oauth_protected_resource_server_metadata(
        server_slug: str,
        request: Request,
    ) -> JSONResponse:
        runtime: GatewayRuntime = request.app.state.runtime
        srv = runtime.config.server
        if not srv.mcp_oauth_enabled or server_slug not in runtime.config.mcp_servers:
            raise HTTPException(
                status_code=404,
                detail={"error": {"message": "MCP OAuth metadata not found.", "type": "not_found_error", "code": "mcp_oauth_not_found"}},
            )
        base_resource = (srv.mcp_oauth_resource or str(request.base_url)).rstrip("/")
        meta = build_protected_resource_metadata(
            resource=f"{base_resource}/v1/mcp/{server_slug}",
            authorization_servers=srv.mcp_oauth_authorization_servers,
            scopes_supported=srv.mcp_oauth_scopes_supported,
        )
        return JSONResponse(content=meta)

    @app.post("/v1/mcp/{server_slug}")
    async def mcp_json_rpc(
        server_slug: str,
        request: Request,
        authorization: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None),
    ) -> Response:
        _reject_forwarding_loop(request)
        runtime: GatewayRuntime = request.app.state.runtime
        srv = runtime.config.server
        payload = await _parse_json_object(request)
        if srv.mcp_oauth_enabled:
            base_resource = (srv.mcp_oauth_resource or str(request.base_url)).rstrip("/")
            meta_url = f"{base_resource}/.well-known/oauth-protected-resource/v1/mcp/{server_slug}"
            bearer = extract_mcp_oauth_bearer(dict(request.headers))
            if bearer is None or runtime.mcp_oauth_jwks_cache is None or not srv.mcp_oauth_issuer:
                raise HTTPException(
                    status_code=401,
                    detail={"error": {"message": "Valid OAuth 2.1 Bearer token required.", "type": "authentication_error", "code": "mcp_oauth_unauthorized"}},
                    headers={"WWW-Authenticate": build_www_authenticate_header(resource_metadata_url=meta_url, error="invalid_token")},
                )
            try:
                claims = verify_rfc9068_jwt(
                    bearer,
                    jwks_cache=runtime.mcp_oauth_jwks_cache,
                    issuer=srv.mcp_oauth_issuer,
                    audience=(srv.mcp_oauth_audience or srv.mcp_oauth_resource or base_resource),
                    require_org_id=True,
                )
            except Exception as exc:
                raise HTTPException(
                    status_code=401,
                    detail={"error": {"message": "OAuth token verification failed.", "type": "authentication_error", "code": "mcp_oauth_invalid_token"}},
                    headers={"WWW-Authenticate": build_www_authenticate_header(resource_metadata_url=meta_url, error="invalid_token")},
                ) from exc
            granted_scopes = extract_oauth_token_scopes(claims.raw)
            rpc_method = str(payload.get("method") or "")
            allowed_scope, missing_scope = check_mcp_oauth_scopes(
                granted_scopes,
                required_scope=srv.mcp_oauth_required_scope,
                server_slug=server_slug,
                method=rpc_method,
            )
            if not allowed_scope:
                raise HTTPException(
                    status_code=403,
                    detail={"error": {"message": f"Missing required OAuth scope '{missing_scope}'.", "type": "permission_error", "code": "insufficient_scope"}},
                    headers={"WWW-Authenticate": build_www_authenticate_header(resource_metadata_url=meta_url, error="insufficient_scope", scope=missing_scope)},
                )
            principal = ClientPrincipal(
                key_id=f"oauth:{claims.subject}",
                role="inference",
                org_id=claims.org_id,
                team_id=claims.team_id,
                project_id=claims.project_id,
                scopes=tuple(sorted(granted_scopes)),
                jti=claims.jti,
            )
        else:
            principal = verify_gateway_key(request, authorization, x_api_key)
        if runtime.mcp_proxy is None:
            raise HTTPException(status_code=404, detail={"error": {"message": "MCP proxy not configured.", "type": "not_found_error", "code": "mcp_server_not_found"}})
        request_id = str(getattr(request.state, "request_id", "") or "")
        trace_ctx = extract_trace_context(request.headers)
        try:
            status_code, body, headers = await runtime.mcp_proxy.forward_json_rpc(
                server_slug,
                payload,
                http_client=runtime.http_client,
                auth_token=runtime.mcp_auth_tokens.get(server_slug),
                token_allowed_tools=principal.allowed_mcp_tools,
                allowed_mcp_servers=principal.allowed_mcp_servers,
                mcp_server_tools=principal.mcp_server_tools,
                schema_pin_store=runtime.mcp_schema_pins,
                request_id=request_id,
                caller_headers=dict(request.headers),
                traceparent=trace_ctx.traceparent or None,
                known_secrets=_collect_known_secrets(runtime.config),
            )
        except KeyError as exc:
            raise HTTPException(
                status_code=404,
                detail={"error": {"message": "MCP server not found.", "type": "not_found_error", "code": "mcp_server_not_found"}},
            ) from exc
        except PermissionError as exc:
            raise HTTPException(
                status_code=403,
                detail={"error": {"message": str(exc), "type": "permission_error", "code": "mcp_tool_forbidden"}},
            ) from exc
        except ValueError as exc:
            raise _validation_error(str(exc)) from exc
        return JSONResponse(content=body, status_code=status_code, headers=headers)

    @app.get("/v1/replay/samples", dependencies=[Depends(verify_admin_key)])
    async def list_replay_samples(
        request: Request,
        limit: int = Query(default=50, ge=1, le=1000),
    ) -> dict[str, Any]:
        runtime: GatewayRuntime = request.app.state.runtime
        if runtime.trace_replay is None:
            return {"enabled": False, "data": []}
        return {"enabled": True, "data": runtime.trace_replay.list_samples(limit=limit)}

    @app.get("/v1/replay/fixtures", dependencies=[Depends(verify_admin_key)])
    async def export_replay_fixtures(request: Request) -> dict[str, Any]:
        runtime: GatewayRuntime = request.app.state.runtime
        if runtime.trace_replay is None:
            return {"enabled": False, "data": []}
        return {"enabled": True, "data": runtime.trace_replay.export_eval_fixtures()}

    @app.get("/v1/enterprise/capabilities", dependencies=[Depends(verify_gateway_key)])
    async def enterprise_capabilities(request: Request) -> dict[str, Any]:
        runtime: GatewayRuntime = request.app.state.runtime
        srv = runtime.config.server
        return {
            "version": __version__,
            "state_backend": "sqlite",
            "routing_strategy": srv.routing_strategy,
            "affinity_routing_enabled": srv.affinity_routing_enabled,
            "loop_guard_enabled": srv.loop_guard_enabled,
            "response_cache_enabled": srv.response_cache_enabled,
            "semantic_cache_enabled": runtime.semantic_cache is not None,
            "mcp_oauth_enabled": srv.mcp_oauth_enabled,
            "dlp_enabled": srv.dlp_enabled,
            "guardrails_enabled": runtime.config.guardrails_policy is not None,
            "compliance_tagged_accounts": len(runtime.config.account_compliance),
            "trace_replay_enabled": runtime.trace_replay is not None,
            "budget_webhooks_enabled": runtime.webhook_dispatcher is not None,
            "otel_otlp_configured": bool(srv.otel_otlp_traces_endpoint),
            "langfuse_enabled": runtime.config.langfuse.enabled,
            "pricing_entries": len(runtime.config.model_pricing),
            "mcp_servers": len(runtime.config.mcp_servers),
        }

    @app.post("/v1/chat/completions")
    async def chat_completions(
        request: Request,
        principal: ClientPrincipal = Depends(verify_gateway_key),
    ) -> Response:
        _reject_forwarding_loop(request)
        payload = await _parse_json_object(request)
        runtime: GatewayRuntime = request.app.state.runtime
        return await _execute_tracked_inference(
            runtime,
            lambda: runtime.router.handle_chat_completions(
                payload,
                request=request,
                principal=principal,
            ),
        )

    @app.post("/v1/embeddings")
    async def embeddings(
        request: Request,
        principal: ClientPrincipal = Depends(verify_gateway_key),
    ) -> Response:
        _reject_forwarding_loop(request)
        payload = await _parse_json_object(request)
        runtime: GatewayRuntime = request.app.state.runtime
        return await _execute_tracked_inference(
            runtime,
            lambda: runtime.router.handle_embeddings(
                payload,
                request=request,
                principal=principal,
            ),
        )

    return app


def get_default_app() -> FastAPI:
    """Entrypoint helper for `uvicorn minusgateway.app:get_default_app --factory`."""
    return create_app()
