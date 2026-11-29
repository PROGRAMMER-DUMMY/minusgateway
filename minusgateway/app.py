"""Hardened FastAPI control plane and ASGI application factory for minusgateway."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
import inspect
import json
from pathlib import Path
import re
import time
from typing import Any
import uuid

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.sse import EventSourceResponse, ServerSentEvent
import httpx
from starlette.datastructures import MutableHeaders
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from minusgateway import __version__
from minusgateway.auth import try_verify_gateway_key, verify_admin_key, verify_gateway_key
from minusgateway.catalog import ModelCatalog
from minusgateway.config import load_config
from minusgateway.events import GatewayEventBus, GatewayMetrics
from minusgateway.models import DegradedProvider, GatewayConfig
from minusgateway.providers.registry import ProviderRegistry
from minusgateway.quota_ledger import QuotaLedger
from minusgateway.router import GatewayRouter, SafeStreamingResponse
from minusgateway.security import (
    LONG_TOKEN_MAX_TTL_SECONDS,
    SHORT_TOKEN_MAX_TTL_SECONDS,
    SHORT_TOKEN_MIN_TTL_SECONDS,
    ClientKeyStore,
    ClientPrincipal,
    MaxBodySizeMiddleware,
    build_hardened_async_client,
    is_loopback_bind_host,
    normalize_token_constraints,
    scrub_secrets,
)
from minusgateway.telemetry import TelemetryRecorder

_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_WEB_DIR = Path(__file__).resolve().parent / "web"
_WEB_FONTS_DIR = _WEB_DIR / "fonts"
_WEB_UI_ROUTES: tuple[str, ...] = ("/", "/catalog", "/playground", "/tokens", "/events")
_WEB_ASSETS: dict[str, str] = {
    "styles.css": "text/css; charset=utf-8",
    "app.js": "application/javascript; charset=utf-8",
}
_WEB_FONTS: dict[str, str] = {
    "inter-latin.woff2": "font/woff2",
    "inter-latin-ext.woff2": "font/woff2",
    "sono-latin.woff2": "font/woff2",
    "sono-latin-ext.woff2": "font/woff2",
}
_WEB_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "font-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'"
)
_WEB_SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": _WEB_CSP,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}
_SHORT_TOKEN_DEFAULT_TTL_SECONDS = 3600


def _read_safe_static_file(base_dir: Path, filename: str) -> bytes | None:
    candidate = base_dir / filename
    if candidate.is_symlink() or not candidate.is_file():
        return None
    resolved = candidate.resolve()
    if resolved.parent != base_dir.resolve():
        return None
    return resolved.read_bytes()


def _read_web_asset(filename: str) -> bytes | None:
    return _read_safe_static_file(_WEB_DIR, filename)


def _read_web_font(filename: str) -> bytes | None:
    return _read_safe_static_file(_WEB_FONTS_DIR, filename)


def _validation_error(message: str) -> HTTPException:
    return HTTPException(
        status_code=422,
        detail={
            "error": {
                "message": message,
                "type": "invalid_request_error",
                "code": "validation_error",
            }
        },
    )


def _parse_create_token_payload(payload: dict[str, Any]) -> dict[str, Any]:
    raw_name = payload.get("name")
    if not isinstance(raw_name, str):
        raise _validation_error("Token name must be a non-empty string.")
    name = raw_name.strip()
    if not name or len(name) > 80 or any(ord(ch) < 32 or ord(ch) == 127 for ch in name):
        raise _validation_error("Token name must be 1 to 80 printable characters.")

    raw_lifetime = payload.get("lifetime", "short")
    if not isinstance(raw_lifetime, str):
        raise _validation_error("lifetime must be 'short' or 'long'.")
    lifetime = raw_lifetime.strip()
    if lifetime not in ("short", "long"):
        raise _validation_error("lifetime must be 'short' or 'long'.")

    raw_role = payload.get("role", "inference")
    if not isinstance(raw_role, str):
        raise _validation_error("role must be 'inference' or 'admin'.")
    role = raw_role.strip()
    if role not in ("inference", "admin"):
        raise _validation_error("role must be 'inference' or 'admin'.")

    if "ttl_seconds" not in payload:
        ttl_seconds: int | None = _SHORT_TOKEN_DEFAULT_TTL_SECONDS if lifetime == "short" else None
    else:
        raw_ttl = payload["ttl_seconds"]
        if raw_ttl is None:
            if lifetime == "short":
                raise _validation_error("Short-lived tokens require an integer ttl_seconds.")
            ttl_seconds = None
        else:
            if isinstance(raw_ttl, bool) or not isinstance(raw_ttl, int):
                raise _validation_error("ttl_seconds must be an integer or null for long-lived tokens.")
            if raw_ttl < SHORT_TOKEN_MIN_TTL_SECONDS:
                raise _validation_error(
                    f"ttl_seconds must be at least {SHORT_TOKEN_MIN_TTL_SECONDS} seconds."
                )
            if lifetime == "short" and raw_ttl > SHORT_TOKEN_MAX_TTL_SECONDS:
                raise _validation_error(
                    f"Short-lived token ttl_seconds cannot exceed {SHORT_TOKEN_MAX_TTL_SECONDS} seconds."
                )
            if lifetime == "long" and raw_ttl > LONG_TOKEN_MAX_TTL_SECONDS:
                raise _validation_error(
                    f"Long-lived token ttl_seconds cannot exceed {LONG_TOKEN_MAX_TTL_SECONDS} seconds."
                )
            ttl_seconds = raw_ttl

    try:
        constraints = normalize_token_constraints(
            allowed_models=payload.get("allowed_models"),
            allowed_providers=payload.get("allowed_providers"),
            rpm_limit=payload.get("rpm_limit"),
            rpd_limit=payload.get("rpd_limit"),
            max_tokens_budget=payload.get("max_tokens_budget"),
        )
    except ValueError as exc:
        raise _validation_error(str(exc)) from exc

    raw_metadata = payload.get("metadata")
    if raw_metadata is not None and not isinstance(raw_metadata, dict):
        raise _validation_error("metadata must be a JSON object or null.")

    return {
        "name": name,
        "lifetime": lifetime,
        "role": role,
        "ttl_seconds": ttl_seconds,
        "allowed_models": (
            list(constraints["allowed_models"]) if constraints["allowed_models"] is not None else None
        ),
        "allowed_providers": (
            list(constraints["allowed_providers"]) if constraints["allowed_providers"] is not None else None
        ),
        "rpm_limit": constraints["rpm_limit"],
        "rpd_limit": constraints["rpd_limit"],
        "max_tokens_budget": constraints["max_tokens_budget"],
        "metadata": dict(raw_metadata) if raw_metadata is not None else None,
    }


def _serve_web_static(
    filename: str,
    allowlist: dict[str, str],
    reader: Callable[[str], bytes | None],
) -> Response:
    media_type = allowlist.get(filename)
    if media_type is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error": {
                    "message": "Asset not found.",
                    "type": "not_found_error",
                    "code": "web_asset_missing",
                }
            },
        )
    content = reader(filename)
    if content is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error": {
                    "message": "Asset file missing on disk.",
                    "type": "not_found_error",
                    "code": "web_asset_missing",
                }
            },
        )
    return Response(content=content, media_type=media_type, headers=_WEB_SECURITY_HEADERS)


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
            await send(message)

        await self.app(scope, receive, send_with_request_id)


def _collect_known_secrets(config: GatewayConfig) -> tuple[str, ...]:
    secrets_list: list[str] = [acc.api_key for acc in config.accounts if acc.api_key]
    secrets_list.extend(k for k in config.client_keys if k)
    secrets_list.extend(k for k in config.admin_keys if k)
    if config.langfuse.public_key:
        secrets_list.append(config.langfuse.public_key)
    if config.langfuse.secret_key:
        secrets_list.append(config.langfuse.secret_key)
    return tuple(dict.fromkeys(secrets_list))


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


async def _call_on_close(callback: Callable[..., Any], disconnected: bool) -> None:
    sig = inspect.signature(callback)
    accepts_arg = any(
        param.kind
        in (
            inspect.Parameter.POSITIONAL_ONLY,
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.VAR_POSITIONAL,
        )
        for param in sig.parameters.values()
    )
    result = callback(disconnected) if accepts_arg else callback()
    if inspect.isawaitable(result):
        await result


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
            known_secrets=[acc.api_key for acc in resolved_config.accounts],
            metrics=metrics,
            allow_local=resolved_config.server.allow_local_providers,
            gateway_port=resolved_config.server.port,
            allowed_cidrs=resolved_config.server.allowed_local_cidrs,
        )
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
            )
            key_store = ClientKeyStore(
                client_keys=resolved_config.client_keys,
                admin_keys=resolved_config.admin_keys,
                allow_loopback_admin_fallback=is_loopback_bind_host(resolved_config.server.host),
                dynamic_lookup=ledger.verify_and_record_dynamic_token_sync,
                dynamic_touch=ledger.touch_api_token_last_used,
            )
            key_store.load_dynamic_tokens(ledger.load_active_tokens_sync())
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
            )
            _sync_app_state(app, runtime)
            try:
                yield
            finally:
                runtime.shutting_down = True
                _notify_sse_shutdown(event_bus)
                await runtime.wait_drained(
                    timeout=min(25.0, resolved_config.server.request_timeout_seconds)
                )
                await catalog.aclose()
                await telemetry.aclose(timeout=5.0, final_exit=True)
                await http_client.aclose()
                ledger.close()
        except BaseException:
            if runtime is None:
                await catalog.aclose()
                await telemetry.aclose(timeout=1.0, final_exit=True)
                await http_client.aclose()
                ledger.close()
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
                rpm_limit=parsed["rpm_limit"],
                rpd_limit=parsed["rpd_limit"],
                max_tokens_budget=parsed["max_tokens_budget"],
                metadata=parsed["metadata"],
            )
        except ValueError as exc:
            raise _validation_error(str(exc)) from exc
        auth_record = created.pop("_auth_record", None)
        if isinstance(auth_record, dict):
            runtime.key_store.register_dynamic_token(**auth_record)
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
                    ev = await asyncio.wait_for(sub.queue.get(), timeout=1.0)
                except TimeoutError:
                    continue
                if ev is None:
                    return
                if ev.seq_id <= last_seq:
                    continue
                yield ServerSentEvent(id=str(ev.seq_id), event=ev.event_type, data=ev.to_dict())
                emitted += 1
                last_seq = ev.seq_id
                if max_events is not None and emitted >= max_events:
                    return
        finally:
            runtime.event_bus.unsubscribe(sub)

    @app.patch("/v1/slots/{account_id}", dependencies=[Depends(verify_admin_key)])
    async def patch_slot(account_id: str, request: Request) -> dict[str, Any]:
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
        return updated

    @app.put("/v1/limits", dependencies=[Depends(verify_admin_key)])
    async def put_limits(request: Request) -> dict[str, Any]:
        payload = await _parse_json_object(request)
        runtime: GatewayRuntime = request.app.state.runtime
        try:
            return await runtime.ledger.set_limit_override(
                config=runtime.config,
                provider=payload.get("provider"),
                model=payload.get("model"),
                rpm=payload.get("rpm"),
                tpm=payload.get("tpm"),
                rpd=payload.get("rpd"),
            )
        except ValueError as exc:
            raise _validation_error(str(exc)) from exc

    @app.post("/v1/circuits/reset", dependencies=[Depends(verify_admin_key)])
    async def reset_circuits(request: Request) -> dict[str, int]:
        raw_body = await request.body()
        payload: dict[str, Any] = {}
        if raw_body.strip():
            payload = await _parse_json_object(request)
        for field_name in ("provider", "quota_group", "model"):
            if field_name in payload and payload[field_name] is not None and not isinstance(payload[field_name], str):
                raise _validation_error(f"{field_name} must be a string or null.")
        runtime: GatewayRuntime = request.app.state.runtime
        return await runtime.ledger.reset_circuit_breakers(
            provider=payload.get("provider"),
            quota_group=payload.get("quota_group"),
            model=payload.get("model"),
        )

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
