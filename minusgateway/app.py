"""FastAPI application factory for minusgateway."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
from fastapi import Depends, FastAPI, Query, Request

from minusgateway import __version__
from minusgateway.auth import verify_gateway_key
from minusgateway.catalog import ModelCatalog
from minusgateway.config import load_config
from minusgateway.models import GatewayConfig
from minusgateway.quota_ledger import QuotaLedger
from minusgateway.router import GatewayRouter
from minusgateway.telemetry import TelemetryRecorder


def create_app(
    *,
    config: GatewayConfig | None = None,
    config_path: Path | str = Path("gateway.yaml"),
    env_path: Path | str | None = Path(".env"),
    transport: httpx.AsyncBaseTransport | None = None,
) -> FastAPI:
    """Create a configured minusgateway FastAPI ASGI app."""
    resolved_config = config or load_config(config_path=config_path, env_path=env_path)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        ledger = QuotaLedger(sqlite_path=resolved_config.server.sqlite_path)
        client_kwargs: dict[str, Any] = {
            "timeout": httpx.Timeout(resolved_config.server.request_timeout_seconds, connect=15.0)
        }
        if transport is not None:
            client_kwargs["transport"] = transport
        http_client = httpx.AsyncClient(**client_kwargs)
        catalog = ModelCatalog(ttl_seconds=resolved_config.server.catalog_ttl_seconds)
        await catalog.ensure_fresh(resolved_config.accounts, http_client)
        telemetry = TelemetryRecorder(resolved_config.langfuse)
        router = GatewayRouter(
            config=resolved_config,
            catalog=catalog,
            ledger=ledger,
            http_client=http_client,
            telemetry=telemetry,
        )
        app.state.config = resolved_config
        app.state.catalog = catalog
        app.state.ledger = ledger
        app.state.http_client = http_client
        app.state.telemetry = telemetry
        app.state.router = router
        try:
            yield
        finally:
            await http_client.aclose()
            telemetry.flush_and_shutdown()
            ledger.close()

    app = FastAPI(
        title="minusgateway",
        version=__version__,
        description="Unified OpenAI-compatible multi-key pooling gateway",
        lifespan=lifespan,
    )
    app.state.config = resolved_config

    @app.get("/health")
    async def health(request: Request) -> dict[str, Any]:
        cfg: GatewayConfig = request.app.state.config
        catalog: ModelCatalog = request.app.state.catalog
        providers: dict[str, int] = {}
        for acc in cfg.accounts:
            if acc.enabled:
                providers[acc.provider] = providers.get(acc.provider, 0) + 1
        catalog_payload = catalog.list_openai_payload(cfg.accounts, [])
        return {
            "status": "ok",
            "version": __version__,
            "providers": providers,
            "catalog_model_count": len(catalog_payload["data"]),
            "langfuse_enabled": request.app.state.telemetry.enabled,
        }

    @app.get("/v1/models", dependencies=[Depends(verify_gateway_key)])
    async def list_models(request: Request, refresh: bool = Query(default=False)) -> dict[str, Any]:
        return await request.app.state.router.list_models_payload(refresh=refresh)

    @app.get("/v1/quotas", dependencies=[Depends(verify_gateway_key)])
    async def get_quotas(request: Request) -> dict[str, Any]:
        cfg: GatewayConfig = request.app.state.config
        ledger: QuotaLedger = request.app.state.ledger
        return await ledger.snapshot(cfg)

    @app.post("/v1/chat/completions", dependencies=[Depends(verify_gateway_key)])
    async def chat_completions(request: Request):
        payload = await request.json()
        return await request.app.state.router.handle_chat_completions(payload)

    @app.post("/v1/embeddings", dependencies=[Depends(verify_gateway_key)])
    async def embeddings(request: Request):
        payload = await request.json()
        return await request.app.state.router.handle_embeddings(payload)

    return app


def get_default_app() -> FastAPI:
    """Entrypoint helper for `uvicorn minusgateway.app:get_default_app --factory`."""
    return create_app()
