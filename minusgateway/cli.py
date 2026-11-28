"""CLI utilities to serve, inspect, list models, and probe minusgateway keys."""

from __future__ import annotations

import asyncio
from pathlib import Path

import httpx
import typer
import uvicorn
from rich.console import Console
from rich.table import Table

from minusgateway.app import create_app
from minusgateway.catalog import ModelCatalog
from minusgateway.config import load_config

app = typer.Typer(help="Unified OpenAI-compatible multi-key pooling gateway.")
console = Console()


@app.command()
def serve(
    host: str | None = typer.Option(None, help="Bind host override."),
    port: int | None = typer.Option(None, help="Bind port override."),
    config_path: Path = typer.Option(Path("gateway.yaml"), help="Path to gateway.yaml."),
    env_path: Path = typer.Option(Path(".env"), help="Path to .env file."),
) -> None:
    """Start the minusgateway HTTP server."""
    cfg = load_config(config_path=config_path, env_path=env_path)
    bind_host = host or cfg.server.host
    bind_port = port or cfg.server.port
    fastapi_app = create_app(config=cfg)
    uvicorn.run(fastapi_app, host=bind_host, port=bind_port, log_level="info")


@app.command()
def status(
    config_path: Path = typer.Option(Path("gateway.yaml"), help="Path to gateway.yaml."),
    env_path: Path = typer.Option(Path(".env"), help="Path to .env file."),
) -> None:
    """Display parsed key pools and masked secrets from .env."""
    cfg = load_config(config_path=config_path, env_path=env_path)

    acc_table = Table(title="Configured Account Slots")
    acc_table.add_column("Slot ID")
    acc_table.add_column("Provider")
    acc_table.add_column("Quota Group")
    acc_table.add_column("Masked Key")
    acc_table.add_column("Source")
    for acc in cfg.accounts:
        acc_table.add_row(acc.id, acc.provider, acc.quota_group, acc.masked_key, acc.source_var)
    console.print(acc_table)


@app.command()
def models(
    config_path: Path = typer.Option(Path("gateway.yaml"), help="Path to gateway.yaml."),
    env_path: Path = typer.Option(Path(".env"), help="Path to .env file."),
) -> None:
    """Fetch and print the entire live model catalog exposed by minusgateway."""
    cfg = load_config(config_path=config_path, env_path=env_path)

    async def _run() -> None:
        catalog = ModelCatalog(ttl_seconds=cfg.server.catalog_ttl_seconds)
        async with httpx.AsyncClient(timeout=20.0) as client:
            await catalog.ensure_fresh(cfg.accounts, client, force=True)
        payload = catalog.list_openai_payload(cfg.accounts, [])

        table = Table(title=f"Full Live Model Catalog ({len(payload['data'])} models)")
        table.add_column("Model ID")
        table.add_column("Providers")
        table.add_column("Owned By")
        for item in payload["data"]:
            providers = ", ".join(item.get("providers", []))
            table.add_row(item["id"], providers, str(item.get("owned_by", "")))
        console.print(table)

    asyncio.run(_run())


@app.command()
def probe(
    config_path: Path = typer.Option(Path("gateway.yaml"), help="Path to gateway.yaml."),
    env_path: Path = typer.Option(Path(".env"), help="Path to .env file."),
) -> None:
    """Run a non-destructive GET /models check across every configured key."""
    cfg = load_config(config_path=config_path, env_path=env_path)

    async def _run() -> None:
        table = Table(title="Upstream Key Probe (GET /models)")
        table.add_column("Slot ID")
        table.add_column("Provider")
        table.add_column("Masked Key")
        table.add_column("Status")
        table.add_column("Model Count")

        async with httpx.AsyncClient(timeout=20.0) as client:
            for acc in cfg.accounts:
                url = f"{acc.base_url.rstrip('/')}/models"
                try:
                    resp = await client.get(url, headers={"Authorization": f"Bearer {acc.api_key}"})
                    count = str(len(resp.json().get("data", []))) if resp.status_code == 200 else "-"
                    table.add_row(acc.id, acc.provider, acc.masked_key, str(resp.status_code), count)
                except Exception as exc:
                    table.add_row(acc.id, acc.provider, acc.masked_key, f"ERR: {exc}", "-")

        console.print(table)

    asyncio.run(_run())
