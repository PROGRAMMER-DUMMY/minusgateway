"""CLI utilities to serve, inspect, validate, and probe minusgateway providers."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Iterable
from contextlib import AsyncExitStack
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import tempfile
import time
from typing import Any, TypeVar
from urllib.parse import quote, urlsplit

import httpx
from pydantic import ValidationError
from rich.console import Console
from rich.syntax import Syntax
from rich.table import Table
import typer
import uvicorn
import yaml

from minusgateway.app import create_app
from minusgateway.config import _build_server_settings, load_config
from minusgateway.env_parser import merge_env, resolve_accounts
from minusgateway.models import (
    AccountSlot,
    CatalogModel,
    DegradedProvider,
    GatewayConfig,
    LangfuseSettings,
    ProviderSpec,
    ServerSettings,
)
from minusgateway.providers.base import ProviderAdapter
from minusgateway.providers.registry import BUILTIN_ADAPTERS, ProviderRegistry
from minusgateway.quota_ledger import (
    _API_TOKEN_PUBLIC_COLUMN_NAMES,
    QuotaLedger,
    serialize_token_row,
    sqlite_ro_uri,
)
from minusgateway.security import (
    SSRFBlockedError,
    build_hardened_async_client,
    is_loopback_bind_host,
    scrub_secrets,
    validate_provider_url,
)
from minusgateway.tui.app import MinusGatewayTuiApp
from minusgateway.tui.client import GatewayTuiClient
from minusgateway.tui.state import (
    TuiSnapshot,
    event_row_from_dict,
    filter_account_slots,
    filter_model_pools,
    format_circuit_badge,
    format_compact_number,
    format_connection_badge,
    format_cooldown,
    format_ms,
    format_quota_triplet,
    format_uptime,
    snapshot_to_json_dict,
)

app = typer.Typer(help="Unified OpenAI-compatible multi-key pooling gateway.")
provider_app = typer.Typer(help="Inspect, scaffold, and validate gateway providers.")
tokens_app = typer.Typer(
    help="Create, list, and revoke short-lived or long-lived gateway API tokens."
)
app.add_typer(provider_app, name="provider")
app.add_typer(tokens_app, name="tokens")
console = Console()

_CLI_SLUG_RE = re.compile(r"^[a-z][a-z0-9-]{1,31}$")
_CLI_ENV_VAR_RE = re.compile(r"^[A-Z][A-Z0-9_]{2,48}_API_KEYS?$")
_DOTENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
_TEMPLATE_VAR_RE = re.compile(r"\{([A-Za-z0-9_]+)\}")
_TOKEN_TTL_RE = re.compile(r"^(\d+)([smhd])?$", re.IGNORECASE)
_RESERVED_SLUGS = frozenset({"gateway", "langfuse", "admin", "all", "default"})
_ALLOWED_AUTH_TYPES = frozenset({"bearer", "x-api-key", "api-key", "none"})
_ALLOWED_TOKEN_LIFETIMES = frozenset({"short", "long"})
_ALLOWED_TOKEN_ROLES = frozenset({"inference", "admin"})
_TOKEN_TTL_FACTORS: dict[str, int] = {"s": 1, "m": 60, "h": 3600, "d": 86400}
_NEVER_TTL_LITERALS = frozenset({"never", "none", "infinite", "eternal"})
_T = TypeVar("_T")


def _format_json_masked_key(api_key: str) -> str:
    """Return a heavily redacted key suffix safe for JSON output."""
    if len(api_key) < 8:
        return "****"
    return f"****{api_key[-4:]}"


def _known_secrets_for_config(cfg: GatewayConfig) -> list[str]:
    return [acc.api_key for acc in cfg.accounts] + list(cfg.client_keys)


def _registry_from_config(cfg: GatewayConfig) -> ProviderRegistry:
    if cfg.providers:
        return ProviderRegistry(specs=cfg.providers)
    return ProviderRegistry.builtin()


def _resolve_slot_spec_and_adapter(
    registry: ProviderRegistry,
    acc: AccountSlot,
) -> tuple[ProviderSpec, ProviderAdapter]:
    spec = registry.get_spec(acc.provider) or ProviderSpec(
        slug=acc.provider,
        protocol=acc.protocol,
        base_url=acc.base_url,
    )
    return spec, registry.get_adapter(spec.protocol)


def _render_degraded_providers(degraded: list[DegradedProvider]) -> None:
    if not degraded:
        return
    table = Table(title="Degraded / Unconfigured Providers")
    table.add_column("Provider", no_wrap=True)
    table.add_column("Reason", overflow="fold")
    table.add_column("Missing Vars", no_wrap=True)
    table.add_column("Source", no_wrap=True)
    for item in degraded:
        table.add_row(
            item.provider,
            scrub_secrets(item.reason),
            ", ".join(item.missing_vars) or "-",
            item.source_var or "-",
        )
    console.print(table)


def _build_status_payload(cfg: GatewayConfig) -> dict[str, Any]:
    return {
        "accounts": [
            {
                "id": acc.id,
                "provider": acc.provider,
                "quota_group": acc.quota_group,
                "key_fingerprint": acc.key_fingerprint,
                "masked_key": _format_json_masked_key(acc.api_key),
                "source_var": acc.source_var,
            }
            for acc in cfg.accounts
        ],
        "providers": [
            {
                "slug": spec.slug,
                "protocol": spec.protocol,
                "base_url": spec.base_url,
                "url_template": spec.url_template,
                "env_vars": list(spec.env_vars),
                "required_env_vars": list(spec.required_env_vars),
            }
            for spec in cfg.providers.values()
        ],
        "degraded_providers": [
            {
                "provider": item.provider,
                "reason": scrub_secrets(item.reason),
                "missing_vars": list(item.missing_vars),
                "source_var": item.source_var,
            }
            for item in cfg.degraded_providers
        ],
    }


async def _get_hardened_client(
    clients: dict[bool, httpx.AsyncClient],
    stack: AsyncExitStack,
    cfg: GatewayConfig,
    spec: ProviderSpec,
) -> httpx.AsyncClient:
    allow_local = bool(spec.allow_local or cfg.server.allow_local_providers)
    existing = clients.get(allow_local)
    if existing is not None:
        return existing
    client = build_hardened_async_client(
        timeout=httpx.Timeout(10.0, connect=5.0),
        allow_local=allow_local,
        allowed_cidrs=cfg.server.allowed_local_cidrs,
        gateway_port=cfg.server.port,
    )
    entered = await stack.enter_async_context(client)
    clients[allow_local] = entered
    return entered


async def _send_models_request(
    client: httpx.AsyncClient,
    adapter: ProviderAdapter,
    slot: AccountSlot,
    spec: ProviderSpec,
) -> list[CatalogModel]:
    req = adapter.build_models_request(slot, spec)
    if req.json_body is not None:
        resp = await client.request(req.method, req.url, headers=req.headers, json=req.json_body)
    else:
        resp = await client.request(req.method, req.url, headers=req.headers)
    if resp.status_code != 200:
        raise httpx.HTTPStatusError(
            f"Upstream returned HTTP {resp.status_code}",
            request=resp.request,
            response=resp,
        )
    payload = resp.json()
    if not isinstance(payload, dict):
        raise ValueError("Upstream /models response must be a JSON object")
    return adapter.parse_models_response(payload, spec)


def _assert_not_symlink(path: Path, label: str) -> None:
    if path.is_symlink():
        raise ValueError(f"Refusing symlink {label}: {path}")


def _atomic_write_text(target: Path, content: str, *, mode: int | None = None) -> None:
    _assert_not_symlink(target, "target file")
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=target.parent,
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
            newline="\n",
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        if mode is not None and os.name != "nt":
            os.chmod(tmp_path, mode)
        os.replace(tmp_path, target)
        if mode is not None and os.name != "nt":
            os.chmod(target, mode)
    except Exception:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def _load_yaml_mapping(config_path: Path, *, required: bool = False) -> dict[str, Any]:
    _assert_not_symlink(config_path, "config file")
    if not config_path.exists():
        if required:
            raise FileNotFoundError(f"Config file not found: {config_path}")
        return {}
    loaded = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    if loaded is None:
        return {}
    if not isinstance(loaded, dict):
        raise ValueError(f"Invalid gateway config in {config_path}: top-level YAML must be a mapping")
    return loaded


def _validate_provider_add_inputs(
    *,
    slug: str,
    base_url: str,
    env_var: str | None,
    protocol: str,
    auth_type: str | None,
    allow_local: bool,
    gateway_port: int | None,
    allowed_cidrs: tuple[str, ...],
) -> tuple[str, str, list[str], str]:
    cleaned_slug = slug.strip()
    if cleaned_slug in _RESERVED_SLUGS:
        raise ValueError(f"Reserved provider slug '{cleaned_slug}' is not allowed.")
    if not _CLI_SLUG_RE.match(cleaned_slug):
        raise ValueError(
            f"Invalid slug '{slug}'. Must match ^[a-z][a-z0-9-]{{1,31}}$."
        )

    if protocol not in BUILTIN_ADAPTERS:
        allowed = ", ".join(sorted(BUILTIN_ADAPTERS))
        raise ValueError(f"Unsupported protocol '{protocol}'. Allowed: {allowed}")

    if auth_type is not None and auth_type not in _ALLOWED_AUTH_TYPES:
        allowed_auth = ", ".join(sorted(_ALLOWED_AUTH_TYPES))
        raise ValueError(f"Unsupported auth_type '{auth_type}'. Allowed: {allowed_auth}")

    env_prefix = cleaned_slug.upper().replace("-", "_")
    if env_var is None:
        primary_env_var = f"{env_prefix}_API_KEYS"
        env_vars = [primary_env_var, f"{env_prefix}_API_KEY"]
    else:
        primary_env_var = env_var.strip()
        env_vars = [primary_env_var]

    for candidate in env_vars:
        if (
            candidate.startswith("GATEWAY_")
            or candidate.startswith("LANGFUSE_")
            or candidate.endswith("_PROXY")
        ):
            raise ValueError(f"Blocked environment variable name '{candidate}'.")
        if not _CLI_ENV_VAR_RE.match(candidate):
            raise ValueError(
                f"Invalid env_var '{candidate}'. Must match ^[A-Z][A-Z0-9_]{{2,48}}_API_KEYS?$."
            )

    validated_url = validate_provider_url(
        base_url,
        allow_local=allow_local,
        gateway_port=gateway_port,
        allowed_cidrs=allowed_cidrs,
    )
    return cleaned_slug, primary_env_var, env_vars, validated_url


def _render_dotenv_update(
    env_path: Path,
    env_var: str,
    secret_value: str | None,
) -> tuple[str, str]:
    _assert_not_symlink(env_path, ".env file")
    existing_lines: list[str] = []
    if env_path.exists():
        existing_lines = env_path.read_text(encoding="utf-8").splitlines()

    active_prefix = f"{env_var}="
    comment_prefix = f"# {env_var}="
    updated_lines: list[str] = []
    found_active = False
    found_comment = False

    if secret_value is not None:
        new_line = f'{env_var}="{secret_value}"'
        for line in existing_lines:
            stripped = line.strip()
            if stripped.startswith(active_prefix) or stripped.startswith(comment_prefix):
                if not found_active:
                    updated_lines.append(new_line)
                    found_active = True
                continue
            updated_lines.append(line)
        if not found_active:
            updated_lines.append(new_line)
        preview = f'{env_var}="****"'
    else:
        scaffold_line = f'# {env_var}=""'
        for line in existing_lines:
            stripped = line.strip()
            if stripped.startswith(active_prefix):
                found_active = True
            elif stripped.startswith(comment_prefix):
                found_comment = True
            updated_lines.append(line)
        if not found_active and not found_comment:
            updated_lines.append(scaffold_line)
        preview = scaffold_line

    rendered = "\n".join(updated_lines).rstrip("\n") + "\n"
    return rendered, preview


def audit_dotenv_syntax(env_path: Path) -> tuple[list[str], list[str]]:
    """Audit .env syntax, delimiters, quotes, and line endings without printing secrets."""
    errors: list[str] = []
    warnings: list[str] = []

    if env_path.is_symlink():
        errors.append(f"Refusing symlink env file: {env_path}")
        return errors, warnings

    if not env_path.exists():
        warnings.append(f"Env file not found: {env_path} (skipping .env syntax check)")
        return errors, warnings

    raw_bytes = env_path.read_bytes()
    if b"\x00" in raw_bytes:
        errors.append(f"{env_path}: contains NUL byte(s)")
        return errors, warnings

    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        errors.append(f"{env_path}: invalid UTF-8 encoding ({exc})")
        return errors, warnings

    normalized = raw_text.replace("\r\n", "\n")
    if "\r" in normalized:
        errors.append(f"{env_path}: contains bare CR line ending(s)")

    for line_no, raw_line in enumerate(normalized.split("\n"), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "=" not in stripped:
            errors.append(f"{env_path} line {line_no}: missing '=' assignment delimiter")
            continue

        raw_key, raw_val = stripped.split("=", 1)
        key_name = raw_key.strip()
        if key_name.startswith("export "):
            errors.append(f"{env_path} line {line_no}: unsupported 'export ' prefix")
            continue
        if not _DOTENV_KEY_RE.match(key_name):
            errors.append(f"{env_path} line {line_no}: invalid environment variable name")
            continue

        val = raw_val.strip()
        if (val.startswith('"') and (len(val) < 2 or not val.endswith('"'))) or (
            val.startswith("'") and (len(val) < 2 or not val.endswith("'"))
        ):
            errors.append(f"{env_path} line {line_no} ({key_name}): unmatched quote delimiter")
            continue

        inner = val[1:-1] if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'") else val
        if key_name == "EXTRA_OPENAI_PROVIDERS":
            for item in [part.strip() for part in inner.split(",") if part.strip()]:
                pieces = [p.strip() for p in item.split("|")]
                if len(pieces) < 3 or not pieces[0] or not pieces[1] or not pieces[2]:
                    errors.append(
                        f"{env_path} line {line_no} ({key_name}): expected 'provider|base_url|key' format"
                    )
        elif key_name.endswith(("_API_KEY", "_API_KEYS")):
            for item in [part.strip() for part in inner.split(",") if part.strip()]:
                if "|" in item:
                    grp, tok = item.split("|", 1)
                    if not grp.strip() or not tok.strip():
                        errors.append(
                            f"{env_path} line {line_no} ({key_name}): empty group or key around '|' delimiter"
                        )
                    token = tok.strip()
                else:
                    token = item
                if any(ch.isspace() for ch in token):
                    errors.append(
                        f"{env_path} line {line_no} ({key_name}): whitespace inside key token (check comma delimiter)"
                    )

    return errors, warnings


def _validate_registry_urls(
    registry: ProviderRegistry,
    server: ServerSettings,
    env_map: dict[str, str],
) -> list[str]:
    errors: list[str] = []
    for spec in registry.all_specs():
        allow_local = bool(spec.allow_local or server.allow_local_providers)
        if spec.base_url:
            try:
                validate_provider_url(
                    spec.base_url,
                    allow_local=allow_local,
                    gateway_port=server.port,
                    allowed_cidrs=server.allowed_local_cidrs,
                )
            except SSRFBlockedError as exc:
                errors.append(f"Provider '{spec.slug}' base_url failed SSRF validation: {scrub_secrets(str(exc))}")

        if spec.url_template:
            sample_rendered = _TEMPLATE_VAR_RE.sub("validate-placeholder", spec.url_template)
            try:
                validate_provider_url(
                    sample_rendered,
                    allow_local=allow_local,
                    gateway_port=server.port,
                    allowed_cidrs=server.allowed_local_cidrs,
                )
            except SSRFBlockedError as exc:
                errors.append(
                    f"Provider '{spec.slug}' url_template failed SSRF validation: {scrub_secrets(str(exc))}"
                )

        try:
            resolved_url, _ = registry.resolve_provider_url(spec, env_map)
            if resolved_url:
                validate_provider_url(
                    resolved_url,
                    allow_local=allow_local,
                    gateway_port=server.port,
                    allowed_cidrs=server.allowed_local_cidrs,
                )
        except SSRFBlockedError as exc:
            errors.append(
                f"Provider '{spec.slug}' resolved URL failed SSRF validation: {scrub_secrets(str(exc))}"
            )
    return errors


async def _run_models(cfg: GatewayConfig) -> tuple[list[CatalogModel], list[str]]:
    registry = _registry_from_config(cfg)
    known_secrets = _known_secrets_for_config(cfg)
    by_provider_url: dict[tuple[str, str], list[AccountSlot]] = {}
    for acc in cfg.accounts:
        if acc.enabled:
            by_provider_url.setdefault((acc.provider, acc.base_url.rstrip("/")), []).append(acc)

    discovered: dict[str, CatalogModel] = {}
    errors: list[str] = []

    async with AsyncExitStack() as stack:
        clients: dict[bool, httpx.AsyncClient] = {}
        for (provider, _base_url), slots in by_provider_url.items():
            last_error: str | None = None
            fetched: list[CatalogModel] | None = None
            for slot in slots:
                spec, adapter = _resolve_slot_spec_and_adapter(registry, slot)
                try:
                    client = await _get_hardened_client(clients, stack, cfg, spec)
                    fetched = await _send_models_request(client, adapter, slot, spec)
                    break
                except Exception as exc:
                    last_error = scrub_secrets(str(exc), known_secrets=known_secrets)
            if fetched is None:
                if last_error:
                    errors.append(f"{provider}: {last_error}")
                continue
            for item in fetched:
                existing = discovered.get(item.id)
                if existing is not None:
                    for prov in item.providers:
                        if prov not in existing.providers:
                            existing.providers.append(prov)
                else:
                    discovered[item.id] = item

    return list(discovered.values()), errors


async def _run_probe(
    cfg: GatewayConfig,
    *,
    provider_filter: str | None = None,
) -> tuple[list[dict[str, str]], bool]:
    registry = _registry_from_config(cfg)
    known_secrets = _known_secrets_for_config(cfg)
    rows: list[dict[str, str]] = []
    all_ok = True

    selected_accounts = [
        acc for acc in cfg.accounts if provider_filter is None or acc.provider == provider_filter
    ]

    async with AsyncExitStack() as stack:
        clients: dict[bool, httpx.AsyncClient] = {}
        for acc in selected_accounts:
            spec, adapter = _resolve_slot_spec_and_adapter(registry, acc)
            try:
                client = await _get_hardened_client(clients, stack, cfg, spec)
                req = adapter.build_models_request(acc, spec)
                if req.json_body is not None:
                    resp = await client.request(req.method, req.url, headers=req.headers, json=req.json_body)
                else:
                    resp = await client.request(req.method, req.url, headers=req.headers)
                if resp.status_code == 200:
                    payload = resp.json()
                    parsed = adapter.parse_models_response(payload, spec) if isinstance(payload, dict) else []
                    rows.append(
                        {
                            "slot_id": acc.id,
                            "provider": acc.provider,
                            "masked_key": acc.masked_key,
                            "status": "200",
                            "model_count": str(len(parsed)),
                        }
                    )
                else:
                    all_ok = False
                    rows.append(
                        {
                            "slot_id": acc.id,
                            "provider": acc.provider,
                            "masked_key": acc.masked_key,
                            "status": str(resp.status_code),
                            "model_count": "-",
                        }
                    )
            except Exception as exc:
                all_ok = False
                detail = str(exc).strip() or type(exc).__name__
                scrubbed = scrub_secrets(detail, known_secrets=known_secrets)
                rows.append(
                    {
                        "slot_id": acc.id,
                        "provider": acc.provider,
                        "masked_key": acc.masked_key,
                        "status": f"ERR: {scrubbed}",
                        "model_count": "-",
                    }
                )

    return rows, all_ok


@app.command()
def serve(
    host: str | None = typer.Option(None, help="Bind host override."),
    port: int | None = typer.Option(None, help="Bind port override."),
    config_path: Path = typer.Option(
        Path("gateway.yaml"), "--config-path", "--config", help="Path to gateway.yaml."
    ),
    env_path: Path = typer.Option(Path(".env"), "--env-path", "--env", help="Path to .env file."),
) -> None:
    """Start the minusgateway HTTP server."""
    cfg = load_config(config_path=config_path, env_path=env_path)
    bind_host = host or cfg.server.host
    bind_port = port or cfg.server.port
    fastapi_app = create_app(config=cfg)
    uvicorn.run(
        fastapi_app,
        host=bind_host,
        port=bind_port,
        log_level="info",
        timeout_keep_alive=75,
        timeout_graceful_shutdown=30,
        limit_concurrency=500,
        h11_max_incomplete_event_size=65536,
    )


@app.command()
def status(
    config_path: Path = typer.Option(
        Path("gateway.yaml"), "--config-path", "--config", help="Path to gateway.yaml."
    ),
    env_path: Path = typer.Option(Path(".env"), "--env-path", "--env", help="Path to .env file."),
    json_output: bool = typer.Option(False, "--json", help="Print status as JSON."),
) -> None:
    """Display parsed key pools and masked secrets from .env."""
    cfg = load_config(config_path=config_path, env_path=env_path)
    if json_output:
        typer.echo(json.dumps(_build_status_payload(cfg), indent=2))
        return

    acc_table = Table(title="Configured Account Slots")
    acc_table.add_column("Slot ID")
    acc_table.add_column("Provider")
    acc_table.add_column("Quota Group")
    acc_table.add_column("Masked Key")
    acc_table.add_column("Source")
    for acc in cfg.accounts:
        acc_table.add_row(acc.id, acc.provider, acc.quota_group, acc.masked_key, acc.source_var)
    console.print(acc_table)
    _render_degraded_providers(cfg.degraded_providers)


@app.command()
def models(
    search: str | None = typer.Option(
        None, "--search", "-s", help="Filter exposed catalog models by substring (model id, provider, owner)."
    ),
    config_path: Path = typer.Option(
        Path("gateway.yaml"), "--config-path", "--config", help="Path to gateway.yaml."
    ),
    env_path: Path = typer.Option(Path(".env"), "--env-path", "--env", help="Path to .env file."),
) -> None:
    """Fetch and print the entire live model catalog exposed by minusgateway."""
    cfg = load_config(config_path=config_path, env_path=env_path)
    catalog_models, errors = asyncio.run(_run_models(cfg))
    needle = (search or "").strip().lower()
    if needle:
        shown_models = [
            item
            for item in catalog_models
            if needle in f"{item.id} {' '.join(item.providers)} {item.owned_by}".lower()
        ]
        title = f"Matching Live Models ({len(shown_models)}/{len(catalog_models)} matching '{search.strip()}')"
    else:
        shown_models = catalog_models
        title = f"Full Live Model Catalog ({len(catalog_models)} models)"

    table = Table(title=title)
    table.add_column("Model ID")
    table.add_column("Providers")
    table.add_column("Owned By")
    for item in shown_models:
        table.add_row(item.id, ", ".join(item.providers), item.owned_by)
    console.print(table)

    for err in errors:
        console.print(f"[yellow]Provider fetch warning ({err})[/yellow]")
    _render_degraded_providers(cfg.degraded_providers)


@app.command()
def probe(
    config_path: Path = typer.Option(
        Path("gateway.yaml"), "--config-path", "--config", help="Path to gateway.yaml."
    ),
    env_path: Path = typer.Option(Path(".env"), "--env-path", "--env", help="Path to .env file."),
) -> None:
    """Run a non-destructive GET /models check across every configured key."""
    cfg = load_config(config_path=config_path, env_path=env_path)
    rows, _ = asyncio.run(_run_probe(cfg))

    table = Table(title="Upstream Key Probe (GET /models)")
    table.add_column("Slot ID")
    table.add_column("Provider")
    table.add_column("Masked Key")
    table.add_column("Status")
    table.add_column("Model Count")
    for row in rows:
        table.add_row(
            row["slot_id"],
            row["provider"],
            row["masked_key"],
            row["status"],
            row["model_count"],
        )
    console.print(table)
    _render_degraded_providers(cfg.degraded_providers)


@provider_app.command("list")
def provider_list(
    config_path: Path = typer.Option(
        Path("gateway.yaml"), "--config-path", "--config", help="Path to gateway.yaml."
    ),
    json_output: bool = typer.Option(False, "--json", help="Print providers as JSON."),
) -> None:
    """List configured ProviderRegistry providers and their adapter protocols."""
    try:
        raw_yaml = _load_yaml_mapping(config_path, required=False)
        registry, _ = ProviderRegistry.from_yaml_dict(raw_yaml)
    except (ValidationError, ValueError, yaml.YAMLError) as exc:
        console.print(f"[red]Error loading provider registry: {scrub_secrets(str(exc))}[/red]")
        raise typer.Exit(code=1) from exc

    specs = registry.all_specs()
    if json_output:
        payload = {
            "providers": [
                {
                    "slug": spec.slug,
                    "protocol": spec.protocol,
                    "base_url": spec.base_url,
                    "url_template": spec.url_template,
                    "env_vars": list(spec.env_vars),
                    "required_env_vars": list(spec.required_env_vars),
                    "allow_local": spec.allow_local,
                }
                for spec in specs
            ]
        }
        typer.echo(json.dumps(payload, indent=2))
        return

    table = Table(title="Configured Providers (ProviderRegistry)")
    table.add_column("Slug")
    table.add_column("Protocol")
    table.add_column("Base URL / Template")
    table.add_column("Env Vars")
    table.add_column("Required Vars")
    for spec in specs:
        table.add_row(
            spec.slug,
            spec.protocol,
            spec.base_url or spec.url_template or spec.url_env_var or "-",
            ", ".join(spec.env_vars) or "-",
            ", ".join(spec.required_env_vars) or "-",
        )
    console.print(table)


def _yaml_upsert_matches(text: str, slug: str, provider_entry: dict[str, Any]) -> bool:
    try:
        parsed = yaml.safe_load(text)
        if not isinstance(parsed, dict):
            return False
        providers = parsed.get("providers")
        if not isinstance(providers, dict) or providers.get(slug) != provider_entry:
            return False
        ProviderRegistry.from_yaml_dict(parsed)
        return True
    except (ValidationError, ValueError, yaml.YAMLError):
        return False


def _indent_yaml_entry(entry_yaml: str, indent_str: str, newline: str) -> list[str]:
    result: list[str] = []
    for raw_line in entry_yaml.splitlines():
        result.append(indent_str + raw_line.rstrip("\r\n") + newline)
    return result


def _upsert_yaml_provider_preserving_comments(
    original_text: str,
    slug: str,
    provider_entry: dict[str, Any],
    fallback_yaml: dict[str, Any],
) -> str:
    if not original_text.strip():
        return yaml.safe_dump(fallback_yaml, sort_keys=False, default_flow_style=False)

    newline = "\r\n" if "\r\n" in original_text else "\n"
    lines = original_text.splitlines(keepends=True)
    entry_yaml = yaml.safe_dump({slug: provider_entry}, sort_keys=False, default_flow_style=False)

    providers_idx: int | None = None
    for idx, line in enumerate(lines):
        stripped = line.lstrip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(stripped)
        if indent == 0 and re.match(r"^providers\s*:(?:\s*(?:#.*)?)?$", stripped):
            providers_idx = idx
            break
        if indent == 0 and re.match(r"^providers\s*:\s*(?:\{\s*\}|null|~)\s*(?:#.*)?$", stripped):
            comment_match = re.search(r"(\s+#.*)$", line.rstrip("\r\n"))
            comment_suffix = comment_match.group(1) if comment_match else ""
            candidate = "".join(
                [
                    *lines[:idx],
                    f"providers:{comment_suffix}{newline}",
                    *_indent_yaml_entry(entry_yaml, "  ", newline),
                    *lines[idx + 1 :],
                ]
            )
            if _yaml_upsert_matches(candidate, slug, provider_entry):
                return candidate
            return yaml.safe_dump(fallback_yaml, sort_keys=False, default_flow_style=False)
        if indent == 0 and re.match(r"^providers\s*:", stripped):
            return yaml.safe_dump(fallback_yaml, sort_keys=False, default_flow_style=False)

    if providers_idx is None:
        sep = "" if original_text.endswith(("\n", "\r\n")) else newline
        extra_blank = newline if original_text.strip() else ""
        candidate = (
            original_text
            + sep
            + extra_blank
            + f"providers:{newline}"
            + "".join(_indent_yaml_entry(entry_yaml, "  ", newline))
        )
        if _yaml_upsert_matches(candidate, slug, provider_entry):
            return candidate
        return yaml.safe_dump(fallback_yaml, sort_keys=False, default_flow_style=False)

    section_end = len(lines)
    child_start: int | None = None
    child_end: int | None = None
    child_indent: int | None = None
    slug_re = re.compile(rf"^{re.escape(slug)}\s*:(?:\s|$)")

    for idx in range(providers_idx + 1, len(lines)):
        line = lines[idx]
        stripped = line.lstrip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(stripped)
        if indent == 0:
            section_end = idx
            break
        if child_indent is None:
            child_indent = indent
        if child_start is not None and indent <= child_indent:
            child_end = idx
            break
        if indent == child_indent and slug_re.match(stripped):
            child_start = idx
    if child_start is not None and child_end is None:
        child_end = section_end

    indent_str = " " * (child_indent or 2)
    reindented = _indent_yaml_entry(entry_yaml, indent_str, newline)
    if child_start is not None and child_end is not None:
        trim_end = child_end
        while trim_end > child_start + 1:
            tail = lines[trim_end - 1].lstrip()
            if not tail or tail.startswith("#"):
                trim_end -= 1
            else:
                break
        candidate = "".join([*lines[:child_start], *reindented, *lines[trim_end:]])
    else:
        insert_at = section_end
        while insert_at > providers_idx + 1:
            if not lines[insert_at - 1].lstrip():
                insert_at -= 1
            else:
                break
        prefix_nl = [newline] if insert_at > 0 and not lines[insert_at - 1].endswith(("\n", "\r\n")) else []
        candidate = "".join([*lines[:insert_at], *prefix_nl, *reindented, *lines[insert_at:]])

    if _yaml_upsert_matches(candidate, slug, provider_entry):
        return candidate
    return yaml.safe_dump(fallback_yaml, sort_keys=False, default_flow_style=False)


@provider_app.command("add")
def provider_add(
    slug: str = typer.Option(..., "--slug", help="Provider slug (lowercase letters, digits, hyphens)."),
    base_url: str = typer.Option(..., "--base-url", help="Upstream provider base URL."),
    env_var: str | None = typer.Option(
        None, "--env-var", help="API key environment variable name (e.g. DEEPINFRA_API_KEYS)."
    ),
    protocol: str = typer.Option("openai-compat", "--protocol", help="Allowlisted adapter protocol."),
    auth_type: str | None = typer.Option(
        None, "--auth-type", help="Auth header type (bearer, x-api-key, api-key, none)."
    ),
    rpm: int = typer.Option(30, "--rpm", min=0, help="Default requests per minute per key."),
    tpm: int = typer.Option(200000, "--tpm", min=0, help="Default tokens per minute per key."),
    rpd: int = typer.Option(5000, "--rpd", min=0, help="Default requests per day per key."),
    context_window: int = typer.Option(131072, "--context-window", min=1, help="Default context window."),
    allow_local: bool = typer.Option(
        False, "--allow-local", help="Allow local/loopback HTTP provider endpoints."
    ),
    apply: bool = typer.Option(
        False, "--apply/--dry-run", help="Write changes atomically to disk (default: dry-run preview)."
    ),
    prompt_key: bool = typer.Option(
        False,
        "--prompt-key/--scaffold-only",
        help="Prompt interactively for initial API key with hidden input instead of placeholder.",
    ),
    config_path: Path = typer.Option(
        Path("gateway.yaml"), "--config-path", "--config", help="Path to gateway.yaml."
    ),
    env_path: Path = typer.Option(Path(".env"), "--env-path", "--env", help="Path to .env file."),
) -> None:
    """Validate and scaffold a Tier 2 provider into gateway.yaml and .env (secret-blind)."""
    if prompt_key and not apply:
        console.print("[red]Error: --prompt-key requires --apply (use --scaffold-only for dry-run).[/red]")
        raise typer.Exit(code=1)

    try:
        _assert_not_symlink(config_path, "config file")
        _assert_not_symlink(env_path, ".env file")
        raw_yaml = _load_yaml_mapping(config_path, required=False)
        _, existing_schema = ProviderRegistry.from_yaml_dict(raw_yaml)
        cleaned_slug, primary_env_var, env_vars, validated_url = _validate_provider_add_inputs(
            slug=slug,
            base_url=base_url,
            env_var=env_var,
            protocol=protocol,
            auth_type=auth_type,
            allow_local=allow_local,
            gateway_port=existing_schema.server.port,
            allowed_cidrs=tuple(existing_schema.server.allowed_local_cidrs),
        )
    except (ValidationError, SSRFBlockedError, ValueError, yaml.YAMLError) as exc:
        console.print(f"[red]Validation failed: {scrub_secrets(str(exc))}[/red]")
        raise typer.Exit(code=1) from exc

    env_prefix = cleaned_slug.upper().replace("-", "_")
    provider_entry: dict[str, Any] = {
        "protocol": protocol,
        "base_url": validated_url,
        "url_env_var": f"{env_prefix}_BASE_URL",
        "env_vars": env_vars,
        "defaults": {
            "rpm": rpm,
            "tpm": tpm,
            "rpd": rpd,
            "context_window": context_window,
        },
    }
    if allow_local:
        provider_entry["allow_local"] = True
    if auth_type is not None:
        provider_entry["auth_type"] = auth_type

    updated_yaml = dict(raw_yaml)
    providers_section = dict(updated_yaml.get("providers") or {})
    providers_section[cleaned_slug] = provider_entry
    updated_yaml["providers"] = providers_section

    try:
        ProviderRegistry.from_yaml_dict(updated_yaml)
    except (ValidationError, ValueError) as exc:
        console.print(f"[red]Resulting YAML schema invalid: {scrub_secrets(str(exc))}[/red]")
        raise typer.Exit(code=1) from exc

    snippet = yaml.safe_dump({"providers": {cleaned_slug: provider_entry}}, sort_keys=False)

    if not apply:
        console.print(f"[bold]Dry-run preview for provider '{cleaned_slug}' (no files modified):[/bold]")
        console.print(Syntax(snippet.rstrip(), "yaml"))
        console.print(f".env scaffold line: # {primary_env_var}=\"\"")
        console.print("Re-run with --apply to write changes atomically.")
        return

    secret_value: str | None = None
    if prompt_key:
        entered = typer.prompt(f"Enter API key for {primary_env_var}", hide_input=True).strip()
        if not entered or any(ch in entered for ch in ("\r", "\n", "\x00", '"', "'")):
            console.print("[red]Error: invalid or empty API key input.[/red]")
            raise typer.Exit(code=1)
        secret_value = entered

    try:
        original_yaml_text = config_path.read_text(encoding="utf-8") if config_path.exists() else ""
        yaml_text = _upsert_yaml_provider_preserving_comments(
            original_yaml_text,
            cleaned_slug,
            provider_entry,
            updated_yaml,
        )
        env_text, env_preview = _render_dotenv_update(env_path, primary_env_var, secret_value)
        _atomic_write_text(config_path, yaml_text)
        _atomic_write_text(env_path, env_text, mode=0o600)
    except (OSError, ValueError) as exc:
        console.print(f"[red]Failed to write files: {scrub_secrets(str(exc))}[/red]")
        raise typer.Exit(code=1) from exc

    console.print(f"[green]Added provider '{cleaned_slug}' to {config_path}.[/green]")
    console.print(f"[green]Updated {env_path} ({env_preview}).[/green]")


@provider_app.command("validate")
def provider_validate(
    config_path: Path = typer.Option(
        Path("gateway.yaml"), "--config-path", "--config", help="Path to gateway.yaml."
    ),
    env_path: Path = typer.Option(Path(".env"), "--env-path", "--env", help="Path to .env file."),
    probe_upstream: bool = typer.Option(
        False, "--probe", help="Run hardened GET /models probe against configured providers."
    ),
    provider_slug: str | None = typer.Option(
        None, "--provider", help="Optional provider slug filter."
    ),
    json_output: bool = typer.Option(False, "--json", help="Print validation report as JSON."),
) -> None:
    """Validate gateway.yaml schema, .env syntax, URL safety, symlinks, and optional probe."""
    errors: list[str] = []
    warnings: list[str] = []
    probe_rows: list[dict[str, str]] = []
    registry: ProviderRegistry | None = None
    server: ServerSettings | None = None
    env_map: dict[str, str] = {}
    accounts: list[AccountSlot] = []
    degraded: list[DegradedProvider] = []

    try:
        raw_yaml = _load_yaml_mapping(config_path, required=True)
        registry, yaml_schema = ProviderRegistry.from_yaml_dict(raw_yaml)
    except (FileNotFoundError, ValidationError, ValueError, yaml.YAMLError) as exc:
        errors.append(f"gateway.yaml validation error: {scrub_secrets(str(exc))}")
        yaml_schema = None

    env_errors, env_warnings = audit_dotenv_syntax(env_path)
    errors.extend(env_errors)
    warnings.extend(env_warnings)

    if registry is not None and yaml_schema is not None:
        env_map = merge_env(
            env_path if (env_path.exists() and not env_path.is_symlink()) else None,
            process_env={},
            extra_runtime_vars=registry.runtime_env_vars(),
        )
        server = _build_server_settings(yaml_schema.server, env_map)
        if provider_slug is not None and registry.get_spec(provider_slug) is None:
            errors.append(f"Provider '{provider_slug}' is not registered in {config_path}")

        errors.extend(_validate_registry_urls(registry, server, env_map))

        if not env_errors:
            try:
                accounts, degraded = resolve_accounts(env_map, registry=registry, server=server)
                for item in degraded:
                    warnings.append(
                        f"Degraded provider '{item.provider}': {scrub_secrets(item.reason)}"
                    )
            except (SSRFBlockedError, ValueError) as exc:
                errors.append(f"Account resolution failed: {scrub_secrets(str(exc))}")

    if probe_upstream and not errors and registry is not None and server is not None:
        cfg = GatewayConfig(
            server=server,
            client_keys=set(),
            accounts=accounts,
            provider_defaults={},
            model_limits={},
            langfuse=LangfuseSettings(enabled=False),
            providers=registry.specs_dict(),
            degraded_providers=degraded,
        )
        matching_accounts = [
            acc for acc in accounts if provider_slug is None or acc.provider == provider_slug
        ]
        if not matching_accounts:
            errors.append(
                f"No active accounts found to probe"
                + (f" for provider '{provider_slug}'" if provider_slug else "")
            )
        else:
            probe_rows, all_ok = asyncio.run(_run_probe(cfg, provider_filter=provider_slug))
            if not all_ok:
                errors.append("One or more upstream provider probes failed")

    report = {
        "valid": len(errors) == 0,
        "errors": errors,
        "warnings": warnings,
        "probed": probe_rows,
    }

    if json_output:
        typer.echo(json.dumps(report, indent=2))
    else:
        for warning in warnings:
            console.print(f"[yellow]WARN: {warning}[/yellow]")
        for err in errors:
            console.print(f"[red]FAIL: {err}[/red]")
        if probe_rows:
            probe_table = Table(title="Provider Validate Probe")
            probe_table.add_column("Slot ID")
            probe_table.add_column("Provider")
            probe_table.add_column("Status")
            probe_table.add_column("Model Count")
            for row in probe_rows:
                probe_table.add_row(
                    row["slot_id"], row["provider"], row["status"], row["model_count"]
                )
            console.print(probe_table)
        if not errors:
            console.print("[green]Validation passed.[/green]")

    if errors:
        raise typer.Exit(code=1)


def _resolve_tui_base_url(cfg: GatewayConfig, url: str | None) -> str:
    if url is not None and url.strip():
        return url.strip().rstrip("/")
    host = cfg.server.host.strip()
    if host in ("", "0.0.0.0"):
        connect_host = "127.0.0.1"
    elif host == "::":
        connect_host = "[::1]"
    elif ":" in host and not host.startswith("["):
        connect_host = f"[{host}]"
    else:
        connect_host = host
    return f"http://{connect_host}:{cfg.server.port}"


def _resolve_tui_api_key(
    cfg: GatewayConfig,
    api_key: str | None,
    *,
    base_url: str | None = None,
) -> str | None:
    if api_key is not None:
        cleaned = api_key.strip()
        if cleaned:
            return cleaned
    target_url = base_url if base_url is not None else _resolve_tui_base_url(cfg, None)
    target_host = urlsplit(target_url).hostname or ""
    if not is_loopback_bind_host(target_host):
        raise typer.BadParameter(
            f"Refusing to auto-forward local .env API keys to non-loopback URL '{target_url}'. "
            "Pass --api-key explicitly for remote targets.",
            param_hint="--api-key",
        )
    if api_key is not None:
        return None
    if cfg.admin_keys:
        return sorted(cfg.admin_keys)[0]
    if cfg.client_keys:
        return sorted(cfg.client_keys)[0]
    return None


def _is_tui_interactive_tty() -> bool:
    term = os.environ.get("TERM", "").strip().lower()
    return bool(sys.stdout.isatty() and sys.stdin.isatty() and term != "dumb")


def _build_tui_client(
    *,
    base_url: str,
    api_key: str | None,
    cfg: GatewayConfig,
    offline: bool,
) -> GatewayTuiClient:
    return GatewayTuiClient(
        base_url=base_url,
        api_key=api_key,
        sqlite_path=cfg.server.sqlite_path,
        config=cfg,
        force_offline=offline,
    )


async def _fetch_oneshot_tui_snapshot(client: GatewayTuiClient) -> TuiSnapshot:
    async with client:
        snapshot = await client.fetch_snapshot()
        if snapshot.mode == "LIVE" and not snapshot.events:
            raw_events = await client.fetch_recent_events(tail=25)
            snapshot.events = [event_row_from_dict(item) for item in raw_events]
        return snapshot


def _render_tui_plain(
    snapshot: TuiSnapshot,
    *,
    no_color: bool,
    search: str = "",
) -> None:
    term = os.environ.get("TERM", "").strip().lower()
    disable_color = no_color or bool(os.environ.get("NO_COLOR")) or (term == "dumb")
    plain_console = Console(no_color=disable_color, highlight=not disable_color)

    badge = format_connection_badge(snapshot.mode)
    req_str = str(snapshot.requests_total) if snapshot.requests_total is not None else "n/a"
    fail_str = str(snapshot.failovers_total) if snapshot.failovers_total is not None else "n/a"
    inflight_str = str(snapshot.active_requests) if snapshot.active_requests is not None else "n/a"
    models_cnt = snapshot.catalog_model_count if snapshot.catalog_model_count is not None else len(snapshot.model_pools)
    filter_note = f" | search={search.strip()}" if search.strip() else ""
    plain_console.print(
        f"{badge} | url={snapshot.base_url or 'local'} | pt_date={snapshot.pt_date or '-'} | "
        f"uptime={format_uptime(snapshot.uptime_seconds)} | models={models_cnt} | "
        f"requests={req_str} | failovers={fail_str} | inflight={inflight_str}{filter_note}",
        markup=False,
    )

    if snapshot.degraded_providers:
        deg_table = Table(title="Degraded Providers")
        deg_table.add_column("Provider")
        deg_table.add_column("Reason")
        deg_table.add_column("Missing Vars")
        for item in snapshot.degraded_providers:
            deg_table.add_row(item.provider, item.reason, ", ".join(item.missing_vars) or "-")
        plain_console.print(deg_table)

    pools = filter_model_pools(snapshot, show_all=True, query=search)
    pool_table = Table(title=f"Model Pools ({len(pools)})")
    pool_table.add_column("Model")
    pool_table.add_column("Providers")
    pool_table.add_column("RPM")
    pool_table.add_column("TPM")
    pool_table.add_column("RPD")
    pool_table.add_column("Tokens")
    pool_table.add_column("InFlight")
    pool_table.add_column("Circuit")
    pool_table.add_column("Cooldown")
    for row in pools:
        pool_table.add_row(
            row.model,
            ", ".join(row.providers) or "-",
            format_quota_triplet(row.rpm_used, row.rpm_limit, row.rpm_remaining),
            format_quota_triplet(row.tpm_used, row.tpm_limit, row.tpm_remaining, compact=True),
            format_quota_triplet(row.rpd_used, row.rpd_limit, row.rpd_remaining),
            format_compact_number(row.daily_tokens_used),
            "n/a" if row.in_flight is None else str(row.in_flight),
            format_circuit_badge(row.circuit_state),
            format_cooldown(row.cooldown_seconds),
        )
    plain_console.print(pool_table)

    slots = filter_account_slots(snapshot, show_all=True, query=search)
    slot_table = Table(title=f"Account Slots ({len(slots)})")
    slot_table.add_column("Slot")
    slot_table.add_column("Provider")
    slot_table.add_column("Model")
    slot_table.add_column("RPM")
    slot_table.add_column("TPM")
    slot_table.add_column("RPD")
    slot_table.add_column("Tokens")
    slot_table.add_column("InFlight")
    slot_table.add_column("Circuit")
    slot_table.add_column("Cooldown")
    for row in slots:
        slot_table.add_row(
            row.slot_id,
            row.provider,
            row.model,
            format_quota_triplet(row.rpm_used, row.rpm_limit, row.rpm_remaining),
            format_quota_triplet(row.tpm_used, row.tpm_limit, row.tpm_remaining, compact=True),
            format_quota_triplet(row.rpd_used, row.rpd_limit, row.rpd_remaining),
            format_compact_number(row.daily_tokens_used),
            "n/a" if row.in_flight is None else str(row.in_flight),
            format_circuit_badge(row.circuit_state),
            format_cooldown(row.cooldown_seconds, row.cooldown_reason),
        )
    plain_console.print(slot_table)

    if snapshot.events:
        ev_table = Table(title=f"Recent Events ({len(snapshot.events)})")
        ev_table.add_column("Time")
        ev_table.add_column("Event")
        ev_table.add_column("Provider")
        ev_table.add_column("Slot")
        ev_table.add_column("Model")
        ev_table.add_column("Status")
        ev_table.add_column("Detail")
        for ev in snapshot.events[-20:]:
            detail = (
                f"cd {format_cooldown(ev.cooldown_seconds)}"
                if ev.cooldown_seconds
                else (format_ms(ev.latency_ms) if ev.latency_ms is not None else (ev.reason or "-"))
            )
            ev_table.add_row(
                ev.timestamp_str,
                ev.event_type,
                ev.provider or "-",
                ev.account_id or "-",
                ev.model or "-",
                str(ev.status_code) if ev.status_code else "-",
                detail,
            )
        plain_console.print(ev_table)

    if snapshot.error_message:
        plain_console.print(f"Note: {snapshot.error_message}", markup=False)


@app.command()
def tui(
    url: str | None = typer.Option(
        None, "--url", help="Gateway base URL (defaults to GATEWAY_HOST/GATEWAY_PORT)."
    ),
    api_key: str | None = typer.Option(
        None, "--api-key", help="Gateway Bearer key (auto-reads from .env client keys if omitted)."
    ),
    plain: bool = typer.Option(
        False, "--plain", help="Render non-interactive Rich/ASCII tables and exit."
    ),
    json_output: bool = typer.Option(
        False, "--json", help="Print snapshot as pure JSON (zero ANSI) and exit."
    ),
    offline: bool = typer.Option(
        False, "--offline", help="Read local SQLite ledger read-only without HTTP requests."
    ),
    refresh: float = typer.Option(
        1.0, "--refresh", min=0.2, help="Dashboard refresh interval in seconds."
    ),
    no_color: bool = typer.Option(
        False, "--no-color", help="Disable terminal color output."
    ),
    search: str | None = typer.Option(
        None, "--search", "-s", help="Pre-fill TUI filter / search query."
    ),
    config_path: Path = typer.Option(
        Path("gateway.yaml"), "--config-path", "--config", help="Path to gateway.yaml."
    ),
    env_path: Path = typer.Option(
        Path(".env"), "--env-path", "--env", help="Path to .env file."
    ),
) -> None:
    """Launch the hybrid live/offline observability TUI dashboard."""
    cfg = load_config(config_path=config_path, env_path=env_path)
    resolved_url = _resolve_tui_base_url(cfg, url)
    resolved_key = None if offline else _resolve_tui_api_key(cfg, api_key, base_url=resolved_url)
    client = _build_tui_client(
        base_url=resolved_url,
        api_key=resolved_key,
        cfg=cfg,
        offline=offline,
    )
    cleaned_search = (search or "").strip()

    if json_output:
        snapshot = asyncio.run(_fetch_oneshot_tui_snapshot(client))
        out_dict = snapshot_to_json_dict(snapshot)
        if cleaned_search:
            matched_pools = {row.model for row in filter_model_pools(snapshot, show_all=True, query=cleaned_search)}
            matched_slots = {
                (row.slot_id, row.model)
                for row in filter_account_slots(snapshot, show_all=True, query=cleaned_search)
            }
            out_dict["model_pools"] = [item for item in out_dict["model_pools"] if item["model"] in matched_pools]
            out_dict["account_slots"] = [
                item for item in out_dict["account_slots"] if (item["slot_id"], item["model"]) in matched_slots
            ]
        typer.echo(json.dumps(out_dict, indent=2))
        return

    if plain or not _is_tui_interactive_tty():
        snapshot = asyncio.run(_fetch_oneshot_tui_snapshot(client))
        _render_tui_plain(snapshot, no_color=no_color, search=cleaned_search)
        return

    tui_app = MinusGatewayTuiApp(
        client=client,
        refresh_interval=refresh,
        initial_offline=offline,
        no_color=no_color,
        initial_filter=cleaned_search,
    )
    tui_app.run()


def _parse_token_ttl(raw: str | None, *, lifetime: str) -> int | None:
    """Parse a CLI token TTL option into integer seconds or None for non-expiring long tokens."""
    clean_lifetime = lifetime.strip().lower()
    if clean_lifetime not in _ALLOWED_TOKEN_LIFETIMES:
        raise typer.BadParameter(
            f"Invalid lifetime '{lifetime}'. Must be 'short' or 'long'.",
            param_hint="--lifetime",
        )
    if raw is None:
        return 3600 if clean_lifetime == "short" else None

    cleaned = raw.strip().lower()
    if not cleaned:
        raise typer.BadParameter("TTL cannot be empty.", param_hint="--ttl")
    if cleaned in _NEVER_TTL_LITERALS:
        if clean_lifetime == "short":
            raise typer.BadParameter(
                "Short-lived tokens cannot have a null or 'never' TTL.",
                param_hint="--ttl",
            )
        return None

    match = _TOKEN_TTL_RE.fullmatch(cleaned)
    if match is None:
        raise typer.BadParameter(
            f"Invalid TTL '{raw}'. Use integer seconds or suffixes s, m, h, d (e.g. 15m, 1h, 7d, 30d), or 'never'.",
            param_hint="--ttl",
        )
    amount = int(match.group(1))
    unit = (match.group(2) or "s").lower()
    ttl_seconds = amount * _TOKEN_TTL_FACTORS[unit]
    if ttl_seconds <= 0:
        raise typer.BadParameter("TTL must be a positive duration.", param_hint="--ttl")
    return ttl_seconds


def _known_secrets_for_tokens_cli(
    cfg: GatewayConfig,
    api_key: str | None = None,
) -> list[str]:
    secrets_list = _known_secrets_for_config(cfg) + list(cfg.admin_keys)
    if api_key:
        secrets_list.append(api_key)
    return secrets_list


def _format_token_timestamp(ts: float | None, *, none_label: str = "-") -> str:
    if ts is None:
        return none_label
    return datetime.fromtimestamp(float(ts), tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _extract_http_error_message(
    status_code: int,
    body: Any,
    *,
    known_secrets: Iterable[str],
) -> str:
    raw = ""
    if isinstance(body, dict):
        err = body.get("error")
        if isinstance(err, dict) and err.get("message"):
            raw = str(err["message"])
        elif body.get("detail"):
            raw = str(body["detail"])
        else:
            raw = json.dumps(body)
    elif body is not None:
        raw = str(body).strip()
    message = f"HTTP {status_code}: {raw}" if raw else f"HTTP {status_code}"
    return scrub_secrets(message, known_secrets=known_secrets)


async def _tokens_http_request(
    *,
    method: str,
    base_url: str,
    path: str,
    api_key: str | None,
    allowed_cidrs: tuple[str, ...],
    json_body: dict[str, Any] | None = None,
) -> tuple[int, Any]:
    headers: dict[str, str] = {}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    async with build_hardened_async_client(
        timeout=httpx.Timeout(10.0, connect=5.0),
        allow_local=True,
        allowed_cidrs=allowed_cidrs,
    ) as client:
        target_url = f"{base_url.rstrip('/')}{path}"
        if json_body is not None:
            resp = await client.request(method, target_url, headers=headers, json=json_body)
        else:
            resp = await client.request(method, target_url, headers=headers)
        try:
            body: Any = resp.json()
        except ValueError:
            body = resp.text
        return resp.status_code, body


def _normalize_cli_csv_flag(values: list[str] | None) -> list[str] | None:
    if not values:
        return None
    items: list[str] = []
    for raw in values:
        for part in str(raw).split(","):
            cleaned = part.strip()
            if cleaned and cleaned not in items:
                items.append(cleaned)
    return items or None


async def _offline_create_token(
    sqlite_path: str,
    *,
    name: str,
    role: str,
    lifetime: str,
    ttl_seconds: int | None,
    allowed_models: list[str] | None = None,
    allowed_providers: list[str] | None = None,
    allowed_mcp_tools: list[str] | None = None,
    dlp_enabled: bool = False,
    rpm_limit: int | None = None,
    rpd_limit: int | None = None,
    max_tokens_budget: int | None = None,
) -> dict[str, Any]:
    ledger = QuotaLedger(sqlite_path=sqlite_path)
    try:
        created = await ledger.create_api_token(
            name=name,
            role=role,
            lifetime_kind=lifetime,
            ttl_seconds=ttl_seconds,
            created_by="cli-offline",
            allowed_models=allowed_models,
            allowed_providers=allowed_providers,
            allowed_mcp_tools=allowed_mcp_tools,
            dlp_enabled=dlp_enabled,
            rpm_limit=rpm_limit,
            rpd_limit=rpd_limit,
            max_tokens_budget=max_tokens_budget,
        )
        created.pop("_auth_record", None)
        created["warning"] = "Copy this token now; it will not be shown again."
        return created
    finally:
        ledger.close()


async def _offline_list_tokens(sqlite_path: str) -> dict[str, Any]:
    if (
        not sqlite_path
        or sqlite_path == ":memory:"
        or sqlite_path.startswith("file::memory:")
        or "mode=memory" in sqlite_path
    ):
        return {"object": "list", "data": []}
    if not sqlite_path.startswith("file:") and not Path(sqlite_path).exists():
        return {"object": "list", "data": []}

    ro_uri = sqlite_ro_uri(sqlite_path)
    conn: sqlite3.Connection | None = None
    try:
        conn = sqlite3.connect(ro_uri, uri=True, timeout=1.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only = ON")
        has_table = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'api_tokens'"
        ).fetchone()
        if has_table is None:
            return {"object": "list", "data": []}
        existing_cols = {
            str(row["name"])
            for row in conn.execute("PRAGMA table_info(api_tokens)").fetchall()
        }
        selected_cols = [col for col in _API_TOKEN_PUBLIC_COLUMN_NAMES if col in existing_cols]
        if not selected_cols:
            return {"object": "list", "data": []}
        now_ts = time.time()
        rows = conn.execute(
            f"""
            SELECT {", ".join(selected_cols)}
            FROM api_tokens
            ORDER BY created_at DESC, rowid DESC
            """
        ).fetchall()
        return {
            "object": "list",
            "data": [serialize_token_row(row, now_ts=now_ts) for row in rows],
        }
    finally:
        if conn is not None:
            conn.close()


async def _offline_revoke_token(sqlite_path: str, token_id: str) -> dict[str, Any] | None:
    ledger = QuotaLedger(sqlite_path=sqlite_path)
    try:
        revoked = await ledger.revoke_api_token(token_id, revoked_by="cli-offline")
        if revoked is None:
            return None
        return {
            "revoked": True,
            "token_id": str(revoked.get("token_id", token_id)),
            "revoked_at": revoked.get("revoked_at"),
            "token": revoked,
        }
    finally:
        ledger.close()


@tokens_app.command("create")
def tokens_create(
    name: str = typer.Option(..., "--name", "-n", help="Human-readable label for the token."),
    lifetime: str = typer.Option(
        "short", "--lifetime", help="Token lifetime kind: 'short' or 'long'."
    ),
    ttl: str | None = typer.Option(
        None,
        "--ttl",
        help="Token TTL (e.g. 15m, 1h, 6h, 24h, 7d, 30d, 90d, 365d, never, or raw seconds).",
    ),
    role: str = typer.Option(
        "inference", "--role", help="Token permission role: 'inference' or 'admin'."
    ),
    allowed_model: list[str] | None = typer.Option(
        None, "--allowed-model", help="Optional allowed model ID (repeatable or comma-separated)."
    ),
    allowed_provider: list[str] | None = typer.Option(
        None, "--allowed-provider", help="Optional allowed provider slug (repeatable or comma-separated)."
    ),
    allowed_mcp_tool: list[str] | None = typer.Option(
        None, "--allowed-mcp-tool", help="Optional allowed MCP tool name (repeatable or comma-separated)."
    ),
    dlp_enabled: bool = typer.Option(
        False, "--dlp-enabled/--no-dlp-enabled", help="Enable per-token DLP/PII redaction."
    ),
    rpm: int | None = typer.Option(
        None, "--rpm", min=1, help="Optional per-token requests per minute limit."
    ),
    rpd: int | None = typer.Option(
        None, "--rpd", min=1, help="Optional per-token requests per day limit."
    ),
    budget_tokens: int | None = typer.Option(
        None, "--budget-tokens", min=1, help="Optional total token budget for this API token."
    ),
    url: str | None = typer.Option(
        None, "--url", help="Gateway base URL (defaults to GATEWAY_HOST/GATEWAY_PORT)."
    ),
    api_key: str | None = typer.Option(
        None, "--api-key", help="Gateway admin Bearer key (auto-reads from .env if omitted)."
    ),
    offline: bool = typer.Option(
        False, "--offline", help="Write directly to local SQLite ledger without HTTP requests."
    ),
    json_output: bool = typer.Option(
        False, "--json", "--json-output", help="Print created token metadata as JSON."
    ),
    config_path: Path = typer.Option(
        Path("gateway.yaml"), "--config-path", "--config", help="Path to gateway.yaml."
    ),
    env_path: Path = typer.Option(
        Path(".env"), "--env-path", "--env", help="Path to .env file."
    ),
) -> None:
    """Create a short-lived or long-lived gateway API token."""
    clean_name = name.strip()
    if not clean_name:
        raise typer.BadParameter("Token name must not be blank.", param_hint="--name")

    clean_lifetime = lifetime.strip().lower()
    if clean_lifetime not in _ALLOWED_TOKEN_LIFETIMES:
        raise typer.BadParameter(
            f"Invalid lifetime '{lifetime}'. Must be 'short' or 'long'.",
            param_hint="--lifetime",
        )

    clean_role = role.strip().lower()
    if clean_role not in _ALLOWED_TOKEN_ROLES:
        raise typer.BadParameter(
            f"Invalid role '{role}'. Must be 'inference' or 'admin'.",
            param_hint="--role",
        )

    ttl_seconds = _parse_token_ttl(ttl, lifetime=clean_lifetime)
    clean_allowed_models = _normalize_cli_csv_flag(allowed_model)
    clean_allowed_providers = _normalize_cli_csv_flag(allowed_provider)
    clean_allowed_mcp_tools = _normalize_cli_csv_flag(allowed_mcp_tool)

    cfg = load_config(config_path=config_path, env_path=env_path)
    base_url = _resolve_tui_base_url(cfg, url)
    resolved_key = None if offline else _resolve_tui_api_key(cfg, api_key, base_url=base_url)
    known_secrets = _known_secrets_for_tokens_cli(cfg, resolved_key)

    try:
        if offline:
            created = asyncio.run(
                _offline_create_token(
                    cfg.server.sqlite_path,
                    name=clean_name,
                    role=clean_role,
                    lifetime=clean_lifetime,
                    ttl_seconds=ttl_seconds,
                    allowed_models=clean_allowed_models,
                    allowed_providers=clean_allowed_providers,
                    allowed_mcp_tools=clean_allowed_mcp_tools,
                    dlp_enabled=dlp_enabled,
                    rpm_limit=rpm,
                    rpd_limit=rpd,
                    max_tokens_budget=budget_tokens,
                )
            )
        else:
            request_payload: dict[str, Any] = {
                "name": clean_name,
                "lifetime": clean_lifetime,
                "role": clean_role,
                "ttl_seconds": ttl_seconds,
            }
            if clean_allowed_models is not None:
                request_payload["allowed_models"] = clean_allowed_models
            if clean_allowed_providers is not None:
                request_payload["allowed_providers"] = clean_allowed_providers
            if clean_allowed_mcp_tools is not None:
                request_payload["allowed_mcp_tools"] = clean_allowed_mcp_tools
            if dlp_enabled:
                request_payload["dlp_enabled"] = True
            if rpm is not None:
                request_payload["rpm_limit"] = rpm
            if rpd is not None:
                request_payload["rpd_limit"] = rpd
            if budget_tokens is not None:
                request_payload["max_tokens_budget"] = budget_tokens
            status_code, body = asyncio.run(
                _tokens_http_request(
                    method="POST",
                    base_url=base_url,
                    path="/v1/tokens",
                    api_key=resolved_key,
                    allowed_cidrs=cfg.server.allowed_local_cidrs,
                    json_body=request_payload,
                )
            )
            if status_code not in (200, 201) or not isinstance(body, dict):
                err_msg = _extract_http_error_message(
                    status_code, body, known_secrets=known_secrets
                )
                console.print(f"[red]Error creating token: {err_msg}[/red]")
                raise typer.Exit(code=1)
            created = dict(body)
            created.pop("_auth_record", None)
    except typer.Exit:
        raise
    except (httpx.HTTPError, SSRFBlockedError, ValueError, sqlite3.Error) as exc:
        scrubbed = scrub_secrets(str(exc) or type(exc).__name__, known_secrets=known_secrets)
        console.print(f"[red]Error creating token: {scrubbed}[/red]")
        raise typer.Exit(code=1) from exc

    if json_output:
        typer.echo(json.dumps(created, indent=2))
        return

    warning_text = str(created.get("warning") or "Copy this token now; it will not be shown again.")
    console.print(f"[bold yellow]WARNING: {warning_text}[/bold yellow]")
    console.print(f"Token: {created.get('token', '')}", markup=False)
    console.print(
        f"ID: {created.get('token_id', '-')} | Name: {created.get('name', '-')} | "
        f"Role: {created.get('role', '-')} | Lifetime: {created.get('lifetime', '-')} | "
        f"Expires: {_format_token_timestamp(created.get('expires_at'), none_label='never')}",
        markup=False,
    )


@tokens_app.command("list")
def tokens_list(
    url: str | None = typer.Option(
        None, "--url", help="Gateway base URL (defaults to GATEWAY_HOST/GATEWAY_PORT)."
    ),
    api_key: str | None = typer.Option(
        None, "--api-key", help="Gateway admin Bearer key (auto-reads from .env if omitted)."
    ),
    offline: bool = typer.Option(
        False, "--offline", help="Read directly from local SQLite ledger without HTTP requests."
    ),
    json_output: bool = typer.Option(
        False, "--json", "--json-output", help="Print tokens list as JSON."
    ),
    config_path: Path = typer.Option(
        Path("gateway.yaml"), "--config-path", "--config", help="Path to gateway.yaml."
    ),
    env_path: Path = typer.Option(
        Path(".env"), "--env-path", "--env", help="Path to .env file."
    ),
) -> None:
    """List gateway API tokens without exposing secrets."""
    cfg = load_config(config_path=config_path, env_path=env_path)
    base_url = _resolve_tui_base_url(cfg, url)
    resolved_key = None if offline else _resolve_tui_api_key(cfg, api_key, base_url=base_url)
    known_secrets = _known_secrets_for_tokens_cli(cfg, resolved_key)

    try:
        if offline:
            payload = asyncio.run(_offline_list_tokens(cfg.server.sqlite_path))
        else:
            status_code, body = asyncio.run(
                _tokens_http_request(
                    method="GET",
                    base_url=base_url,
                    path="/v1/tokens",
                    api_key=resolved_key,
                    allowed_cidrs=cfg.server.allowed_local_cidrs,
                )
            )
            if status_code != 200 or not isinstance(body, dict):
                err_msg = _extract_http_error_message(
                    status_code, body, known_secrets=known_secrets
                )
                console.print(f"[red]Error listing tokens: {err_msg}[/red]")
                raise typer.Exit(code=1)
            payload = body
    except typer.Exit:
        raise
    except (httpx.HTTPError, SSRFBlockedError, ValueError, sqlite3.Error) as exc:
        scrubbed = scrub_secrets(str(exc) or type(exc).__name__, known_secrets=known_secrets)
        console.print(f"[red]Error listing tokens: {scrubbed}[/red]")
        raise typer.Exit(code=1) from exc

    if json_output:
        typer.echo(json.dumps(payload, indent=2))
        return

    rows = payload.get("data") if isinstance(payload.get("data"), list) else []
    table = Table(title=f"Gateway API Tokens ({len(rows)})")
    table.add_column("Token ID", no_wrap=True)
    table.add_column("Name")
    table.add_column("Prefix", no_wrap=True)
    table.add_column("Lifetime", no_wrap=True)
    table.add_column("Role", no_wrap=True)
    table.add_column("Status", no_wrap=True)
    table.add_column("Expires")
    table.add_column("Last Used")

    for row in rows:
        if not isinstance(row, dict):
            continue
        table.add_row(
            str(row.get("token_id") or "-"),
            str(row.get("name") or "-"),
            str(row.get("token_prefix") or "-"),
            str(row.get("lifetime") or "-"),
            str(row.get("role") or "-"),
            str(row.get("status") or "-"),
            _format_token_timestamp(row.get("expires_at"), none_label="never"),
            _format_token_timestamp(row.get("last_used_at"), none_label="-"),
        )
    console.print(table)


@tokens_app.command("revoke")
def tokens_revoke(
    token_id: str = typer.Argument(..., help="Token ID (tok_...) to revoke."),
    url: str | None = typer.Option(
        None, "--url", help="Gateway base URL (defaults to GATEWAY_HOST/GATEWAY_PORT)."
    ),
    api_key: str | None = typer.Option(
        None, "--api-key", help="Gateway admin Bearer key (auto-reads from .env if omitted)."
    ),
    offline: bool = typer.Option(
        False, "--offline", help="Revoke directly in local SQLite ledger without HTTP requests."
    ),
    json_output: bool = typer.Option(
        False, "--json", "--json-output", help="Print revocation response as JSON."
    ),
    config_path: Path = typer.Option(
        Path("gateway.yaml"), "--config-path", "--config", help="Path to gateway.yaml."
    ),
    env_path: Path = typer.Option(
        Path(".env"), "--env-path", "--env", help="Path to .env file."
    ),
) -> None:
    """Revoke a gateway API token by its token ID."""
    clean_token_id = token_id.strip()
    if not clean_token_id:
        raise typer.BadParameter("Token ID must not be blank.", param_hint="TOKEN_ID")

    cfg = load_config(config_path=config_path, env_path=env_path)
    base_url = _resolve_tui_base_url(cfg, url)
    resolved_key = None if offline else _resolve_tui_api_key(cfg, api_key, base_url=base_url)
    known_secrets = _known_secrets_for_tokens_cli(cfg, resolved_key)

    try:
        if offline:
            result = asyncio.run(_offline_revoke_token(cfg.server.sqlite_path, clean_token_id))
            if result is None:
                safe_id = scrub_secrets(clean_token_id, known_secrets=known_secrets)
                console.print(f"[red]Error revoking token: Token '{safe_id}' not found.[/red]")
                raise typer.Exit(code=1)
        else:
            encoded_id = quote(clean_token_id, safe="")
            status_code, body = asyncio.run(
                _tokens_http_request(
                    method="DELETE",
                    base_url=base_url,
                    path=f"/v1/tokens/{encoded_id}",
                    api_key=resolved_key,
                    allowed_cidrs=cfg.server.allowed_local_cidrs,
                )
            )
            if status_code != 200 or not isinstance(body, dict):
                err_msg = _extract_http_error_message(
                    status_code, body, known_secrets=known_secrets
                )
                console.print(f"[red]Error revoking token: {err_msg}[/red]")
                raise typer.Exit(code=1)
            result = body
    except typer.Exit:
        raise
    except (httpx.HTTPError, SSRFBlockedError, ValueError, sqlite3.Error) as exc:
        scrubbed = scrub_secrets(str(exc) or type(exc).__name__, known_secrets=known_secrets)
        console.print(f"[red]Error revoking token: {scrubbed}[/red]")
        raise typer.Exit(code=1) from exc

    if json_output:
        typer.echo(json.dumps(result, indent=2))
        return

    revoked_at_str = _format_token_timestamp(result.get("revoked_at"))
    console.print(
        f"Revoked token {result.get('token_id', clean_token_id)} (revoked_at={revoked_at_str}).",
        markup=False,
    )
