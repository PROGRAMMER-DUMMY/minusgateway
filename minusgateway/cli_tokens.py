"""Token management CLI helpers and Typer subcommands for minusgateway."""

from __future__ import annotations

import asyncio
import json
import re
import sqlite3
import time
from collections.abc import Callable, Coroutine, Iterable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx
import typer
from rich.console import Console
from rich.table import Table

from minusgateway.models import GatewayConfig
from minusgateway.quota_ledger import (
    _API_TOKEN_PUBLIC_COLUMN_NAMES,
    QuotaLedger,
    serialize_token_row,
    sqlite_ro_uri,
)
from minusgateway.security import (
    SSRFBlockedError,
    build_hardened_async_client,
    scrub_secrets,
)

_TOKEN_TTL_RE = re.compile(r"^(\d+)([smhd])?$", re.IGNORECASE)
_ALLOWED_TOKEN_LIFETIMES = frozenset({"short", "long"})
_ALLOWED_TOKEN_ROLES = frozenset({"inference", "admin"})
_TOKEN_TTL_FACTORS: dict[str, int] = {"s": 1, "m": 60, "h": 3600, "d": 86400}
_NEVER_TTL_LITERALS = frozenset({"never", "none", "infinite", "eternal"})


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
    secrets_list = (
        [acc.api_key for acc in cfg.accounts]
        + list(cfg.client_keys)
        + list(cfg.admin_keys)
    )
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
    ledger_cls: type[QuotaLedger] = QuotaLedger,
) -> dict[str, Any]:
    ledger = ledger_cls(sqlite_path=sqlite_path)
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


async def _offline_revoke_token(
    sqlite_path: str,
    token_id: str,
    *,
    ledger_cls: type[QuotaLedger] = QuotaLedger,
) -> dict[str, Any] | None:
    ledger = ledger_cls(sqlite_path=sqlite_path)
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


def register_token_commands(
    tokens_app: typer.Typer,
    *,
    get_console: Callable[[], Console],
    get_load_config: Callable[[], Callable[..., GatewayConfig]],
    get_resolve_base_url: Callable[[], Callable[[GatewayConfig, str | None], str]],
    get_resolve_api_key: Callable[[], Callable[..., str | None]],
    get_http_request: Callable[[], Callable[..., Coroutine[Any, Any, tuple[int, Any]]]] = (
        lambda: _tokens_http_request
    ),
    get_ledger_cls: Callable[[], type[QuotaLedger]] = lambda: QuotaLedger,
) -> None:
    """Register the `tokens` Typer subcommands with injectable resolvers for CLI monkeypatching."""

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
            None,
            "--allowed-model",
            help="Optional allowed model ID (repeatable or comma-separated).",
        ),
        allowed_provider: list[str] | None = typer.Option(
            None,
            "--allowed-provider",
            help="Optional allowed provider slug (repeatable or comma-separated).",
        ),
        allowed_mcp_tool: list[str] | None = typer.Option(
            None,
            "--allowed-mcp-tool",
            help="Optional allowed MCP tool name (repeatable or comma-separated).",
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

        active_console = get_console()
        cfg = get_load_config()(config_path=config_path, env_path=env_path)
        base_url = get_resolve_base_url()(cfg, url)
        resolved_key = (
            None if offline else get_resolve_api_key()(cfg, api_key, base_url=base_url)
        )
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
                        ledger_cls=get_ledger_cls(),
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
                    get_http_request()(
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
                    active_console.print(f"[red]Error creating token: {err_msg}[/red]")
                    raise typer.Exit(code=1)
                created = dict(body)
                created.pop("_auth_record", None)
        except typer.Exit:
            raise
        except (httpx.HTTPError, SSRFBlockedError, ValueError, sqlite3.Error) as exc:
            scrubbed = scrub_secrets(str(exc) or type(exc).__name__, known_secrets=known_secrets)
            active_console.print(f"[red]Error creating token: {scrubbed}[/red]")
            raise typer.Exit(code=1) from exc

        if json_output:
            typer.echo(json.dumps(created, indent=2))
            return

        warning_text = str(
            created.get("warning") or "Copy this token now; it will not be shown again."
        )
        active_console.print(f"[bold yellow]WARNING: {warning_text}[/bold yellow]")
        active_console.print(f"Token: {created.get('token', '')}", markup=False)
        active_console.print(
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
        active_console = get_console()
        cfg = get_load_config()(config_path=config_path, env_path=env_path)
        base_url = get_resolve_base_url()(cfg, url)
        resolved_key = (
            None if offline else get_resolve_api_key()(cfg, api_key, base_url=base_url)
        )
        known_secrets = _known_secrets_for_tokens_cli(cfg, resolved_key)

        try:
            if offline:
                payload = asyncio.run(_offline_list_tokens(cfg.server.sqlite_path))
            else:
                status_code, body = asyncio.run(
                    get_http_request()(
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
                    active_console.print(f"[red]Error listing tokens: {err_msg}[/red]")
                    raise typer.Exit(code=1)
                payload = body
        except typer.Exit:
            raise
        except (httpx.HTTPError, SSRFBlockedError, ValueError, sqlite3.Error) as exc:
            scrubbed = scrub_secrets(str(exc) or type(exc).__name__, known_secrets=known_secrets)
            active_console.print(f"[red]Error listing tokens: {scrubbed}[/red]")
            raise typer.Exit(code=1) from exc

        if json_output:
            typer.echo(json.dumps(payload, indent=2))
            return

        raw_rows = payload.get("data")
        rows: list[Any] = raw_rows if isinstance(raw_rows, list) else []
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
        active_console.print(table)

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

        active_console = get_console()
        cfg = get_load_config()(config_path=config_path, env_path=env_path)
        base_url = get_resolve_base_url()(cfg, url)
        resolved_key = (
            None if offline else get_resolve_api_key()(cfg, api_key, base_url=base_url)
        )
        known_secrets = _known_secrets_for_tokens_cli(cfg, resolved_key)

        try:
            if offline:
                result = asyncio.run(
                    _offline_revoke_token(
                        cfg.server.sqlite_path,
                        clean_token_id,
                        ledger_cls=get_ledger_cls(),
                    )
                )
                if result is None:
                    safe_id = scrub_secrets(clean_token_id, known_secrets=known_secrets)
                    active_console.print(
                        f"[red]Error revoking token: Token '{safe_id}' not found.[/red]"
                    )
                    raise typer.Exit(code=1)
            else:
                encoded_id = quote(clean_token_id, safe="")
                status_code, body = asyncio.run(
                    get_http_request()(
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
                    active_console.print(f"[red]Error revoking token: {err_msg}[/red]")
                    raise typer.Exit(code=1)
                result = body
        except typer.Exit:
            raise
        except (httpx.HTTPError, SSRFBlockedError, ValueError, sqlite3.Error) as exc:
            scrubbed = scrub_secrets(str(exc) or type(exc).__name__, known_secrets=known_secrets)
            active_console.print(f"[red]Error revoking token: {scrubbed}[/red]")
            raise typer.Exit(code=1) from exc

        if json_output:
            typer.echo(json.dumps(result, indent=2))
            return

        revoked_at_str = _format_token_timestamp(result.get("revoked_at"))
        active_console.print(
            f"Revoked token {result.get('token_id', clean_token_id)} (revoked_at={revoked_at_str}).",
            markup=False,
        )
