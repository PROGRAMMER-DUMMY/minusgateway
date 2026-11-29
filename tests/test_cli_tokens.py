"""Unit and integration tests for `minusgateway tokens` CLI commands."""

from __future__ import annotations

import ast
import json
from pathlib import Path
import sqlite3
from typing import Any

import pytest
from typer.testing import CliRunner

import minusgateway.cli as cli_mod
from minusgateway.cli import app
from minusgateway.quota_ledger import QuotaLedger

runner = CliRunner()

_FORBIDDEN_LIST_FIELDS = frozenset(
    {
        "secret",
        "token",
        "plaintext",
        "token_hash",
        "hash",
        "salt",
        "digest",
        "pepper",
        "_auth_record",
    }
)


def _write_cli_tokens_env(tmp_path: Path, db_name: str = "cli_tokens.db") -> Path:
    db_path = (tmp_path / db_name).resolve()
    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n".join(
            [
                'GATEWAY_API_KEY="mgw-cli-admin-key"',
                'GATEWAY_ADMIN_KEYS="mgw-cli-admin-key"',
                f'GATEWAY_SQLITE_PATH="{db_path.as_posix()}"',
                'LANGFUSE_ENABLED="false"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    return env_file


def test_cli_tokens_test_file_hygiene() -> None:
    source = Path(__file__).read_text(encoding="utf-8")
    tree = ast.parse(source, filename=__file__)
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            for child in ast.walk(node):
                assert not isinstance(child, (ast.Import, ast.ImportFrom)), (
                    f"Inline import found inside {node.name}"
                )
    assert "\u2014" not in source
    debug_marker = "[" + "DEBUG]"
    assert debug_marker not in source
    assert not any(ord(ch) > 0x1F300 for ch in source)


def test_tokens_offline_create_list_revoke_lifecycle(tmp_path: Path) -> None:
    env_file = _write_cli_tokens_env(tmp_path)
    base_args = ["--config-path", "gateway.yaml", "--env-path", str(env_file)]

    short_res = runner.invoke(
        app,
        [
            "tokens",
            "create",
            "--offline",
            "--name",
            "cli-short",
            "--lifetime",
            "short",
            "--ttl",
            "15m",
            "--role",
            "inference",
            "--json",
            *base_args,
        ],
    )
    assert short_res.exit_code == 0, short_res.output
    assert "_auth_record" not in short_res.stdout
    short_payload = json.loads(short_res.stdout)
    assert short_payload["token"].startswith("mgw_short_")
    assert "_auth_record" not in short_payload
    assert short_payload["status"] == "active"
    assert short_payload["ttl_seconds"] == 900
    assert short_payload["role"] == "inference"
    assert short_payload["lifetime"] == "short"
    assert short_payload["name"] == "cli-short"
    assert short_payload["expires_at"] is not None
    short_token_id = short_payload["token_id"]
    short_secret = short_payload["token"]

    long_res = runner.invoke(
        app,
        [
            "tokens",
            "create",
            "--offline",
            "--name",
            "cli-long",
            "--lifetime",
            "long",
            "--ttl",
            "never",
            "--role",
            "admin",
            "--json",
            *base_args,
        ],
    )
    assert long_res.exit_code == 0, long_res.output
    assert "_auth_record" not in long_res.stdout
    long_payload = json.loads(long_res.stdout)
    assert long_payload["token"].startswith("mgw_live_")
    assert "_auth_record" not in long_payload
    assert long_payload["status"] == "active"
    assert long_payload["role"] == "admin"
    assert long_payload["lifetime"] == "long"
    assert long_payload["name"] == "cli-long"
    assert long_payload["expires_at"] is None
    assert long_payload["ttl_seconds"] is None
    long_token_id = long_payload["token_id"]
    long_secret = long_payload["token"]

    list_res = runner.invoke(
        app,
        ["tokens", "list", "--offline", "--json", *base_args],
    )
    assert list_res.exit_code == 0, list_res.output
    assert short_secret not in list_res.stdout
    assert long_secret not in list_res.stdout
    for secret in (short_secret, long_secret):
        suffix = secret.split("_")[-1]
        if len(suffix) >= 8:
            assert suffix not in list_res.stdout

    list_payload = json.loads(list_res.stdout)
    assert list_payload["object"] == "list"
    rows_by_id = {item["token_id"]: item for item in list_payload["data"]}
    assert {short_token_id, long_token_id}.issubset(rows_by_id.keys())
    for item in list_payload["data"]:
        assert not (_FORBIDDEN_LIST_FIELDS & set(item.keys()))

    revoke_res = runner.invoke(
        app,
        ["tokens", "revoke", short_token_id, "--offline", "--json", *base_args],
    )
    assert revoke_res.exit_code == 0, revoke_res.output
    revoke_payload = json.loads(revoke_res.stdout)
    assert revoke_payload["revoked"] is True
    assert revoke_payload["token_id"] == short_token_id
    assert revoke_payload["revoked_at"] is not None
    assert revoke_payload["token"]["status"] == "revoked"

    list_after_res = runner.invoke(
        app,
        ["tokens", "list", "--offline", "--json", *base_args],
    )
    assert list_after_res.exit_code == 0, list_after_res.output
    after_by_id = {item["token_id"]: item for item in json.loads(list_after_res.stdout)["data"]}
    assert after_by_id[short_token_id]["status"] == "revoked"
    assert after_by_id[long_token_id]["status"] == "active"

    unknown_res = runner.invoke(
        app,
        ["tokens", "revoke", "tok_unknown_missing", "--offline", "--json", *base_args],
    )
    assert unknown_res.exit_code != 0


def test_tokens_online_mode_create_list_revoke_and_error_handling(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env_file = _write_cli_tokens_env(tmp_path, db_name="online_unused.db")
    base_args = [
        "--url",
        "http://127.0.0.1:8000",
        "--api-key",
        "mgw-cli-admin-key",
        "--config-path",
        "gateway.yaml",
        "--env-path",
        str(env_file),
    ]
    recorded_calls: list[dict[str, Any]] = []

    async def fake_tokens_http_request(
        *,
        method: str,
        base_url: str,
        path: str,
        api_key: str | None,
        allowed_cidrs: tuple[str, ...],
        json_body: dict[str, Any] | None = None,
    ) -> tuple[int, Any]:
        recorded_calls.append(
            {
                "method": method,
                "base_url": base_url,
                "path": path,
                "api_key": api_key,
                "allowed_cidrs": allowed_cidrs,
                "json_body": json_body,
            }
        )
        if method == "POST" and path == "/v1/tokens":
            return 201, {
                "token_id": "tok_online_1",
                "name": json_body["name"],
                "role": json_body["role"],
                "lifetime": json_body["lifetime"],
                "token_prefix": "mgw_short_tok_onli...",
                "ttl_seconds": json_body["ttl_seconds"],
                "status": "active",
                "created_at": 1700000000.0,
                "expires_at": 1700000900.0,
                "revoked_at": None,
                "last_used_at": None,
                "token": "mgw_short_tok_online_1_secretvalue",
                "_auth_record": {"salt": "should_be_stripped", "token_hash": "deadbeef"},
                "warning": "Copy this token now; it will not be shown again.",
            }
        if method == "GET" and path == "/v1/tokens":
            return 200, {
                "object": "list",
                "data": [
                    {
                        "token_id": "tok_online_1",
                        "name": "online-short",
                        "role": "inference",
                        "lifetime": "short",
                        "token_prefix": "mgw_short_tok_onli...",
                        "ttl_seconds": 900,
                        "status": "active",
                        "created_at": 1700000000.0,
                        "expires_at": 1700000900.0,
                        "revoked_at": None,
                        "last_used_at": None,
                    }
                ],
            }
        if method == "DELETE" and path == "/v1/tokens/tok_online_1":
            return 200, {
                "revoked": True,
                "token_id": "tok_online_1",
                "revoked_at": 1700000100.0,
                "token": {
                    "token_id": "tok_online_1",
                    "name": "online-short",
                    "role": "inference",
                    "lifetime": "short",
                    "status": "revoked",
                    "revoked_at": 1700000100.0,
                },
            }
        if method == "DELETE" and path == "/v1/tokens/tok_missing":
            return 404, {
                "error": {
                    "code": "token_not_found",
                    "message": "Token not found (key mgw-cli-admin-key must be scrubbed).",
                }
            }
        return 500, {"error": {"message": "Unexpected call"}}

    monkeypatch.setattr(cli_mod, "_tokens_http_request", fake_tokens_http_request)

    create_res = runner.invoke(
        app,
        [
            "tokens",
            "create",
            "--name",
            "online-short",
            "--lifetime",
            "short",
            "--ttl",
            "15m",
            "--role",
            "inference",
            "--json",
            *base_args,
        ],
    )
    assert create_res.exit_code == 0, create_res.output
    created = json.loads(create_res.stdout)
    assert created["token"] == "mgw_short_tok_online_1_secretvalue"
    assert "_auth_record" not in created
    assert "_auth_record" not in create_res.stdout
    assert created["status"] == "active"
    assert created["ttl_seconds"] == 900

    list_res = runner.invoke(
        app,
        ["tokens", "list", "--json", *base_args],
    )
    assert list_res.exit_code == 0, list_res.output
    listed = json.loads(list_res.stdout)
    assert listed["object"] == "list"
    assert listed["data"][0]["token_id"] == "tok_online_1"
    assert not (_FORBIDDEN_LIST_FIELDS & set(listed["data"][0].keys()))

    revoke_res = runner.invoke(
        app,
        ["tokens", "revoke", "tok_online_1", "--json", *base_args],
    )
    assert revoke_res.exit_code == 0, revoke_res.output
    revoked = json.loads(revoke_res.stdout)
    assert revoked["revoked"] is True
    assert revoked["token_id"] == "tok_online_1"
    assert revoked["token"]["status"] == "revoked"

    missing_res = runner.invoke(
        app,
        ["tokens", "revoke", "tok_missing", "--json", *base_args],
    )
    assert missing_res.exit_code != 0
    assert "mgw-cli-admin-key" not in missing_res.output

    assert [(c["method"], c["path"]) for c in recorded_calls] == [
        ("POST", "/v1/tokens"),
        ("GET", "/v1/tokens"),
        ("DELETE", "/v1/tokens/tok_online_1"),
        ("DELETE", "/v1/tokens/tok_missing"),
    ]
    assert recorded_calls[0]["json_body"] == {
        "name": "online-short",
        "lifetime": "short",
        "role": "inference",
        "ttl_seconds": 900,
    }
    assert all(c["api_key"] == "mgw-cli-admin-key" for c in recorded_calls)


def test_tokens_cli_supports_limits_and_scope_flags(tmp_path: Path) -> None:
    env_file = _write_cli_tokens_env(tmp_path, db_name="scoped_cli.db")
    base_args = ["--config-path", "gateway.yaml", "--env-path", str(env_file)]

    res = runner.invoke(
        app,
        [
            "tokens",
            "create",
            "--name",
            "cli-scoped",
            "--lifetime",
            "short",
            "--ttl",
            "1h",
            "--allowed-provider",
            "nvidia",
            "--allowed-model",
            "meta/llama-3.3-70b-instruct,z-ai/glm4.7",
            "--rpm",
            "10",
            "--rpd",
            "200",
            "--budget-tokens",
            "50000",
            "--offline",
            "--json",
            *base_args,
        ],
    )
    assert res.exit_code == 0, res.output
    data = json.loads(res.stdout)
    assert data["allowed_providers"] == ["nvidia"]
    assert data["allowed_models"] == ["meta/llama-3.3-70b-instruct", "z-ai/glm4.7"]
    assert data["rpm_limit"] == 10
    assert data["rpd_limit"] == 200
    assert data["max_tokens_budget"] == 50000


def test_tokens_list_offline_reads_ro_without_ddl_or_creating_db(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = (tmp_path / "missing_tokens.db").resolve()
    env_file = _write_cli_tokens_env(tmp_path, db_name="missing_tokens.db")
    base_args = ["--config-path", "gateway.yaml", "--env-path", str(env_file)]

    # 1) Missing SQLite file returns empty list without creating a new DB file.
    missing_res = runner.invoke(app, ["tokens", "list", "--offline", "--json", *base_args])
    assert missing_res.exit_code == 0, missing_res.output
    assert json.loads(missing_res.stdout) == {"object": "list", "data": []}
    assert not db_path.exists()

    # 2) Existing DB without api_tokens table returns empty list without running DDL.
    empty_conn = sqlite3.connect(str(db_path))
    try:
        empty_conn.execute("CREATE TABLE unrelated (id INTEGER PRIMARY KEY)")
        empty_conn.commit()
    finally:
        empty_conn.close()

    no_table_res = runner.invoke(app, ["tokens", "list", "--offline", "--json", *base_args])
    assert no_table_res.exit_code == 0, no_table_res.output
    assert json.loads(no_table_res.stdout) == {"object": "list", "data": []}

    verify_conn = sqlite3.connect(str(db_path))
    try:
        has_api_tokens = verify_conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'api_tokens'"
        ).fetchone()
        assert has_api_tokens is None
    finally:
        verify_conn.close()

    # 3) Legacy v2 api_tokens table lacking newer columns works in pure RO mode.
    v2_path = (tmp_path / "v2_ro.db").resolve()
    v2_env = _write_cli_tokens_env(tmp_path, db_name="v2_ro.db")
    v2_conn = sqlite3.connect(str(v2_path))
    try:
        v2_conn.execute(
            """
            CREATE TABLE api_tokens (
                token_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                role TEXT NOT NULL,
                lifetime_kind TEXT NOT NULL,
                token_prefix TEXT NOT NULL,
                salt TEXT NOT NULL,
                token_hash TEXT NOT NULL,
                ttl_seconds INTEGER,
                created_at REAL NOT NULL,
                expires_at REAL,
                revoked_at REAL,
                last_used_at REAL,
                created_by TEXT NOT NULL
            ) STRICT
            """
        )
        v2_conn.execute(
            """
            INSERT INTO api_tokens (
                token_id, name, role, lifetime_kind, token_prefix, salt, token_hash,
                ttl_seconds, created_at, expires_at, revoked_at, last_used_at, created_by
            ) VALUES (
                'tok_v2ro01', 'legacy-ro', 'inference', 'long', 'mgw_live_tok_...9999',
                'salt_secret', 'hash_secret', NULL, 100.0, NULL, NULL, NULL, 'cli-offline'
            )
            """
        )
        v2_conn.commit()
    finally:
        v2_conn.close()

    class _ForbidQuotaLedger:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            raise AssertionError("QuotaLedger must not be instantiated for offline RO list")

    monkeypatch.setattr(cli_mod, "QuotaLedger", _ForbidQuotaLedger)
    ro_res = runner.invoke(
        app,
        ["tokens", "list", "--offline", "--json", "--config-path", "gateway.yaml", "--env-path", str(v2_env)],
    )
    assert ro_res.exit_code == 0, ro_res.output
    payload = json.loads(ro_res.stdout)
    assert len(payload["data"]) == 1
    assert payload["data"][0]["token_id"] == "tok_v2ro01"
    assert payload["data"][0]["name"] == "legacy-ro"
    assert "salt_secret" not in ro_res.stdout
    assert "hash_secret" not in ro_res.stdout
