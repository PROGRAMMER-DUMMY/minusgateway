"""Unit and CLI integration tests for hardened minusgateway CLI and add-provider skill."""

from __future__ import annotations

import ast
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any

import httpx
import pytest
from typer.testing import CliRunner
import uvicorn
import yaml

import minusgateway.cli as cli_mod
from minusgateway.cli import app
from minusgateway.config import load_config
from minusgateway.env_parser import read_dotenv_map
from minusgateway.security import build_hardened_async_client

runner = CliRunner()


def _write_clean_env(env_path: Path, lines: list[str]) -> Path:
    env_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return env_path


def _assert_no_inline_imports(source_path: Path) -> None:
    tree = ast.parse(source_path.read_text(encoding="utf-8"), filename=str(source_path))
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            for child in ast.walk(node):
                assert not isinstance(child, (ast.Import, ast.ImportFrom)), (
                    f"Inline import found inside {node.name} in {source_path}"
                )


def test_status_json_includes_accounts_providers_degraded_and_masks_secrets(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("CLOUDFLARE_ACCOUNT_ID", raising=False)
    monkeypatch.delenv("CLOUDFLARE_BASE_URL", raising=False)
    monkeypatch.delenv("OPENCODE_BASE_URL", raising=False)

    opencode_secret = "oc_sk_full_secret_abcd9876"
    cf_secret = "cfut_degraded_secret_5555"
    gateway_secret = "mgw-client-secret-9999"
    short_secret = "short"

    env_file = _write_clean_env(
        tmp_path / ".env",
        [
            f'GATEWAY_API_KEY="{gateway_secret}"',
            f'OPENCODE_API_KEY="{opencode_secret}"',
            f'GEMINI_API_KEY="{short_secret}"',
            f'CLOUDFLARE_API_KEY="{cf_secret}"',
        ],
    )

    res = runner.invoke(
        app,
        ["status", "--config-path", "gateway.yaml", "--env-path", str(env_file), "--json"],
    )
    assert res.exit_code == 0, res.output
    payload = json.loads(res.stdout)

    assert opencode_secret not in res.stdout
    assert cf_secret not in res.stdout
    assert gateway_secret not in res.stdout
    assert "oc_sk_" not in res.stdout
    assert "cfut_" not in res.stdout

    accounts = {acc["provider"]: acc for acc in payload["accounts"]}
    assert set(accounts.keys()) == {"opencode", "gemini"}

    expected_fp = hashlib.sha256(opencode_secret.encode("utf-8")).hexdigest()[:8]
    assert accounts["opencode"] == {
        "id": "opencode-0",
        "provider": "opencode",
        "quota_group": "opencode-proj-0",
        "key_fingerprint": expected_fp,
        "masked_key": "****9876",
        "source_var": "OPENCODE_API_KEY",
    }
    assert accounts["gemini"]["masked_key"] == "****"

    providers = {item["slug"]: item for item in payload["providers"]}
    assert {"opencode", "cloudflare", "gemini", "nvidia"}.issubset(providers.keys())
    assert providers["opencode"]["protocol"] == "openai-compat"
    assert providers["opencode"]["base_url"] == "https://opencode.ai/inference/v1"
    assert providers["opencode"]["env_vars"] == ["OPENCODE_API_KEYS", "OPENCODE_API_KEY"]

    assert payload["degraded_providers"] == [
        {
            "provider": "cloudflare",
            "reason": "Missing required environment variable(s): CLOUDFLARE_ACCOUNT_ID",
            "missing_vars": ["CLOUDFLARE_ACCOUNT_ID"],
            "source_var": "CLOUDFLARE_API_KEY",
        }
    ]

    table_res = runner.invoke(
        app,
        ["status", "--config-path", "gateway.yaml", "--env-path", str(env_file)],
    )
    assert table_res.exit_code == 0
    assert "Configured Account Slots" in table_res.stdout
    assert "Degraded / Unconfigured Providers" in table_res.stdout
    assert "cloudflare" in table_res.stdout
    assert "CLOUDFLARE_ACCOUNT_ID" in table_res.stdout


def test_provider_list_prints_registry_providers_and_protocols() -> None:
    res = runner.invoke(app, ["provider", "list", "--config-path", "gateway.yaml"])
    assert res.exit_code == 0, res.output
    assert "opencode" in res.stdout
    assert "cloudflare" in res.stdout
    assert "openai-compat" in res.stdout

    json_res = runner.invoke(app, ["provider", "list", "--config-path", "gateway.yaml", "--json"])
    assert json_res.exit_code == 0, json_res.output
    data = json.loads(json_res.stdout)
    slugs = {item["slug"]: item for item in data["providers"]}
    assert slugs["opencode"]["protocol"] == "openai-compat"
    assert slugs["cloudflare"]["required_env_vars"] == ["CLOUDFLARE_ACCOUNT_ID"]


def test_provider_add_dry_run_and_apply_in_tmp_path(tmp_path: Path) -> None:
    cfg_file = tmp_path / "gateway.yaml"
    cfg_file.write_text(Path("gateway.yaml").read_text(encoding="utf-8"), encoding="utf-8")
    env_file = _write_clean_env(tmp_path / ".env", ['GATEWAY_API_KEY="mgw-test-1234"'])

    original_yaml = cfg_file.read_text(encoding="utf-8")
    original_env = env_file.read_text(encoding="utf-8")

    dry_res = runner.invoke(
        app,
        [
            "provider",
            "add",
            "--slug",
            "deepinfra",
            "--base-url",
            "https://api.deepinfra.com/v1/openai",
            "--env-var",
            "DEEPINFRA_API_KEYS",
            "--rpm",
            "60",
            "--tpm",
            "300000",
            "--rpd",
            "2000",
            "--context-window",
            "131072",
            "--config-path",
            str(cfg_file),
            "--env-path",
            str(env_file),
        ],
    )
    assert dry_res.exit_code == 0, dry_res.output
    assert "Dry-run preview" in dry_res.stdout
    assert cfg_file.read_text(encoding="utf-8") == original_yaml
    assert env_file.read_text(encoding="utf-8") == original_env

    apply_res = runner.invoke(
        app,
        [
            "provider",
            "add",
            "--slug",
            "deepinfra",
            "--base-url",
            "https://api.deepinfra.com/v1/openai",
            "--env-var",
            "DEEPINFRA_API_KEYS",
            "--rpm",
            "60",
            "--tpm",
            "300000",
            "--rpd",
            "2000",
            "--context-window",
            "131072",
            "--apply",
            "--config-path",
            str(cfg_file),
            "--env-path",
            str(env_file),
        ],
    )
    assert apply_res.exit_code == 0, apply_res.output

    parsed_yaml = yaml.safe_load(cfg_file.read_text(encoding="utf-8"))
    assert "deepinfra" in parsed_yaml["providers"]
    assert parsed_yaml["providers"]["deepinfra"]["base_url"] == "https://api.deepinfra.com/v1/openai"
    assert parsed_yaml["providers"]["deepinfra"]["env_vars"] == ["DEEPINFRA_API_KEYS"]
    assert '# DEEPINFRA_API_KEYS=""' in env_file.read_text(encoding="utf-8")

    if os.name != "nt":
        assert (env_file.stat().st_mode & 0o777) == 0o600

    loaded = load_config(config_path=cfg_file, env_path=env_file, process_env={})
    assert "deepinfra" in loaded.providers
    assert loaded.providers["deepinfra"].defaults.rpm == 60

    prompt_secret = "di_sk_prompted_secret_4321"
    prompt_res = runner.invoke(
        app,
        [
            "provider",
            "add",
            "--slug",
            "deepinfra",
            "--base-url",
            "https://api.deepinfra.com/v1/openai",
            "--env-var",
            "DEEPINFRA_API_KEYS",
            "--apply",
            "--prompt-key",
            "--config-path",
            str(cfg_file),
            "--env-path",
            str(env_file),
        ],
        input=f"{prompt_secret}\n",
    )
    assert prompt_res.exit_code == 0, prompt_res.output
    assert prompt_secret not in prompt_res.output
    assert read_dotenv_map(env_file)["DEEPINFRA_API_KEYS"] == prompt_secret


def test_provider_add_rejects_ssrf_reserved_names_raw_flags_and_symlinks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg_file = tmp_path / "gateway.yaml"
    cfg_file.write_text(Path("gateway.yaml").read_text(encoding="utf-8"), encoding="utf-8")
    env_file = _write_clean_env(tmp_path / ".env", ['GATEWAY_API_KEY="mgw-test"'])

    ssrf_res = runner.invoke(
        app,
        [
            "provider",
            "add",
            "--slug",
            "badmeta",
            "--base-url",
            "http://169.254.169.254/latest/meta-data",
            "--env-var",
            "BADMETA_API_KEYS",
            "--config-path",
            str(cfg_file),
            "--env-path",
            str(env_file),
        ],
    )
    assert ssrf_res.exit_code != 0

    for bad_env_var in ("GATEWAY_API_KEY", "LANGFUSE_SECRET_KEY", "HTTP_PROXY", "INVALID_VAR"):
        env_res = runner.invoke(
            app,
            [
                "provider",
                "add",
                "--slug",
                "validslug",
                "--base-url",
                "https://api.example.com/v1",
                "--env-var",
                bad_env_var,
                "--config-path",
                str(cfg_file),
                "--env-path",
                str(env_file),
            ],
        )
        assert env_res.exit_code != 0, f"Expected rejection for env_var={bad_env_var}"

    for bad_slug in ("gateway", "langfuse", "admin", "all", "default", "Bad_Slug", "a"):
        slug_res = runner.invoke(
            app,
            [
                "provider",
                "add",
                "--slug",
                bad_slug,
                "--base-url",
                "https://api.example.com/v1",
                "--env-var",
                "VALID_PROVIDER_API_KEYS",
                "--config-path",
                str(cfg_file),
                "--env-path",
                str(env_file),
            ],
        )
        assert slug_res.exit_code != 0, f"Expected rejection for slug={bad_slug}"

    raw_flag_res = runner.invoke(
        app,
        [
            "provider",
            "add",
            "--slug",
            "deepinfra",
            "--base-url",
            "https://api.deepinfra.com/v1/openai",
            "--api-key",
            "sk-raw-secret-flag",
            "--config-path",
            str(cfg_file),
            "--env-path",
            str(env_file),
        ],
    )
    assert raw_flag_res.exit_code != 0

    monkeypatch.setattr(Path, "is_symlink", lambda self: self == env_file)
    symlink_res = runner.invoke(
        app,
        [
            "provider",
            "add",
            "--slug",
            "deepinfra",
            "--base-url",
            "https://api.deepinfra.com/v1/openai",
            "--env-var",
            "DEEPINFRA_API_KEYS",
            "--apply",
            "--config-path",
            str(cfg_file),
            "--env-path",
            str(env_file),
        ],
    )
    assert symlink_res.exit_code != 0
    assert "symlink" in symlink_res.output.lower()


def test_provider_validate_checks_schema_dotenv_urls_symlinks_and_probe(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg_file = tmp_path / "gateway.yaml"
    cfg_file.write_text(Path("gateway.yaml").read_text(encoding="utf-8"), encoding="utf-8")
    env_file = _write_clean_env(
        tmp_path / ".env",
        [
            'GATEWAY_API_KEY="mgw-val-key"',
            'OPENCODE_API_KEY="oc_sk_valid_key_1234"',
        ],
    )

    ok_res = runner.invoke(
        app,
        ["provider", "validate", "--config-path", str(cfg_file), "--env-path", str(env_file)],
    )
    assert ok_res.exit_code == 0, ok_res.output

    def fake_client(**kwargs: Any) -> httpx.AsyncClient:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"object": "list", "data": [{"id": "big-pickle"}]})

        return httpx.AsyncClient(
            transport=httpx.MockTransport(handler),
            timeout=kwargs.get("timeout"),
            trust_env=False,
            follow_redirects=False,
        )

    monkeypatch.setattr(cli_mod, "build_hardened_async_client", fake_client)
    probe_ok = runner.invoke(
        app,
        [
            "provider",
            "validate",
            "--config-path",
            str(cfg_file),
            "--env-path",
            str(env_file),
            "--provider",
            "opencode",
            "--probe",
        ],
    )
    assert probe_ok.exit_code == 0, probe_ok.output

    broken_env = _write_clean_env(
        tmp_path / "broken.env",
        [
            "LINE_WITHOUT_EQUALS",
            'OPENCODE_API_KEY="unclosed_secret_value_9999',
            'NVIDIA_API_KEY="|missing_group_secret"',
            'GROQ_API_KEY="tok1 tok2"',
        ],
    )
    bad_env_res = runner.invoke(
        app,
        ["provider", "validate", "--config-path", str(cfg_file), "--env-path", str(broken_env)],
    )
    assert bad_env_res.exit_code != 0
    assert "unclosed_secret_value_9999" not in bad_env_res.output
    assert "missing_group_secret" not in bad_env_res.output

    bad_yaml = tmp_path / "bad.yaml"
    bad_yaml.write_text("providers:\n  evil:\n    protocol: openai-compat\n    base_url: http://169.254.169.254/v1\n", encoding="utf-8")
    bad_url_res = runner.invoke(
        app,
        ["provider", "validate", "--config-path", str(bad_yaml), "--env-path", str(env_file)],
    )
    assert bad_url_res.exit_code != 0

    monkeypatch.setattr(Path, "is_symlink", lambda self: self == cfg_file)
    symlink_res = runner.invoke(
        app,
        ["provider", "validate", "--config-path", str(cfg_file), "--env-path", str(env_file)],
    )
    assert symlink_res.exit_code != 0


def test_probe_and_models_use_hardened_client_adapters_and_scrub_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("CLOUDFLARE_ACCOUNT_ID", raising=False)
    monkeypatch.delenv("CLOUDFLARE_BASE_URL", raising=False)

    real_client = build_hardened_async_client(timeout=httpx.Timeout(10.0, connect=5.0))
    assert real_client.trust_env is False
    assert real_client.follow_redirects is False

    cfg_file = tmp_path / "gateway.yaml"
    cfg_data = yaml.safe_load(Path("gateway.yaml").read_text(encoding="utf-8"))
    cfg_data["providers"]["xkeytest"] = {
        "protocol": "openai-compat",
        "base_url": "https://xkey.mock/v1",
        "auth_type": "x-api-key",
        "env_vars": ["XKEYTEST_API_KEY"],
    }
    cfg_file.write_text(yaml.safe_dump(cfg_data, sort_keys=False), encoding="utf-8")

    opencode_secret = "oc_sk_probe_secret_9876"
    xkey_secret = "xk_custom_header_secret_1111"
    cf_secret = "cfut_degraded_probe_2222"
    env_file = _write_clean_env(
        tmp_path / ".env",
        [
            'GATEWAY_API_KEY="mgw-probe-test"',
            f'OPENCODE_API_KEY="{opencode_secret}"',
            f'XKEYTEST_API_KEY="{xkey_secret}"',
            f'CLOUDFLARE_API_KEY="{cf_secret}"',
        ],
    )

    seen_requests: list[tuple[str, dict[str, str]]] = []
    client_calls: list[dict[str, Any]] = []

    def fake_hardened_client(**kwargs: Any) -> httpx.AsyncClient:
        client_calls.append(kwargs)

        def handler(request: httpx.Request) -> httpx.Response:
            seen_requests.append((str(request.url), dict(request.headers)))
            if "xkey.mock" in str(request.url):
                assert request.headers.get("x-api-key") == xkey_secret
                assert "authorization" not in {k.lower() for k in request.headers}
                assert request.headers.get("X-MinusGateway-Hop") == "1"
                return httpx.Response(
                    200,
                    json={"object": "list", "data": [{"id": "xkey-model-1", "owned_by": "xkeytest"}]},
                )
            raise httpx.ConnectError(f"Connection failed using {opencode_secret}")

        return httpx.AsyncClient(
            transport=httpx.MockTransport(handler),
            timeout=kwargs["timeout"],
            trust_env=False,
            follow_redirects=False,
        )

    monkeypatch.setattr(cli_mod, "build_hardened_async_client", fake_hardened_client)

    probe_res = runner.invoke(
        app,
        ["probe", "--config-path", str(cfg_file), "--env-path", str(env_file)],
    )
    assert probe_res.exit_code == 0, probe_res.output
    assert opencode_secret not in probe_res.output
    assert xkey_secret not in probe_res.output
    assert cf_secret not in probe_res.output
    assert "[REDACTED" in probe_res.output
    assert "Degraded / Unconfigured Providers" in probe_res.output
    assert "cloudflare" in probe_res.output
    assert len(client_calls) >= 1
    assert client_calls[0]["timeout"] == httpx.Timeout(10.0, connect=5.0)

    models_res = runner.invoke(
        app,
        ["models", "--config-path", str(cfg_file), "--env-path", str(env_file)],
    )
    assert models_res.exit_code == 0, models_res.output
    assert "xkey-model-1" in models_res.output
    assert opencode_secret not in models_res.output
    assert "Degraded / Unconfigured Providers" in models_res.output


def test_serve_passes_hardened_uvicorn_parameters(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env_file = _write_clean_env(tmp_path / ".env", ['GATEWAY_API_KEY="mgw-serve-test"'])
    captured: dict[str, Any] = {}

    def fake_uvicorn_run(asgi_app: Any, **kwargs: Any) -> None:
        captured["app"] = asgi_app
        captured["kwargs"] = kwargs

    monkeypatch.setattr(uvicorn, "run", fake_uvicorn_run)
    res = runner.invoke(
        app,
        ["serve", "--config-path", "gateway.yaml", "--env-path", str(env_file)],
    )
    assert res.exit_code == 0, res.output
    assert captured["kwargs"]["timeout_keep_alive"] == 75
    assert captured["kwargs"]["timeout_graceful_shutdown"] == 30
    assert captured["kwargs"]["limit_concurrency"] == 500
    assert captured["kwargs"]["h11_max_incomplete_event_size"] == 65536


def test_skill_artifacts_and_validate_provider_opencode(tmp_path: Path) -> None:
    skill_dir = Path(".agents/skills/add-provider")
    skill_md = skill_dir / "SKILL.md"
    contract_md = skill_dir / "references/provider-contract.md"
    template_py = skill_dir / "assets/test_provider_template.py"
    validator_py = skill_dir / "scripts/validate_provider.py"

    for path in (skill_md, contract_md, template_py, validator_py):
        assert path.exists(), f"Missing skill artifact: {path}"

    skill_text = skill_md.read_text(encoding="utf-8")
    lines = skill_text.splitlines()
    assert len(lines) < 300
    assert "\u2014" not in skill_text
    assert "\u2013" not in skill_text
    assert "name: add-provider" in skill_text
    assert (
        "description: Use when adding a new LLM provider, configuring OpenAI-compatible endpoints, "
        "implementing a ProviderAdapter, registering model limits, or writing mock transport tests "
        "for minusgateway."
    ) in skill_text
    assert "status --json" in skill_text
    assert "provider list" in skill_text
    assert "validate_provider.py" in skill_text

    _assert_no_inline_imports(Path("minusgateway/cli.py"))
    _assert_no_inline_imports(validator_py)
    _assert_no_inline_imports(template_py)

    empty_env = _write_clean_env(tmp_path / ".env", ['GATEWAY_API_KEY="mgw-skill-val"'])
    proc_opencode = subprocess.run(
        [
            sys.executable,
            str(validator_py),
            "--provider",
            "opencode",
            "--config",
            "gateway.yaml",
            "--env",
            str(empty_env),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_opencode.returncode == 0, proc_opencode.stdout + proc_opencode.stderr
    assert "PASS:" in proc_opencode.stdout

    proc_cf = subprocess.run(
        [
            sys.executable,
            str(validator_py),
            "--provider",
            "cloudflare",
            "--config",
            "gateway.yaml",
            "--env",
            str(empty_env),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_cf.returncode == 0, proc_cf.stdout + proc_cf.stderr

    proc_missing = subprocess.run(
        [
            sys.executable,
            str(validator_py),
            "--provider",
            "nonexistent-provider",
            "--config",
            "gateway.yaml",
            "--env",
            str(empty_env),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_missing.returncode != 0
    assert "FAIL:" in proc_missing.stderr

    proc_with_test = subprocess.run(
        [
            sys.executable,
            str(validator_py),
            "--provider",
            "opencode",
            "--config",
            "gateway.yaml",
            "--env",
            str(empty_env),
            "--test-file",
            str(template_py),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_with_test.returncode == 0, proc_with_test.stdout + proc_with_test.stderr
