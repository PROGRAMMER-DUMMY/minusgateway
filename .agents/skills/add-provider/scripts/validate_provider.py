"""Deterministic secret-blind validator for minusgateway providers."""

from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path
import subprocess
import sys
from typing import Any

import yaml

_REPO_ROOT = Path(__file__).resolve().parents[4]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from minusgateway.cli import audit_dotenv_syntax
from minusgateway.config import (
    _build_server_settings,
    build_model_limits,
    build_provider_defaults,
    infer_provider_for_model,
    normalize_model_for_provider,
)
from minusgateway.env_parser import extract_accounts, merge_env, resolve_accounts
from minusgateway.models import GatewayConfig, LangfuseSettings, ProviderSpec, ServerSettings
from minusgateway.providers.base import ProviderAdapter
from minusgateway.providers.registry import ProviderRegistry
from minusgateway.quota_ledger import QuotaLedger
from minusgateway.security import SSRFBlockedError, scrub_secrets, validate_provider_url


def _build_dummy_env(spec: ProviderSpec, dummy_secret: str) -> tuple[str, dict[str, str]]:
    key_var = spec.env_vars[0] if spec.env_vars else f"{spec.slug.upper().replace('-', '_')}_API_KEY"
    env_map: dict[str, str] = {key_var: dummy_secret}
    for req_var in spec.required_env_vars:
        env_map[req_var] = f"dummy-{req_var.lower()}"
    if not spec.base_url and not spec.url_template and spec.url_env_var:
        env_map[spec.url_env_var] = "https://validate.mock/v1"
    return key_var, env_map


def validate_provider(
    *,
    provider: str,
    config_path: Path,
    env_path: Path,
    test_file: Path | None = None,
) -> list[str]:
    """Validate provider schema, adapter, extraction, routing, quota redaction, and optional tests."""
    errors: list[str] = []
    slug = provider.strip().lower()

    if config_path.is_symlink():
        return [f"Refusing symlink config file: {config_path}"]
    if env_path.is_symlink():
        return [f"Refusing symlink env file: {env_path}"]
    if not config_path.exists():
        return [f"Config file not found: {config_path}"]

    try:
        loaded = yaml.safe_load(config_path.read_text(encoding="utf-8"))
        raw_yaml: dict[str, Any] = {} if loaded is None else loaded
        if not isinstance(raw_yaml, dict):
            return [f"Invalid config in {config_path}: top-level YAML must be a mapping"]
        registry, schema = ProviderRegistry.from_yaml_dict(raw_yaml)
    except Exception as exc:
        return [f"Schema validation failed for {config_path}: {scrub_secrets(str(exc))}"]

    env_errors, _ = audit_dotenv_syntax(env_path)
    errors.extend(env_errors)

    spec = registry.get_spec(slug)
    if spec is None:
        errors.append(f"Provider '{slug}' not found in ProviderRegistry for {config_path}")
        return errors

    try:
        adapter = registry.adapter_for_provider(slug)
        if not isinstance(adapter, ProviderAdapter):
            errors.append(f"Adapter for '{slug}' does not satisfy ProviderAdapter protocol")
            return errors
    except Exception as exc:
        errors.append(f"Failed loading adapter for '{slug}': {scrub_secrets(str(exc))}")
        return errors

    dummy_secret = f"mgw_validate_dummy_{slug}_secret_987654321"
    key_var, dummy_inputs = _build_dummy_env(spec, dummy_secret)
    isolated_env = merge_env(None, process_env={}, extra_runtime_vars=registry.runtime_env_vars())
    isolated_env.update(dummy_inputs)
    server = _build_server_settings(schema.server, isolated_env)

    try:
        resolved_url, missing = registry.resolve_provider_url(spec, isolated_env)
        if missing or not resolved_url:
            errors.append(f"Could not resolve upstream URL for '{slug}'; missing={missing}")
        else:
            validate_provider_url(
                resolved_url,
                allow_local=bool(spec.allow_local or server.allow_local_providers),
                gateway_port=server.port,
                allowed_cidrs=server.allowed_local_cidrs,
            )
    except SSRFBlockedError as exc:
        errors.append(f"URL safety check failed for '{slug}': {scrub_secrets(str(exc))}")

    if spec.required_env_vars:
        partial_accounts, degraded = resolve_accounts(
            {key_var: dummy_secret},
            registry=registry,
            server=server,
        )
        if partial_accounts or not any(item.provider == slug for item in degraded):
            errors.append(
                f"Expected DegradedProvider entry when {spec.required_env_vars} is omitted for '{slug}'"
            )

    try:
        extracted = extract_accounts(isolated_env, registry=registry, server=server)
    except Exception as exc:
        errors.append(f"extract_accounts failed for '{slug}': {scrub_secrets(str(exc))}")
        return errors

    matching = [acc for acc in extracted if acc.provider == slug]
    if not matching or matching[0].api_key != dummy_secret:
        errors.append(f"extract_accounts did not produce an active slot for '{slug}' using {key_var}")
        return errors

    sample_input = f"{slug}:sample-model"
    all_available = set(registry.specs_dict().keys())
    inferred = infer_provider_for_model(sample_input, all_available, registry=registry)
    if inferred != slug:
        errors.append(f"infer_provider failed for '{sample_input}': expected '{slug}', got '{inferred}'")

    normalized = normalize_model_for_provider(slug, sample_input, registry=registry)
    expected_normalized = f"{spec.required_prefix}sample-model" if spec.required_prefix else "sample-model"
    if normalized != expected_normalized:
        errors.append(
            f"normalize_model_id failed for '{sample_input}': expected '{expected_normalized}', got '{normalized}'"
        )

    models_req = adapter.build_models_request(matching[0], spec)
    parsed_models = adapter.parse_models_response({"data": [{"id": normalized}]}, spec)
    if not models_req.url or not parsed_models or parsed_models[0].id != normalized:
        errors.append(f"Adapter model request/response round-trip failed for '{slug}'")

    cfg = GatewayConfig(
        server=ServerSettings(
            sqlite_path=":memory:",
            allow_local_providers=server.allow_local_providers,
            allowed_local_cidrs=server.allowed_local_cidrs,
        ),
        client_keys={"mgw-validate-client"},
        accounts=matching,
        provider_defaults=build_provider_defaults(raw_yaml.get("provider_defaults"), registry=registry),
        model_limits=build_model_limits(raw_yaml.get("model_limits")),
        langfuse=LangfuseSettings(enabled=False),
        providers=registry.specs_dict(),
    )

    ledger = QuotaLedger(sqlite_path=":memory:")
    try:
        snapshot = asyncio.run(ledger.snapshot(cfg))
    finally:
        ledger.close()

    serialized = json.dumps(snapshot)
    if dummy_secret in serialized:
        errors.append("QuotaLedger.snapshot() leaked raw API key")

    snap_accounts = snapshot.get("accounts", [])
    if not snap_accounts or snap_accounts[0].get("key_fingerprint") != matching[0].key_fingerprint:
        errors.append("QuotaLedger.snapshot() did not expose expected key_fingerprint")

    if test_file is not None:
        if not test_file.exists():
            errors.append(f"Test file not found: {test_file}")
        else:
            proc = subprocess.run(
                [sys.executable, "-m", "pytest", str(test_file), "-v"],
                check=False,
            )
            if proc.returncode != 0:
                errors.append(f"Targeted pytest failed for {test_file} (exit {proc.returncode})")

    return errors


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Validate a minusgateway provider configuration.")
    parser.add_argument("--provider", required=True, help="Provider slug to validate.")
    parser.add_argument("--config", type=Path, default=Path("gateway.yaml"), help="Path to gateway.yaml.")
    parser.add_argument("--env", type=Path, default=Path(".env"), help="Path to .env file.")
    parser.add_argument("--test-file", type=Path, default=None, help="Optional pytest file to run.")
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint returning 0 on validation success and 1 on failure."""
    args = _build_parser().parse_args(argv)
    errors = validate_provider(
        provider=args.provider,
        config_path=args.config,
        env_path=args.env,
        test_file=args.test_file,
    )
    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1
    print(f"PASS: provider '{args.provider}' validated successfully.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
