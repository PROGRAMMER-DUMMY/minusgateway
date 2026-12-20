"""Unit tests for extracted token_http and web_assets modules and app.py re-exports."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import HTTPException
import pytest

from minusgateway import app as app_module
from minusgateway import token_http, web_assets
from minusgateway.security import (
    LONG_TOKEN_MAX_TTL_SECONDS,
    SHORT_TOKEN_MAX_TTL_SECONDS,
    SHORT_TOKEN_MIN_TTL_SECONDS,
)


def test_app_reexports_extracted_symbols() -> None:
    assert app_module._WEB_CSP is web_assets.WEB_CSP
    assert app_module._WEB_SECURITY_HEADERS is web_assets.WEB_SECURITY_HEADERS
    assert app_module._WEB_DIR == web_assets.WEB_DIR
    assert app_module._WEB_FONTS_DIR == web_assets.WEB_FONTS_DIR
    assert app_module._WEB_UI_ROUTES is web_assets.WEB_UI_ROUTES
    assert app_module._WEB_ASSETS is web_assets.WEB_ASSETS
    assert app_module._WEB_FONTS is web_assets.WEB_FONTS
    assert app_module._read_safe_static_file is web_assets.read_safe_static_file
    assert app_module._read_web_asset is web_assets.read_web_asset
    assert app_module._read_web_font is web_assets.read_web_font
    assert app_module._serve_web_static is web_assets.serve_web_static
    assert app_module._SHORT_TOKEN_DEFAULT_TTL_SECONDS == token_http.SHORT_TOKEN_DEFAULT_TTL_SECONDS
    assert app_module._parse_create_token_payload is token_http.parse_create_token_payload
    assert app_module._validation_error is token_http.validation_error


def test_validation_error_payload_shape() -> None:
    exc = token_http.validation_error("Bad input.")
    assert isinstance(exc, HTTPException)
    assert exc.status_code == 422
    assert exc.detail == {
        "error": {
            "message": "Bad input.",
            "type": "invalid_request_error",
            "code": "validation_error",
        }
    }


def test_parse_create_token_payload_valid_short_token() -> None:
    raw_metadata = {"env": "staging"}
    parsed = token_http.parse_create_token_payload(
        {
            "name": "  ci-runner  ",
            "lifetime": "short",
            "role": "inference",
            "allowed_models": ["models/gemini-2.5-flash"],
            "allowed_providers": ["Gemini"],
            "allowed_mcp_tools": ["Read_File", "Read_File"],
            "dlp_enabled": True,
            "rpm_limit": 30,
            "rpd_limit": 1000,
            "max_tokens_budget": 50000,
            "max_usd_budget": 2.5,
            "metadata": raw_metadata,
        }
    )
    assert parsed == {
        "name": "ci-runner",
        "lifetime": "short",
        "role": "inference",
        "ttl_seconds": token_http.SHORT_TOKEN_DEFAULT_TTL_SECONDS,
        "allowed_models": ["models/gemini-2.5-flash"],
        "allowed_providers": ["gemini"],
        "allowed_mcp_tools": ["Read_File"],
        "dlp_enabled": True,
        "rpm_limit": 30,
        "rpd_limit": 1000,
        "max_tokens_budget": 50000,
        "max_usd_budget": 2.5,
        "metadata": {"env": "staging"},
    }
    raw_metadata["env"] = "mutated"
    assert parsed["metadata"] == {"env": "staging"}


def test_parse_create_token_payload_valid_long_token() -> None:
    parsed_default = token_http.parse_create_token_payload(
        {
            "name": "ops-admin",
            "lifetime": "long",
            "role": "admin",
            "dlp_enabled": None,
            "max_usd_budget": None,
            "metadata": None,
        }
    )
    assert parsed_default["lifetime"] == "long"
    assert parsed_default["role"] == "admin"
    assert parsed_default["ttl_seconds"] is None
    assert parsed_default["dlp_enabled"] is False
    assert parsed_default["allowed_mcp_tools"] is None
    assert parsed_default["max_usd_budget"] is None
    assert parsed_default["metadata"] is None

    parsed_explicit_ttl = token_http.parse_create_token_payload(
        {
            "name": "ops-long-ttl",
            "lifetime": "long",
            "ttl_seconds": LONG_TOKEN_MAX_TTL_SECONDS,
            "max_usd_budget": 10,
        }
    )
    assert parsed_explicit_ttl["ttl_seconds"] == LONG_TOKEN_MAX_TTL_SECONDS
    assert parsed_explicit_ttl["max_usd_budget"] == 10.0

    parsed_null_ttl = token_http.parse_create_token_payload(
        {"name": "ops-null-ttl", "lifetime": "long", "ttl_seconds": None}
    )
    assert parsed_null_ttl["ttl_seconds"] is None


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"name": 123},
        {"name": ""},
        {"name": "   "},
        {"name": "a" * 81},
        {"name": "bad\nname"},
        {"name": "bad\x7fname"},
        {"name": "ok", "lifetime": 123},
        {"name": "ok", "lifetime": "permanent"},
        {"name": "ok", "role": 99},
        {"name": "ok", "role": "owner"},
        {"name": "ok", "lifetime": "short", "ttl_seconds": None},
        {"name": "ok", "lifetime": "short", "ttl_seconds": True},
        {"name": "ok", "lifetime": "short", "ttl_seconds": "600"},
        {"name": "ok", "lifetime": "short", "ttl_seconds": SHORT_TOKEN_MIN_TTL_SECONDS - 1},
        {"name": "ok", "lifetime": "short", "ttl_seconds": SHORT_TOKEN_MAX_TTL_SECONDS + 1},
        {"name": "ok", "lifetime": "long", "ttl_seconds": LONG_TOKEN_MAX_TTL_SECONDS + 1},
        {"name": "ok", "dlp_enabled": "true"},
        {"name": "ok", "dlp_enabled": 1},
        {"name": "ok", "allowed_mcp_tools": "not-a-list"},
        {"name": "ok", "allowed_mcp_tools": [123]},
        {"name": "ok", "allowed_mcp_tools": ["   "]},
        {"name": "ok", "allowed_mcp_tools": ["t" * 129]},
        {"name": "ok", "max_usd_budget": True},
        {"name": "ok", "max_usd_budget": "1.5"},
        {"name": "ok", "max_usd_budget": 0},
        {"name": "ok", "max_usd_budget": -5.0},
        {"name": "ok", "max_usd_budget": float("inf")},
        {"name": "ok", "max_usd_budget": float("nan")},
        {"name": "ok", "metadata": ["not", "an", "object"]},
    ],
)
def test_parse_create_token_payload_rejects_invalid_inputs(payload: dict[str, Any]) -> None:
    with pytest.raises(HTTPException) as exc_info:
        token_http.parse_create_token_payload(payload)
    assert exc_info.value.status_code == 422
    assert isinstance(exc_info.value.detail, dict)
    assert exc_info.value.detail["error"]["code"] == "validation_error"
    assert exc_info.value.detail["error"]["type"] == "invalid_request_error"


def test_web_assets_serves_allowed_css_js_font_and_html_assets() -> None:
    assert web_assets.WEB_DIR == Path(web_assets.__file__).resolve().parent / "web"
    assert web_assets.WEB_FONTS_DIR == web_assets.WEB_DIR / "fonts"

    for asset_name, expected_mime in web_assets.WEB_ASSETS.items():
        resp = web_assets.serve_web_static(
            asset_name,
            web_assets.WEB_ASSETS,
            web_assets.read_web_asset,
        )
        assert resp.status_code == 200
        assert resp.headers["content-type"] == expected_mime
        assert resp.headers["content-security-policy"] == web_assets.WEB_CSP
        assert resp.headers["x-content-type-options"] == "nosniff"
        assert resp.headers["x-frame-options"] == "DENY"
        assert resp.headers["referrer-policy"] == "no-referrer"
        assert resp.headers["cache-control"] == "no-store"
        assert len(resp.body) > 0

    for font_name, expected_mime in web_assets.WEB_FONTS.items():
        resp = web_assets.serve_web_static(
            font_name,
            web_assets.WEB_FONTS,
            web_assets.read_web_font,
        )
        assert resp.status_code == 200
        assert resp.headers["content-type"] == expected_mime
        assert resp.headers["content-security-policy"] == web_assets.WEB_CSP
        assert len(resp.body) > 0

    html_bytes = web_assets.read_web_asset("index.html")
    assert html_bytes is not None
    assert b"<!doctype html>" in html_bytes.lower()

    html_resp = web_assets.serve_web_static(
        "index.html",
        {"index.html": "text/html; charset=utf-8"},
        web_assets.read_web_asset,
    )
    assert html_resp.status_code == 200
    assert html_resp.headers["content-type"] == "text/html; charset=utf-8"
    assert html_resp.headers["content-security-policy"] == web_assets.WEB_CSP


def test_web_assets_rejects_path_traversal_unknown_and_missing_files(tmp_path: Path) -> None:
    secret_file = tmp_path / "secret"
    secret_file.write_text("top-secret", encoding="utf-8")
    asset_dir = tmp_path / "web"
    asset_dir.mkdir()
    (asset_dir / "ok.css").write_text("body {}", encoding="utf-8")

    assert web_assets.read_safe_static_file(asset_dir, "ok.css") == b"body {}"
    assert web_assets.read_safe_static_file(asset_dir, "../secret") is None
    assert web_assets.read_web_asset("../secret") is None
    assert web_assets.read_web_asset("../../pyproject.toml") is None
    assert web_assets.read_web_font("../../pyproject.toml") is None

    for bad_name in ("../secret", "unknown.css", "index.html", "app.py"):
        with pytest.raises(HTTPException) as exc_info:
            web_assets.serve_web_static(
                bad_name,
                web_assets.WEB_ASSETS,
                web_assets.read_web_asset,
            )
        assert exc_info.value.status_code == 404
        assert exc_info.value.detail == {
            "error": {
                "message": "Asset not found.",
                "type": "not_found_error",
                "code": "web_asset_missing",
            }
        }

    with pytest.raises(HTTPException) as missing_exc:
        web_assets.serve_web_static(
            "missing.css",
            {"missing.css": "text/css; charset=utf-8"},
            lambda _name: None,
        )
    assert missing_exc.value.status_code == 404
    assert missing_exc.value.detail == {
        "error": {
            "message": "Asset file missing on disk.",
            "type": "not_found_error",
            "code": "web_asset_missing",
        }
    }
