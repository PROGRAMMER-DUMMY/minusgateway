"""Security, asset delivery, and Perk design-token tests for the minusgateway Web UI."""

from __future__ import annotations

from pathlib import Path
import re
import shutil
import subprocess

import httpx
import pytest

from minusgateway.app import create_app
from minusgateway.config import load_config

WEB_DIR = Path("minusgateway/web")


def _build_web_test_config(tmp_path: Path):
    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n".join(
            [
                'GATEWAY_API_KEY="mgw-webui-test-key"',
                'GATEWAY_SQLITE_PATH=":memory:"',
                'LANGFUSE_ENABLED="false"',
                'GEMINI_API_URL="https://gemini.mock/v1beta/openai/"',
                'GEMINI_API_KEYS="AIzaWebUiMock00001"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    return load_config(config_path="gateway.yaml", env_path=env_file, process_env={})


def _parse_csp_directives(csp_header: str) -> dict[str, str]:
    directives: dict[str, str] = {}
    for raw_part in csp_header.split(";"):
        part = raw_part.strip()
        if not part:
            continue
        name = part.split()[0].lower()
        directives[name] = part
    return directives


def test_web_ui_assets_satisfy_design_tokens_security_and_clean_formatting() -> None:
    index_html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
    styles_css = (WEB_DIR / "styles.css").read_text(encoding="utf-8")
    app_js = (WEB_DIR / "app.js").read_text(encoding="utf-8")

    for name, content in (("index.html", index_html), ("styles.css", styles_css), ("app.js", app_js)):
        assert "\u2014" not in content, f"Em-dash found in {name}"
        assert not any(ord(ch) > 0x1F300 for ch in content), f"Emoji found in {name}"
        for forbidden_secret in ("AIzaSy", "nvapi-", "oc_sk_", "cfut_", "mgw-minusgateway"):
            assert forbidden_secret not in content, f"Secret pattern {forbidden_secret} leaked in {name}"

    # Strict XSS prevention: never inject raw HTML strings into DOM in app.js or inline scripts in HTML
    assert "innerHTML" not in app_js
    assert "outerHTML" not in app_js
    assert "document.write" not in app_js
    assert not re.search(r"<script(?![^>]*src=)", index_html, re.IGNORECASE)

    # Perk design-system tokens
    for required_token in (
        "#beff50",
        "#14140f",
        "#f5f5eb",
        "#ffffff",
        "#d2d2c8",
        "#6e6e64",
        "#30302a",
        "28px",
        "9999px",
        "Sono",
    ):
        assert required_token in styles_css, f"Missing Perk design token: {required_token}"

    # Perk anti-drift constraints: flat tonal borders, zero gradients, zero shadows, weight 400/500 only
    assert "box-shadow:" not in styles_css
    assert "linear-gradient" not in styles_css
    assert "font-weight: 600" not in styles_css
    assert "font-weight: 700" not in styles_css

    # Verify token management wiring hooks are present in app.js
    for required_js_hook in (
        "/v1/tokens",
        "tokens-tbody",
        "token-create-form",
        "token-secret-reveal",
        "loadTokens",
        "renderTokensTable",
    ):
        assert required_js_hook in app_js, f"Missing token UI hook in app.js: {required_js_hook}"

    # Verify multi-page router and workbench hooks are present in app.js
    for required_router_hook in (
        "ROUTES",
        "navigate",
        "applyRoute",
        "probeGatewayStatus",
    ):
        assert required_router_hook in app_js, f"Missing multi-page router hook in app.js: {required_router_hook}"

    node_bin = shutil.which("node")
    if node_bin is not None:
        check_res = subprocess.run(
            [node_bin, "--check", str(WEB_DIR / "app.js")],
            capture_output=True,
            text=True,
            check=False,
        )
        assert check_res.returncode == 0, check_res.stderr


async def test_web_ui_routes_headers_and_path_traversal_protection(tmp_path: Path) -> None:
    cfg = _build_web_test_config(tmp_path)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/models"):
            return httpx.Response(
                200,
                json={"object": "list", "data": [{"id": "models/gemini-2.5-flash", "owned_by": "google"}]},
            )
        return httpx.Response(404)

    app = create_app(config=cfg, transport=httpx.MockTransport(handler))
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://gateway.local",
        ) as client:
            for ui_route in ("/", "/catalog", "/playground", "/tokens", "/events"):
                route_resp = await client.get(ui_route)
                assert route_resp.status_code == 200, f"Expected 200 for {ui_route}"
                assert "text/html" in route_resp.headers["content-type"]
                assert route_resp.headers["x-content-type-options"] == "nosniff"
                assert route_resp.headers["x-frame-options"] == "DENY"

                csp_directives = _parse_csp_directives(route_resp.headers["content-security-policy"])
                assert csp_directives.get("script-src") == "script-src 'self'"
                assert csp_directives.get("font-src") == "font-src 'self'"
                assert "/ui/styles.css" in route_resp.text
                assert "/ui/app.js" in route_resp.text

            css_resp = await client.get("/ui/styles.css")
            assert css_resp.status_code == 200
            assert "text/css" in css_resp.headers["content-type"]
            assert "#beff50" in css_resp.text

            js_resp = await client.get("/ui/app.js")
            assert js_resp.status_code == 200
            assert "javascript" in js_resp.headers["content-type"]
            assert "/v1/tokens" in js_resp.text

            font_resp = await client.get("/ui/fonts/sono-latin.woff2")
            assert font_resp.status_code == 200
            assert "font/woff2" in font_resp.headers["content-type"]
            assert len(font_resp.content) > 0

            for bad_path in (
                "/ui/missing.js",
                "/ui/index.html",
                "/ui/../../pyproject.toml",
                "/ui/fonts/../../pyproject.toml",
                "/ui/app.py",
                "/nonexistent-ui-route",
            ):
                bad_resp = await client.get(bad_path)
                assert bad_resp.status_code == 404, f"Expected 404 for {bad_path}"
                assert "application/json" in bad_resp.headers["content-type"]

            # Protected API endpoints still enforce authentication
            unauth_models = await client.get("/v1/models")
            assert unauth_models.status_code == 401
            auth_models = await client.get(
                "/v1/models",
                headers={"Authorization": "Bearer mgw-webui-test-key"},
            )
            assert auth_models.status_code == 200
            assert auth_models.json()["data"][0]["id"] == "models/gemini-2.5-flash"
