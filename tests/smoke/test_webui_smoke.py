"""Playwright E2E smoke tests for the minusgateway Web UI, Perk design system, and token lifecycle."""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
import contextlib
import json
from pathlib import Path
import socket
import threading
import time

import httpx
from playwright.sync_api import expect, sync_playwright
import uvicorn

from minusgateway.app import create_app
from minusgateway.config import load_config
from minusgateway.models import GatewayConfig

SMOKE_ADMIN_KEY = "mgw-smoke-admin"
SMOKE_MODEL_ID = "models/gemini-2.5-flash"
SMOKE_RESPONSE_TEXT = "Perk smoke response OK"


def _build_smoke_config(tmp_path: Path) -> GatewayConfig:
    """Create a test GatewayConfig backed by a real temporary SQLite database file."""
    db_path = (tmp_path / "smoke.db").resolve()
    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n".join(
            [
                f'GATEWAY_API_KEY="{SMOKE_ADMIN_KEY}"',
                f'GATEWAY_ADMIN_KEYS="{SMOKE_ADMIN_KEY}"',
                f'GATEWAY_SQLITE_PATH="{db_path.as_posix()}"',
                'LANGFUSE_ENABLED="false"',
                'GEMINI_API_URL="https://gemini.mock/v1beta/openai/"',
                'GEMINI_API_KEYS="AIzaSmokeMock00001"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    return load_config(config_path="gateway.yaml", env_path=env_file, process_env={})


def _mock_upstream_handler(request: httpx.Request) -> httpx.Response:
    """Mock upstream provider responses for /models and SSE/non-SSE /chat/completions."""
    if request.method == "GET" and request.url.path.endswith("/models"):
        return httpx.Response(
            200,
            json={
                "object": "list",
                "data": [
                    {
                        "id": SMOKE_MODEL_ID,
                        "object": "model",
                        "owned_by": "google",
                    }
                ],
            },
        )

    if request.method == "POST" and request.url.path.endswith("/chat/completions"):
        body = json.loads(request.content.decode("utf-8"))
        model_id = str(body.get("model") or SMOKE_MODEL_ID)
        if body.get("stream"):
            first_chunk = json.dumps(
                {
                    "id": "chatcmpl-smoke-sse",
                    "object": "chat.completion.chunk",
                    "model": model_id,
                    "choices": [
                        {
                            "index": 0,
                            "delta": {"role": "assistant", "content": "Perk smoke "},
                            "finish_reason": None,
                        }
                    ],
                }
            )
            second_chunk = json.dumps(
                {
                    "id": "chatcmpl-smoke-sse",
                    "object": "chat.completion.chunk",
                    "model": model_id,
                    "choices": [
                        {
                            "index": 0,
                            "delta": {"content": "response OK"},
                            "finish_reason": "stop",
                        }
                    ],
                }
            )
            sse_body = f"data: {first_chunk}\n\ndata: {second_chunk}\n\ndata: [DONE]\n\n".encode("utf-8")
            return httpx.Response(
                200,
                headers={"content-type": "text/event-stream"},
                content=sse_body,
            )

        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-smoke-json",
                "object": "chat.completion",
                "model": model_id,
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": SMOKE_RESPONSE_TEXT},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 6, "completion_tokens": 4, "total_tokens": 10},
            },
        )

    return httpx.Response(404)


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@contextlib.contextmanager
def _running_smoke_server(tmp_path: Path) -> Iterator[str]:
    """Run uvicorn on an isolated daemon thread event loop until /readyz returns 200."""
    cfg = _build_smoke_config(tmp_path)
    app = create_app(config=cfg, transport=httpx.MockTransport(_mock_upstream_handler))
    port = _find_free_port()
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    server_errors: list[BaseException] = []

    def _serve() -> None:
        try:
            asyncio.run(server.serve())
        except BaseException as exc:  # pragma: no cover - surfaced during readiness wait
            server_errors.append(exc)

    thread = threading.Thread(target=_serve, daemon=True, name="smoke-uvicorn-server")
    thread.start()
    base_url = f"http://127.0.0.1:{port}"
    poll_gate = threading.Event()
    deadline = time.monotonic() + 15.0

    try:
        with httpx.Client(timeout=1.0) as client:
            while True:
                if server_errors:
                    raise RuntimeError(f"Smoke server exited unexpectedly: {server_errors[0]!r}")
                try:
                    ready_resp = client.get(f"{base_url}/readyz")
                    if ready_resp.status_code == 200:
                        break
                except httpx.HTTPError:
                    pass
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"Timed out waiting for {base_url}/readyz to become ready")
                poll_gate.wait(0.05)
        yield base_url
    finally:
        server.should_exit = True
        thread.join(timeout=10.0)


def test_perk_design_system_fonts_zero_shadows_and_zero_console_errors(tmp_path: Path) -> None:
    """Verify Perk colors, self-hosted Sono font delivery, zero shadows, weight 400/500, and clean console."""
    with _running_smoke_server(tmp_path) as base_url:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            context = browser.new_context(viewport={"width": 1280, "height": 800})
            page = context.new_page()
            console_errors: list[str] = []
            page_errors: list[str] = []
            font_statuses: list[int] = []

            page.on(
                "console",
                lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
            )
            page.on("pageerror", lambda err: page_errors.append(str(err)))
            page.on(
                "response",
                lambda resp: font_statuses.append(resp.status)
                if resp.url.endswith("/ui/fonts/sono-latin.woff2")
                else None,
            )

            try:
                page.goto(base_url, wait_until="domcontentloaded")
                expect(page.locator("h1.hero-title")).to_contain_text(
                    "One endpoint. Every live model.",
                    timeout=10000,
                )
                page.evaluate("() => document.fonts.ready")

                font_api_resp = page.request.get(f"{base_url}/ui/fonts/sono-latin.woff2")
                assert font_api_resp.status == 200
                if font_statuses:
                    assert 200 in font_statuses

                computed = page.evaluate(
                    """() => {
                        const primaryBtn = document.querySelector('.btn-primary');
                        const authPanel = document.querySelector('.auth-panel');
                        const h1 = document.querySelector('h1');
                        const bodyStyle = getComputedStyle(document.body);
                        const btnStyle = primaryBtn ? getComputedStyle(primaryBtn) : null;
                        const panelStyle = authPanel ? getComputedStyle(authPanel) : null;
                        const h1Style = h1 ? getComputedStyle(h1) : null;
                        return {
                            btnBg: btnStyle ? btnStyle.backgroundColor : null,
                            btnShadow: btnStyle ? btnStyle.boxShadow : null,
                            panelShadow: panelStyle ? panelStyle.boxShadow : null,
                            h1Weight: h1Style ? h1Style.fontWeight : null,
                            bodyWeight: bodyStyle.fontWeight,
                        };
                    }"""
                )

                assert computed["btnBg"] == "rgb(190, 255, 80)"
                assert computed["btnShadow"] == "none"
                assert computed["panelShadow"] == "none"
                assert computed["h1Weight"] in ("400", "500")
                assert computed["bodyWeight"] in ("400", "500")
                assert console_errors == []
                assert page_errors == []
            finally:
                context.close()
                browser.close()


def test_token_lifecycle_role_split_catalog_and_playground_e2e(tmp_path: Path) -> None:
    """Exercise admin connect, provider filter, `/` search, token minting, role split, playground, and revocation."""
    with _running_smoke_server(tmp_path) as base_url:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            context = browser.new_context(viewport={"width": 1280, "height": 800})
            page = context.new_page()
            console_errors: list[str] = []
            page_errors: list[str] = []

            page.on(
                "console",
                lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
            )
            page.on("pageerror", lambda err: page_errors.append(str(err)))
            page.on("dialog", lambda dialog: dialog.accept())

            try:
                page.goto(base_url, wait_until="domcontentloaded")
                expect(page.locator("#nav-status-label")).to_have_text("Not Connected", timeout=10000)

                page.locator("#gateway-key-input").fill(SMOKE_ADMIN_KEY)
                page.locator("#connect-btn").click()

                expect(page.locator("#nav-status-label")).to_have_text("LIVE Connected", timeout=10000)
                expect(page.locator("#nav-auth-toggle")).to_have_text("Admin Key Ready", timeout=10000)

                nav_geometry = page.evaluate(
                    """() => {
                        const links = Array.from(document.querySelectorAll('.nav-link')).map((el) => {
                            const r = el.getBoundingClientRect();
                            return { text: el.textContent.trim(), left: r.left, right: r.right };
                        });
                        const pill = document.querySelector('#nav-status-pill').getBoundingClientRect();
                        return { links, pillLeft: pill.left };
                    }"""
                )
                assert len(nav_geometry["links"]) == 6
                assert all(item["right"] < nav_geometry["pillLeft"] for item in nav_geometry["links"])

                gemini_tile = page.locator('[data-provider="gemini"]')
                expect(gemini_tile).to_contain_text("1 models", timeout=10000)
                gemini_tile.click()
                expect(gemini_tile).to_have_attribute("aria-pressed", "true", timeout=10000)
                expect(page.locator("#catalog-tbody")).to_contain_text(SMOKE_MODEL_ID, timeout=10000)

                page.keyboard.press("/")
                search_input = page.locator("#catalog-search")
                expect(search_input).to_be_focused(timeout=10000)
                search_input.fill("gemini-2.5-flash")
                expect(page.locator("#catalog-tbody")).to_contain_text(SMOKE_MODEL_ID, timeout=10000)
                clear_btn = page.locator("#catalog-search-clear")
                expect(clear_btn).to_be_visible(timeout=10000)
                clear_btn.click()
                expect(search_input).to_have_value("", timeout=10000)
                expect(clear_btn).to_be_hidden(timeout=10000)

                page.locator("#token-name-input").fill("smoke-short-key")
                page.locator('[data-token-lifetime="short"]').click()
                page.locator('[data-token-role="inference"]').click()
                short_15m_chip = page.locator('#token-short-presets [data-ttl-seconds="900"]')
                short_15m_chip.click()
                expect(short_15m_chip).to_have_attribute("aria-pressed", "true", timeout=10000)
                page.locator("#token-create-btn").click()

                reveal_box = page.locator("#token-secret-reveal")
                expect(reveal_box).to_be_visible(timeout=10000)
                secret_value_el = page.locator("#token-secret-value")
                expect(secret_value_el).to_contain_text("mgw_short_", timeout=10000)
                short_token_secret = secret_value_el.inner_text().strip()
                assert short_token_secret.startswith("mgw_short_")

                page.locator("#token-use-session-btn").click()
                expect(page.locator("#nav-auth-toggle")).to_have_text("Client Key Ready", timeout=10000)
                expect(page.locator("#tokens-admin-notice")).to_be_visible(timeout=10000)

                page.locator("#pg-model-input").fill(SMOKE_MODEL_ID)
                page.locator("#pg-run-btn").click()
                pg_response = page.locator("#pg-response-box")
                expect(pg_response).to_contain_text(SMOKE_RESPONSE_TEXT, timeout=10000)
                assert "is-error" not in (pg_response.get_attribute("class") or "")

                page.locator("#gateway-key-input").fill(SMOKE_ADMIN_KEY)
                page.locator("#connect-btn").click()
                expect(page.locator("#nav-auth-toggle")).to_have_text("Admin Key Ready", timeout=10000)

                short_row = page.locator("#tokens-tbody tr", has_text="smoke-short-key")
                expect(short_row).to_be_visible(timeout=10000)
                expect(short_row.locator("td").nth(6)).not_to_have_text("Never", timeout=10000)

                page.locator("#token-name-input").fill("smoke-long-key")
                page.locator('[data-token-lifetime="long"]').click()
                expect(page.locator("#token-long-presets")).to_be_visible(timeout=10000)
                never_expires_chip = page.locator('#token-long-presets [data-ttl-seconds=""]')
                never_expires_chip.click()
                expect(never_expires_chip).to_have_attribute("aria-pressed", "true", timeout=10000)
                page.locator('[data-token-role="inference"]').click()
                page.locator("#token-create-btn").click()

                expect(reveal_box).to_be_visible(timeout=10000)
                expect(secret_value_el).to_contain_text("mgw_live_", timeout=10000)
                long_token_secret = secret_value_el.inner_text().strip()
                assert long_token_secret.startswith("mgw_live_")

                short_row.locator(".token-revoke-btn").click()
                expect(short_row).to_contain_text("[X] REVOKED", timeout=10000)

                with httpx.Client(timeout=5.0) as api_client:
                    revoked_resp = api_client.get(
                        f"{base_url}/v1/models",
                        headers={"Authorization": f"Bearer {short_token_secret}"},
                    )
                    assert revoked_resp.status_code == 401

                    long_resp = api_client.get(
                        f"{base_url}/v1/models",
                        headers={"Authorization": f"Bearer {long_token_secret}"},
                    )
                    assert long_resp.status_code == 200
                    assert long_resp.json()["data"][0]["id"] == SMOKE_MODEL_ID

                assert console_errors == []
                assert page_errors == []
            finally:
                context.close()
                browser.close()


def test_perk_mobile_390x844_responsive_no_overflow(tmp_path: Path) -> None:
    """Ensure 390x844 mobile viewport has zero horizontal overflow and clears sticky header on #tokens."""
    with _running_smoke_server(tmp_path) as base_url:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            context = browser.new_context(viewport={"width": 390, "height": 844})
            page = context.new_page()

            try:
                page.goto(base_url, wait_until="domcontentloaded")
                expect(page.locator("h1.hero-title")).to_be_visible(timeout=10000)

                initial_overflow = page.evaluate(
                    "() => document.documentElement.scrollWidth <= window.innerWidth"
                )
                assert initial_overflow is True

                page.locator("#gateway-key-input").fill(SMOKE_ADMIN_KEY)
                page.locator("#connect-btn").click()
                expect(page.locator("#nav-status-label")).to_have_text("LIVE Connected", timeout=10000)

                connected_overflow = page.evaluate(
                    "() => document.documentElement.scrollWidth <= window.innerWidth"
                )
                assert connected_overflow is True

                tokens_nav = page.locator('a[href="#tokens"]').first
                if tokens_nav.is_visible():
                    tokens_nav.click()
                else:
                    page.evaluate("() => { window.location.hash = '#tokens'; }")

                page.wait_for_function(
                    """() => {
                        const el = document.getElementById('tokens-heading');
                        if (!el) return false;
                        const rect = el.getBoundingClientRect();
                        return rect.top >= 48 && rect.bottom <= window.innerHeight;
                    }""",
                    timeout=10000,
                )
                heading_box = page.locator("#tokens-heading").bounding_box()
                assert heading_box is not None
                assert heading_box["y"] >= 48
            finally:
                context.close()
                browser.close()
