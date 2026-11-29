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
from playwright.sync_api import Page, expect, sync_playwright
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


def _attach_error_listeners(page: Page) -> tuple[list[str], list[str]]:
    """Capture console errors and uncaught page errors for assertion at test end."""
    console_errors: list[str] = []
    page_errors: list[str] = []
    page.on(
        "console",
        lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
    )
    page.on("pageerror", lambda err: page_errors.append(str(err)))
    return console_errors, page_errors


def _assert_no_horizontal_overflow(page: Page) -> None:
    """Assert the document produces zero horizontal overflow in the active viewport."""
    fits_viewport = page.evaluate("() => document.documentElement.scrollWidth <= window.innerWidth")
    assert fits_viewport is True


def test_perk_design_system_fonts_zero_shadows_and_zero_console_errors(tmp_path: Path) -> None:
    """Verify Perk Operate UI colors, self-hosted Sono font, zero shadows, weight 400/500, and direct routes."""
    with _running_smoke_server(tmp_path) as base_url:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            context = browser.new_context(viewport={"width": 1280, "height": 800})
            page = context.new_page()
            console_errors, page_errors = _attach_error_listeners(page)
            font_statuses: list[int] = []

            page.on(
                "response",
                lambda resp: font_statuses.append(resp.status)
                if resp.url.endswith("/ui/fonts/sono-latin.woff2")
                else None,
            )

            try:
                root_resp = page.goto(base_url, wait_until="domcontentloaded")
                assert root_resp is not None and root_resp.status == 200
                expect(page.locator("h1.broadsheet-title")).to_contain_text(
                    "Overview",
                    timeout=10000,
                )
                expect(page.locator("#nav-status-label")).to_have_text(
                    "READY",
                    timeout=10000,
                )
                expect(page.locator('#provider-ledger-tbody tr[data-provider="gemini"]')).to_contain_text(
                    "Ready",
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
                        const ledgerPanel = document.querySelector('.ledger-panel');
                        const btnStyle = primaryBtn ? getComputedStyle(primaryBtn) : null;
                        const ledgerStyle = ledgerPanel ? getComputedStyle(ledgerPanel) : null;

                        const badWeights = [];
                        const weightSelector = 'body, h1, h2, h3, h4, h5, h6, p, a, button, span, th, td, dt, dd, label, li, code, kbd, strong, b';
                        for (const node of document.querySelectorAll(weightSelector)) {
                            if (node.closest('[hidden]')) continue;
                            const style = getComputedStyle(node);
                            if (style.display === 'none' || style.visibility === 'hidden') continue;
                            const rect = node.getBoundingClientRect();
                            if (rect.width === 0 && rect.height === 0) continue;
                            if (style.fontWeight !== '400' && style.fontWeight !== '500') {
                                badWeights.push({
                                    tag: node.tagName,
                                    cls: node.className,
                                    weight: style.fontWeight,
                                });
                            }
                        }

                        return {
                            btnBg: btnStyle ? btnStyle.backgroundColor : null,
                            btnShadow: btnStyle ? btnStyle.boxShadow : null,
                            ledgerShadow: ledgerStyle ? ledgerStyle.boxShadow : null,
                            badWeights,
                        };
                    }"""
                )

                assert computed["btnBg"] == "rgb(190, 255, 80)"
                assert computed["btnShadow"] == "none"
                assert computed["ledgerShadow"] == "none"
                assert computed["badWeights"] == []

                for route_path, view_id in (("/catalog", "#view-catalog"), ("/tokens", "#view-tokens")):
                    route_resp = page.goto(f"{base_url}{route_path}", wait_until="domcontentloaded")
                    assert route_resp is not None and route_resp.status == 200
                    expect(page.locator(view_id)).to_be_visible(timeout=10000)
                    expect(page.locator("#nav-status-label")).to_have_text(
                        "READY",
                        timeout=10000,
                    )

                assert console_errors == []
                assert page_errors == []
            finally:
                context.close()
                browser.close()


def test_token_lifecycle_role_split_catalog_and_playground_e2e(tmp_path: Path) -> None:
    """Exercise 5-route Operate UI: connect, catalog, playground multi-turn, token lifecycle, and events."""
    with _running_smoke_server(tmp_path) as base_url:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            context = browser.new_context(viewport={"width": 1280, "height": 800})
            page = context.new_page()
            console_errors, page_errors = _attach_error_listeners(page)
            page.on("dialog", lambda dialog: dialog.accept())

            try:
                page.goto(base_url, wait_until="domcontentloaded")
                expect(page.locator("#nav-status-label")).to_have_text("READY", timeout=10000)

                page.locator("#gateway-key-input").fill(SMOKE_ADMIN_KEY)
                page.locator("#connect-btn").click()

                expect(page.locator("#nav-status-label")).to_have_text("LIVE", timeout=10000)
                expect(page.locator("#nav-auth-toggle")).to_have_text("Admin Key", timeout=10000)
                expect(page.locator("#auth-drawer")).to_be_hidden(timeout=10000)

                nav_geometry = page.evaluate(
                    """() => {
                        const links = Array.from(document.querySelectorAll('.nav-link')).map((el) => {
                            const r = el.getBoundingClientRect();
                            return { text: el.textContent.trim(), left: r.left, right: r.right, width: r.width };
                        });
                        const cmdkRect = document.querySelector('#cmdk-open-btn').getBoundingClientRect();
                        return { links, cmdkLeft: cmdkRect.left };
                    }"""
                )
                links = nav_geometry["links"]
                assert len(links) == 5
                assert all(item["width"] > 0 for item in links)
                assert all(links[i]["right"] < links[i + 1]["left"] for i in range(len(links) - 1))
                assert all(item["right"] < nav_geometry["cmdkLeft"] for item in links)

                gemini_row = page.locator('#provider-ledger-tbody tr[data-provider="gemini"]')
                expect(gemini_row).to_contain_text("1 slot", timeout=10000)
                expect(gemini_row).to_contain_text("[OK] Serving", timeout=10000)
                page.locator('#provider-ledger-tbody button[data-provider="gemini"]').click()

                expect(page.locator("#view-catalog")).to_be_visible(timeout=10000)
                assert "/catalog?provider=gemini" in page.url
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

                page.locator(f'#catalog-tbody tr[data-model-id="{SMOKE_MODEL_ID}"] button.model-row-btn').click()
                expect(page.locator("#inspector-title")).to_have_text(SMOKE_MODEL_ID, timeout=10000)

                page.locator('#modality-filter-pills [data-filter-modality="embed"]').click()
                expect(page.locator("#catalog-tbody")).to_contain_text("No matching models.", timeout=10000)
                page.locator('#modality-filter-pills [data-filter-modality="all"]').click()
                expect(page.locator("#catalog-tbody")).to_contain_text(SMOKE_MODEL_ID, timeout=10000)

                send_btn = page.locator("#send-to-playground-btn")
                expect(send_btn).to_have_text("Open in Playground", timeout=10000)
                send_btn.click()

                expect(page.locator("#view-playground")).to_be_visible(timeout=10000)
                assert "/playground?model=" in page.url
                expect(page.locator("#pg-model-input")).to_have_value(SMOKE_MODEL_ID, timeout=10000)

                page.locator("#pg-add-turn-btn").click()
                second_turn = page.locator('.pg-turn-card[data-turn-index="1"]')
                expect(second_turn).to_be_visible(timeout=10000)
                second_role_btn = second_turn.locator("button.pg-role-toggle")
                if second_role_btn.inner_text().strip().lower() == "assistant":
                    second_role_btn.click()
                    expect(second_role_btn).to_have_text("user", timeout=10000)
                second_role_btn.click()
                expect(second_role_btn).to_have_text("assistant", timeout=10000)
                second_turn.locator("textarea.pg-turn-input").fill("{")

                page.locator("#pg-tab-wire").click()
                expect(page.locator("#pg-panel-wire")).to_be_visible(timeout=10000)
                expect(page.locator("#pg-wire-request-code")).to_contain_text('"role": "assistant"', timeout=10000)
                expect(page.locator("#pg-wire-request-code")).to_contain_text('"content": "{"', timeout=10000)

                page.locator("#pg-tab-preview").click()
                expect(page.locator("#pg-panel-preview")).to_be_visible(timeout=10000)
                second_turn.locator("button.pg-turn-remove").click()
                expect(page.locator(".pg-turn-card")).to_have_count(1, timeout=10000)

                page.locator("#pg-run-btn").click()
                pg_response = page.locator("#pg-response-box")
                expect(pg_response).to_contain_text(SMOKE_RESPONSE_TEXT, timeout=10000)
                assert "is-error" not in (pg_response.get_attribute("class") or "")

                page.locator("#pg-tab-routing").click()
                expect(page.locator("#pg-panel-routing")).to_be_visible(timeout=10000)
                expect(page.locator("#pg-routing-kv")).to_be_visible(timeout=10000)
                expect(page.locator("#pg-routing-kv")).to_contain_text(SMOKE_MODEL_ID, timeout=10000)
                page.locator("#pg-tab-code").click()
                expect(page.locator("#pg-panel-code")).to_be_visible(timeout=10000)
                expect(page.locator("#pg-view-code-output")).to_contain_text("OpenAI(", timeout=10000)
                page.locator("#pg-tab-preview").click()

                page.go_back()
                expect(page.locator("#view-catalog")).to_be_visible(timeout=10000)
                assert "/catalog" in page.url
                page.go_forward()
                expect(page.locator("#view-playground")).to_be_visible(timeout=10000)
                assert "/playground" in page.url

                page.locator('a.nav-link[data-route="/tokens"]').click()
                expect(page.locator("#view-tokens")).to_be_visible(timeout=10000)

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
                expect(page.locator("#nav-auth-toggle")).to_have_text("Client Key", timeout=10000)
                expect(page.locator("#tokens-admin-notice")).to_be_visible(timeout=10000)
                expect(page.locator("#auth-drawer")).to_be_hidden(timeout=10000)

                page.locator('a.nav-link[data-route="/playground"]').click()
                expect(page.locator("#view-playground")).to_be_visible(timeout=10000)
                page.locator("#pg-clear-btn").click()
                expect(pg_response).not_to_contain_text(SMOKE_RESPONSE_TEXT, timeout=10000)
                page.locator("#pg-model-input").fill(SMOKE_MODEL_ID)
                page.locator("#pg-run-btn").click()
                expect(pg_response).to_contain_text(SMOKE_RESPONSE_TEXT, timeout=10000)
                assert "is-error" not in (pg_response.get_attribute("class") or "")

                page.locator("#nav-auth-toggle").click()
                expect(page.locator("#auth-drawer")).to_be_visible(timeout=10000)
                page.locator("#gateway-key-input").fill(SMOKE_ADMIN_KEY)
                page.locator("#connect-btn").click()
                expect(page.locator("#nav-auth-toggle")).to_have_text("Admin Key", timeout=10000)
                expect(page.locator("#auth-drawer")).to_be_hidden(timeout=10000)

                page.locator('a.nav-link[data-route="/tokens"]').click()
                expect(page.locator("#view-tokens")).to_be_visible(timeout=10000)

                short_row = page.locator("#tokens-tbody tr", has_text="smoke-short-key")
                expect(short_row).to_be_visible(timeout=10000)
                expect(short_row.locator("td").nth(7)).not_to_have_text("Never", timeout=10000)

                page.locator("#token-name-input").fill("smoke-long-key")
                page.locator('[data-token-lifetime="long"]').click()
                expect(page.locator("#token-long-presets")).to_be_visible(timeout=10000)
                never_expires_chip = page.locator('#token-long-presets [data-ttl-seconds=""]')
                never_expires_chip.click()
                expect(never_expires_chip).to_have_attribute("aria-pressed", "true", timeout=10000)
                page.locator('[data-token-role="inference"]').click()
                page.locator("#token-rpm-limit-input").fill("25")
                page.locator("#token-create-btn").click()

                expect(reveal_box).to_be_visible(timeout=10000)
                expect(secret_value_el).to_contain_text("mgw_live_", timeout=10000)
                long_token_secret = secret_value_el.inner_text().strip()
                assert long_token_secret.startswith("mgw_live_")

                short_row.locator(".token-revoke-btn").click()
                short_row.locator(".token-confirm-revoke-btn").click()
                page.locator('#token-status-filters [data-token-status="revoked"]').click()
                expect(short_row).to_contain_text("[X] REVOKED", timeout=10000)
                page.locator('#token-status-filters [data-token-status="active"]').click()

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

                page.locator('a.nav-link[data-route="/events"]').click()
                expect(page.locator("#view-events")).to_be_visible(timeout=10000)
                event_rows = page.locator("#events-tbody tr[data-event-key]")
                expect(event_rows.first).to_be_visible(timeout=10000)
                all_count = event_rows.count()
                page.locator('#view-events [data-event-filter="token"]').click()
                expect(event_rows.first).to_be_visible(timeout=10000)
                token_count = event_rows.count()
                assert 1 <= token_count <= all_count
                page.locator('#view-events [data-event-filter="all"]').click()
                expect(event_rows).to_have_count(all_count, timeout=10000)
                event_rows.first.click()
                expect(page.locator("#event-detail-drawer")).to_be_visible(timeout=10000)
                expect(page.locator("#event-detail-pre")).to_contain_text("event_type", timeout=10000)

                assert console_errors == []
                assert page_errors == []
            finally:
                context.close()
                browser.close()


def test_perk_mobile_390x844_responsive_no_overflow(tmp_path: Path) -> None:
    """Verify 390x844 mobile viewport overflow, bottom tab bar navigation, and catalog inspector sheet."""
    with _running_smoke_server(tmp_path) as base_url:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            context = browser.new_context(viewport={"width": 390, "height": 844})
            page = context.new_page()
            console_errors, page_errors = _attach_error_listeners(page)

            try:
                page.goto(base_url, wait_until="domcontentloaded")
                expect(page.locator("h1.broadsheet-title")).to_be_visible(timeout=10000)
                expect(page.locator("#nav-status-label")).to_have_text("READY", timeout=10000)
                expect(page.locator(".nav-links")).to_be_hidden(timeout=10000)
                expect(page.locator("#mobile-tab-bar")).to_be_visible(timeout=10000)
                _assert_no_horizontal_overflow(page)

                page.locator("#gateway-key-input").fill(SMOKE_ADMIN_KEY)
                page.locator("#connect-btn").click()
                expect(page.locator("#nav-status-label")).to_have_text("LIVE", timeout=10000)
                expect(page.locator("#auth-drawer")).to_be_hidden(timeout=10000)
                _assert_no_horizontal_overflow(page)

                page.locator('a.mobile-tab-item[data-route="/tokens"]').click()
                expect(page.locator("#view-tokens")).to_be_visible(timeout=10000)
                _assert_no_horizontal_overflow(page)
                heading_box = page.locator("#tokens-heading").bounding_box()
                assert heading_box is not None
                assert heading_box["y"] >= 48

                page.locator('a.mobile-tab-item[data-route="/catalog"]').click()
                expect(page.locator("#view-catalog")).to_be_visible(timeout=10000)
                _assert_no_horizontal_overflow(page)

                page.locator(f'#catalog-tbody tr[data-model-id="{SMOKE_MODEL_ID}"] button.model-row-btn').click()
                expect(page.locator("#model-inspector.is-mobile-open")).to_be_visible(timeout=10000)
                expect(page.locator("#inspector-backdrop")).to_be_visible(timeout=10000)

                page.keyboard.press("Escape")
                expect(page.locator("#model-inspector.is-mobile-open")).to_have_count(0, timeout=10000)
                expect(page.locator("#inspector-backdrop")).to_be_hidden(timeout=10000)

                api_resp = page.request.post(
                    f"{base_url}/v1/chat/completions",
                    headers={"Authorization": f"Bearer {SMOKE_ADMIN_KEY}"},
                    data={"model": SMOKE_MODEL_ID, "messages": [{"role": "user", "content": "mobile event"}]},
                )
                assert api_resp.status == 200

                page.locator('a.mobile-tab-item[data-route="/events"]').click()
                expect(page.locator("#view-events")).to_be_visible(timeout=10000)
                _assert_no_horizontal_overflow(page)

                mobile_event_rows = page.locator("#events-tbody tr[data-event-key]")
                expect(mobile_event_rows.first).to_be_visible(timeout=10000)
                mobile_event_rows.first.click()
                expect(page.locator("#event-detail-drawer.is-mobile-open")).to_be_visible(timeout=10000)
                expect(page.locator("#event-detail-backdrop")).to_be_visible(timeout=10000)
                page.keyboard.press("Escape")
                expect(page.locator("#event-detail-drawer.is-mobile-open")).to_have_count(0, timeout=10000)
                expect(page.locator("#event-detail-backdrop")).to_be_hidden(timeout=10000)

                assert console_errors == []
                assert page_errors == []
            finally:
                context.close()
                browser.close()
