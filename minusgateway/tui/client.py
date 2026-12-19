"""Hybrid HTTP + SQLite RO async data client for the minusgateway TUI."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
import json
from pathlib import Path
from typing import Any

import httpx

from minusgateway.models import GatewayConfig
from minusgateway.security import scrub_secrets
from minusgateway.tui.state import TuiSnapshot, snapshot_from_api, snapshot_from_sqlite

DEFAULT_TUI_TIMEOUT = httpx.Timeout(connect=5.0, read=30.0, write=5.0, pool=5.0)


class GatewayTuiClient:
    """Async client probing /health and /v1/quotas with automatic SQLite RO fallback."""

    def __init__(
        self,
        base_url: str,
        api_key: str | None = None,
        *,
        sqlite_path: str | Path | None = None,
        config: GatewayConfig | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        force_offline: bool = False,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.sqlite_path = str(sqlite_path) if sqlite_path is not None else None
        self.config = config
        self.force_offline = force_offline
        self.last_event_id: int | None = None
        self._boot_id: str | None = None
        self._known_secrets: tuple[str, ...] = (api_key,) if api_key else ()
        self._client = httpx.AsyncClient(
            base_url=self.base_url,
            timeout=DEFAULT_TUI_TIMEOUT,
            trust_env=False,
            follow_redirects=False,
            transport=transport,
        )

    @property
    def http_client(self) -> httpx.AsyncClient:
        """Expose underlying AsyncClient for lifecycle checks and tests."""
        return self._client

    def _auth_headers(self) -> dict[str, str]:
        if self.api_key:
            return {"Authorization": f"Bearer {self.api_key}"}
        return {}

    def _configured_model_ids(self) -> set[str]:
        if self.config is None:
            return set()
        return set(self.config.model_limits.keys())

    async def __aenter__(self) -> GatewayTuiClient:
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        """Close the internal httpx AsyncClient cleanly."""
        await self._client.aclose()

    def _offline_fallback(self, *, error_message: str | None = None) -> TuiSnapshot:
        if self.sqlite_path is not None:
            snap = snapshot_from_sqlite(
                self.sqlite_path,
                self.config,
                base_url=self.base_url,
            )
            if error_message and not snap.error_message:
                snap.error_message = error_message
            return snap
        return TuiSnapshot(
            mode="RETRYING",
            base_url=self.base_url,
            error_message=error_message or "Gateway unreachable and no SQLite path configured.",
        )

    async def fetch_snapshot(
        self,
        *,
        events: list[dict[str, Any]] | None = None,
    ) -> TuiSnapshot:
        """Fetch live /health + /v1/quotas snapshot, falling back to SQLite RO when unreachable."""
        if self.force_offline:
            return self._offline_fallback()

        headers = self._auth_headers()
        try:
            health_resp, quotas_resp = await asyncio.gather(
                self._client.get("/health", headers=headers),
                self._client.get("/v1/quotas", headers=headers),
            )
            if health_resp.status_code != 200:
                health_resp.raise_for_status()
            if quotas_resp.status_code != 200:
                quotas_resp.raise_for_status()

            health_data = health_resp.json()
            quotas_data = quotas_resp.json()
            if not isinstance(health_data, dict) or not isinstance(quotas_data, dict):
                raise ValueError("Gateway returned non-object JSON payload.")

            return snapshot_from_api(
                health_data,
                quotas_data,
                events=events,
                base_url=self.base_url,
                configured_models=self._configured_model_ids(),
            )
        except (httpx.TransportError, httpx.TimeoutException, OSError) as exc:
            cleaned = scrub_secrets(str(exc), known_secrets=self._known_secrets)
            return self._offline_fallback(error_message=f"Live gateway unreachable: {cleaned}")
        except (httpx.HTTPStatusError, ValueError) as exc:
            cleaned = scrub_secrets(str(exc), known_secrets=self._known_secrets)
            return self._offline_fallback(error_message=f"Gateway API error: {cleaned}")

    async def fetch_recent_events(
        self,
        *,
        tail: int = 50,
        provider: str | None = None,
    ) -> list[dict[str, Any]]:
        """Perform a bounded non-following read of recent /v1/events entries."""
        if self.force_offline:
            return []
        collected: list[dict[str, Any]] = []
        try:
            async for item in self.stream_events(
                last_event_id=None,
                tail=tail,
                provider=provider,
                follow=False,
            ):
                collected.append(item)
        except (httpx.HTTPError, ValueError, OSError):
            return []
        return collected

    async def stream_events(
        self,
        *,
        last_event_id: int | str | None = None,
        tail: int = 50,
        provider: str | None = None,
        follow: bool = True,
        max_events: int | None = None,
    ) -> AsyncIterator[dict[str, Any]]:
        """Stream parsed JSON events from /v1/events SSE while tracking Last-Event-ID."""
        params: dict[str, str] = {
            "tail": str(max(0, tail)),
            "follow": "true" if follow else "false",
        }
        if provider:
            params["provider"] = provider
        if max_events is not None:
            params["max_events"] = str(max(1, max_events))

        headers = {
            **self._auth_headers(),
            "Accept": "text/event-stream",
        }
        resume_id = last_event_id if last_event_id is not None else self.last_event_id
        if resume_id is not None:
            headers["Last-Event-ID"] = str(resume_id)

        async with self._client.stream(
            "GET",
            "/v1/events",
            params=params,
            headers=headers,
        ) as response:
            response.raise_for_status()
            resp_boot_id = response.headers.get("x-minusgateway-boot-id")
            if resp_boot_id:
                if self._boot_id is not None and resp_boot_id != self._boot_id:
                    self.last_event_id = None
                self._boot_id = resp_boot_id
            event_id: str | None = None
            event_name: str | None = None
            data_lines: list[str] = []

            async for raw_line in response.aiter_lines():
                line = raw_line.rstrip("\r")
                if line == "":
                    parsed = self._finalize_sse_event(event_id, event_name, data_lines)
                    event_id = None
                    event_name = None
                    data_lines = []
                    if parsed is not None:
                        yield parsed
                    continue

                if line.startswith(":"):
                    continue
                if ":" in line:
                    field_name, value = line.split(":", 1)
                    if value.startswith(" "):
                        value = value[1:]
                else:
                    field_name, value = line, ""

                if field_name == "id":
                    event_id = value.strip()
                elif field_name == "event":
                    event_name = value.strip()
                elif field_name == "data":
                    data_lines.append(value)

            trailing = self._finalize_sse_event(event_id, event_name, data_lines)
            if trailing is not None:
                yield trailing

    def _finalize_sse_event(
        self,
        event_id: str | None,
        event_name: str | None,
        data_lines: list[str],
    ) -> dict[str, Any] | None:
        if not data_lines:
            return None
        raw_payload = "\n".join(data_lines)
        try:
            loaded = json.loads(raw_payload)
        except json.JSONDecodeError:
            loaded = {"message": raw_payload}

        if not isinstance(loaded, dict):
            loaded = {"value": loaded}

        if event_name and not loaded.get("event_type"):
            loaded["event_type"] = event_name

        parsed_seq: int | None = None
        if event_id is not None and event_id.isdigit():
            parsed_seq = int(event_id)
        elif loaded.get("seq_id") is not None:
            try:
                parsed_seq = int(loaded["seq_id"])
            except (TypeError, ValueError):
                parsed_seq = None

        if parsed_seq is not None:
            loaded.setdefault("seq_id", parsed_seq)
            if self.last_event_id is None or parsed_seq > self.last_event_id:
                self.last_event_id = parsed_seq

        return loaded
