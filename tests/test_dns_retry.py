"""Unit and ASGI tests for transient DNS retry and 503 mapping in SSRF network backends."""

from __future__ import annotations

import asyncio
import socket
from pathlib import Path
from typing import Any

import httpcore
import httpx
import pytest

from minusgateway.app import create_app
from minusgateway.models import (
    AccountSlot,
    GatewayConfig,
    LangfuseSettings,
    ModelQuotaSpec,
    ServerSettings,
)
from minusgateway.security import (
    PinnedSSRFNetworkBackend,
    PinnedSyncSSRFNetworkBackend,
    SSRFBlockedError,
)


class _FakeAsyncStream(httpcore.AsyncNetworkStream):
    async def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        return b""

    async def write(self, buffer: bytes, timeout: float | None = None) -> None:
        return None

    async def aclose(self) -> None:
        return None

    async def start_tls(
        self,
        ssl_context: Any,
        server_hostname: str | None = None,
        timeout: float | None = None,
    ) -> httpcore.AsyncNetworkStream:
        return self

    def get_extra_info(self, info: str) -> Any:
        return None


class _FakeAsyncBackend(httpcore.AsyncNetworkBackend):
    def __init__(self) -> None:
        self.sleeps: list[float] = []
        self.connected_hosts: list[str] = []

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        self.connected_hosts.append(host)
        return _FakeAsyncStream()

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        raise AssertionError("unix socket must not be called")

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)


class _FakeSyncStream(httpcore.NetworkStream):
    def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        return b""

    def write(self, buffer: bytes, timeout: float | None = None) -> None:
        return None

    def close(self) -> None:
        return None

    def start_tls(
        self,
        ssl_context: Any,
        server_hostname: str | None = None,
        timeout: float | None = None,
    ) -> httpcore.NetworkStream:
        return self

    def get_extra_info(self, info: str) -> Any:
        return None


class _FakeSyncBackend(httpcore.NetworkBackend):
    def __init__(self) -> None:
        self.connected_hosts: list[str] = []

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> httpcore.NetworkStream:
        self.connected_hosts.append(host)
        return _FakeSyncStream()

    def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Any = None,
    ) -> httpcore.NetworkStream:
        raise AssertionError("unix socket must not be called")


def _public_addrinfo(ip: str = "93.184.216.34", port: int = 443) -> list[Any]:
    return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, port))]


async def test_async_dns_transient_gaierror_retries_then_succeeds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = 0
    loop = asyncio.get_running_loop()

    async def _flaky_getaddrinfo(*args: Any, **kwargs: Any) -> list[Any]:
        nonlocal calls
        calls += 1
        if calls < 3:
            raise socket.gaierror(11001, "getaddrinfo failed")
        return _public_addrinfo()

    monkeypatch.setattr(loop, "getaddrinfo", _flaky_getaddrinfo)
    inner = _FakeAsyncBackend()
    backend = PinnedSSRFNetworkBackend(inner=inner)

    stream = await backend.connect_tcp("api.example.com", 443)
    assert isinstance(stream, _FakeAsyncStream)
    assert calls == 3
    assert inner.connected_hosts == ["93.184.216.34"]
    assert len(inner.sleeps) == 2
    assert 0.5 <= inner.sleeps[0] <= 0.6
    assert 1.5 <= inner.sleeps[1] <= 1.8


async def test_async_dns_exhaustion_raises_connect_error_not_gaierror(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = 0
    loop = asyncio.get_running_loop()

    async def _always_fail(*args: Any, **kwargs: Any) -> list[Any]:
        nonlocal calls
        calls += 1
        raise socket.gaierror(11001, "getaddrinfo failed")

    monkeypatch.setattr(loop, "getaddrinfo", _always_fail)
    inner = _FakeAsyncBackend()
    backend = PinnedSSRFNetworkBackend(inner=inner)

    with pytest.raises(httpcore.ConnectError, match="DNS resolution failed"):
        await backend.connect_tcp("api.example.com", 443)
    assert calls == 3
    assert len(inner.sleeps) == 2
    assert inner.connected_hosts == []


async def test_async_dns_does_not_retry_ssrf_block(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = 0
    loop = asyncio.get_running_loop()

    async def _private_dns(*args: Any, **kwargs: Any) -> list[Any]:
        nonlocal calls
        calls += 1
        return _public_addrinfo(ip="169.254.169.254")

    monkeypatch.setattr(loop, "getaddrinfo", _private_dns)
    inner = _FakeAsyncBackend()
    backend = PinnedSSRFNetworkBackend(inner=inner)

    with pytest.raises(SSRFBlockedError):
        await backend.connect_tcp("metadata.example.com", 443)
    assert calls == 1
    assert inner.sleeps == []


def test_sync_dns_retries_then_succeeds_and_maps_exhaustion(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sleeps: list[float] = []
    calls = 0

    def _flaky_sync(*args: Any, **kwargs: Any) -> list[Any]:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise socket.gaierror(11001, "getaddrinfo failed")
        return _public_addrinfo()

    monkeypatch.setattr(socket, "getaddrinfo", _flaky_sync)
    monkeypatch.setattr("minusgateway.security.time.sleep", sleeps.append)
    inner = _FakeSyncBackend()
    backend = PinnedSyncSSRFNetworkBackend(inner=inner)

    stream = backend.connect_tcp("api.example.com", 443)
    assert isinstance(stream, _FakeSyncStream)
    assert calls == 2
    assert len(sleeps) == 1
    assert 0.5 <= sleeps[0] <= 0.6

    calls = 0
    sleeps.clear()

    def _always_fail_sync(*args: Any, **kwargs: Any) -> list[Any]:
        nonlocal calls
        calls += 1
        raise socket.gaierror(11001, "getaddrinfo failed")

    monkeypatch.setattr(socket, "getaddrinfo", _always_fail_sync)
    with pytest.raises(httpcore.ConnectError, match="DNS resolution failed"):
        backend.connect_tcp("api.example.com", 443)
    assert calls == 3
    assert len(sleeps) == 2


async def test_gateway_maps_exhausted_dns_to_http_503_not_500(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    loop = asyncio.get_running_loop()
    dns_calls = 0

    async def _always_gaierror(*args: Any, **kwargs: Any) -> list[Any]:
        nonlocal dns_calls
        dns_calls += 1
        raise socket.gaierror(11001, "getaddrinfo failed")

    # Patch backend sleep to avoid slowing the ASGI integration test.
    async def _no_sleep(self: PinnedSSRFNetworkBackend, seconds: float) -> None:
        return None

    monkeypatch.setattr(loop, "getaddrinfo", _always_gaierror)
    monkeypatch.setattr(PinnedSSRFNetworkBackend, "sleep", _no_sleep)

    cfg = GatewayConfig(
        server=ServerSettings(sqlite_path=str(tmp_path / "gw.db"), max_failover_attempts=1),
        client_keys={"client-key-dns"},
        admin_keys={"admin-key-dns"},
        accounts=[
            AccountSlot(
                id="nvidia-0",
                provider="nvidia",
                base_url="https://integrate.api.nvidia.com/v1",
                api_key="nvapi-dns-test-0001",
                quota_group="nvidia-g0",
            )
        ],
        provider_defaults={"nvidia": ModelQuotaSpec(rpm=100, tpm=250000, rpd=1000)},
        model_limits={},
        langfuse=LangfuseSettings(),
    )
    app = create_app(config=cfg)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://gateway.local",
        ) as client:
            resp = await client.post(
                "/v1/chat/completions",
                headers={"Authorization": "Bearer client-key-dns"},
                json={
                    "model": "nvidia/nemotron-3.5-super-vl-120b-a12b",
                    "messages": [{"role": "user", "content": "hi"}],
                },
            )
            assert resp.status_code == 503
            assert "DNS resolution failed" in resp.text
            assert dns_calls >= 3
