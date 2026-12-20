"""Pluggable secret provider protocol and implementations without mandatory cloud SDKs."""

from __future__ import annotations

import inspect
import math
import os
from collections.abc import Awaitable, Callable, Mapping
from typing import Protocol, runtime_checkable
from urllib.parse import quote, unquote

import httpx

from minusgateway.security import build_hardened_async_client, scrub_secrets, validate_provider_url

_DEFAULT_VAULT_FIELD = "value"
_MAX_DECODE_PASSES = 5
_MAX_ERROR_TEXT_CHARS = 512


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _validate_secret_key(key: str, *, label: str = "Secret key") -> str:
    if not isinstance(key, str):
        raise ValueError(f"{label} must be a string.")
    if _has_control_chars(key):
        raise ValueError(f"{label} must not contain control characters.")
    cleaned = key.strip()
    if not cleaned:
        raise ValueError(f"{label} must not be blank.")
    return cleaned


def _decode_for_safety_check(raw: str, *, label: str) -> str:
    decoded = raw
    for _ in range(_MAX_DECODE_PASSES):
        nxt = unquote(decoded)
        if nxt == decoded:
            return decoded
        decoded = nxt
    raise ValueError(f"{label} contains excessive URL encoding.")


def _validate_relative_path(raw_path: str, *, label: str) -> tuple[str, str]:
    if not isinstance(raw_path, str):
        raise ValueError(f"{label} must be a string.")
    if _has_control_chars(raw_path):
        raise ValueError(f"{label} must not contain control characters.")
    if "?" in raw_path or "\\" in raw_path or "#" in raw_path:
        raise ValueError(f"{label} contains forbidden characters.")

    decoded = _decode_for_safety_check(raw_path, label=label)
    if _has_control_chars(decoded) or "?" in decoded or "\\" in decoded or "#" in decoded:
        raise ValueError(f"{label} contains forbidden characters.")
    if any(segment in (".", "..") for segment in decoded.split("/")):
        raise ValueError(f"{label} must not contain path traversal segments.")

    stripped = raw_path.strip().strip("/")
    if not stripped:
        raise ValueError(f"{label} must not be blank.")
    segments = stripped.split("/")
    if any(not segment or segment in (".", "..") for segment in segments):
        raise ValueError(f"{label} must be a valid relative path without empty or traversal segments.")
    encoded = "/".join(quote(segment, safe="-_.~") for segment in segments)
    return stripped, encoded


def _parse_vault_key(key: str) -> tuple[str, str, str]:
    if not isinstance(key, str):
        raise ValueError("Vault secret key must be a string.")
    if _has_control_chars(key):
        raise ValueError("Vault secret key must not contain control characters.")
    if not key.strip():
        raise ValueError("Vault secret key must not be blank.")

    if "#" in key:
        raw_path, raw_field = key.split("#", 1)
        if "#" in raw_field:
            raise ValueError("Vault secret key must contain at most one '#' field separator.")
        field = _validate_secret_key(raw_field, label="Vault secret field")
    else:
        raw_path = key
        field = _DEFAULT_VAULT_FIELD

    display_path, encoded_path = _validate_relative_path(raw_path, label="Vault secret path")
    return display_path, encoded_path, field


@runtime_checkable
class SecretProvider(Protocol):
    """Protocol for async secret lookup backends."""

    provider_name: str

    async def get_secret(self, key: str) -> str | None:
        """Return the secret string for key, or None when absent."""
        ...


class EnvSecretProvider:
    """Secret provider backed by an immutable snapshot of a mapping (default: os.environ)."""

    def __init__(self, environ: Mapping[str, str] | None = None) -> None:
        self.provider_name = "env"
        source = os.environ if environ is None else environ
        self._snapshot: dict[str, str] = {
            str(k): str(v) for k, v in source.items()
        }

    async def get_secret(self, key: str) -> str | None:
        cleaned = _validate_secret_key(key, label="Environment secret key")
        return self._snapshot.get(cleaned)


class VaultHttpSecretProvider:
    """HashiCorp Vault KV v2 HTTP secret provider using SSRF-hardened httpx."""

    def __init__(
        self,
        vault_addr: str,
        *,
        token: str,
        mount: str = "secret",
        allow_local: bool = False,
        allowed_cidrs: tuple[str, ...] = (),
        transport: httpx.AsyncBaseTransport | None = None,
        timeout_seconds: float = 5.0,
    ) -> None:
        if not isinstance(token, str) or not token.strip() or _has_control_chars(token):
            raise ValueError("Vault token must be a non-empty string without control characters.")
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0.0
        ):
            raise ValueError("timeout_seconds must be a finite positive number.")

        validated_addr = validate_provider_url(
            vault_addr,
            allow_local=allow_local,
            allowed_cidrs=allowed_cidrs,
        )
        _, encoded_mount = _validate_relative_path(mount, label="Vault mount")

        self.provider_name = "vault_http"
        self._vault_addr = validated_addr.rstrip("/")
        self._token = token
        self._mount = encoded_mount
        self._client = build_hardened_async_client(
            timeout=httpx.Timeout(float(timeout_seconds)),
            allow_local=allow_local,
            allowed_cidrs=allowed_cidrs,
            transport=transport,
        )

    def _scrub_error_text(self, text: str) -> str:
        snippet = text[:_MAX_ERROR_TEXT_CHARS]
        cleaned = scrub_secrets(snippet, known_secrets=(self._token,))
        # scrub_secrets only redacts known_secrets with length >= 8; enforce short token removal here.
        if self._token and self._token in cleaned:
            cleaned = cleaned.replace(self._token, "[REDACTED:VAULT_TOKEN]")
        return cleaned

    async def get_secret(self, key: str) -> str | None:
        display_path, encoded_path, field = _parse_vault_key(key)
        url = f"{self._vault_addr}/v1/{self._mount}/data/{encoded_path}"
        headers = {
            "X-Vault-Token": self._token,
            "Accept": "application/json",
        }
        try:
            response = await self._client.get(url, headers=headers)
        except httpx.HTTPError as exc:
            safe_detail = self._scrub_error_text(str(exc))
            raise RuntimeError(
                f"Vault request failed for path {display_path!r}: {safe_detail}"
            ) from None

        if response.status_code == 404:
            return None
        if response.status_code != 200:
            safe_body = self._scrub_error_text(response.text)
            raise RuntimeError(
                f"Vault returned HTTP {response.status_code} for path {display_path!r}: {safe_body}"
            )

        try:
            payload = response.json()
        except ValueError:
            safe_body = self._scrub_error_text(response.text)
            raise RuntimeError(
                f"Vault returned invalid JSON for path {display_path!r}: {safe_body}"
            ) from None

        if not isinstance(payload, Mapping):
            raise RuntimeError(f"Vault returned unexpected payload type for path {display_path!r}.")
        outer_data = payload.get("data")
        if outer_data is None:
            return None
        if not isinstance(outer_data, Mapping):
            raise RuntimeError(f"Vault KV v2 response missing data object for path {display_path!r}.")
        inner_data = outer_data.get("data")
        if inner_data is None:
            return None
        if not isinstance(inner_data, Mapping):
            raise RuntimeError(f"Vault KV v2 response missing data.data object for path {display_path!r}.")

        value = inner_data.get(field)
        if value is None:
            return None
        if not isinstance(value, str):
            raise RuntimeError(
                f"Vault secret field {field!r} at path {display_path!r} must be a string."
            )
        return value

    async def aclose(self) -> None:
        """Close the underlying hardened async HTTP client."""
        await self._client.aclose()


class AwsSecretsManagerProvider:
    """AWS Secrets Manager seam backed by an injected sync or async callable (no boto3 import)."""

    def __init__(
        self,
        fetch_secret: Callable[[str], str | None | Awaitable[str | None]],
    ) -> None:
        if not callable(fetch_secret):
            raise TypeError("fetch_secret must be callable.")
        self.provider_name = "aws_secrets_manager"
        self._fetch_secret = fetch_secret

    async def get_secret(self, key: str) -> str | None:
        secret_name = _validate_secret_key(key, label="AWS secret name")
        result = self._fetch_secret(secret_name)
        if inspect.isawaitable(result):
            result = await result
        if result is None:
            return None
        if not isinstance(result, str):
            raise TypeError(
                f"AWS Secrets Manager getter returned {type(result).__name__}, expected str or None."
            )
        return result
