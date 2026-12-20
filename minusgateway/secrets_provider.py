"""Pluggable secret, KMS envelope key, and DEK cache primitives without mandatory cloud SDKs."""

from __future__ import annotations

import inspect
import math
import os
import threading
import time
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable
from urllib.parse import quote, unquote

import httpx

from minusgateway.security import build_hardened_async_client, scrub_secrets, validate_provider_url

_DEFAULT_VAULT_FIELD = "value"
_MAX_DECODE_PASSES = 5
_MAX_ERROR_TEXT_CHARS = 512
_REQUIRED_ENCRYPTION_CONTEXT_KEYS = frozenset({"tenant_id", "provider", "key_id"})
DEFAULT_DEK_CACHE_TTL_SECONDS = 120.0
MAX_DEK_CACHE_TTL_SECONDS = 300.0
DEFAULT_DEK_CACHE_MAX_ENTRIES = 256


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
    """HashiCorp Vault KV v2 HTTP secret provider using SSRF-hardened httpx.

    # Note: HashiCorp Vault KV v2 stores static secrets and does NOT issue renewable
    # secret leases. Only machine auth tokens (AppRole or Kubernetes auth) have renewable
    # TTLs/leases; supply token_provider to rotate/renew auth tokens before requests.
    """

    def __init__(
        self,
        vault_addr: str,
        *,
        token: str = "",
        mount: str = "secret",
        namespace: str | None = None,
        token_provider: Callable[[], str | Awaitable[str]] | None = None,
        allow_local: bool = False,
        allowed_cidrs: tuple[str, ...] = (),
        transport: httpx.AsyncBaseTransport | None = None,
        timeout_seconds: float = 5.0,
    ) -> None:
        if token_provider is not None and not callable(token_provider):
            raise TypeError("token_provider must be callable.")
        if token_provider is None:
            if not isinstance(token, str) or not token.strip() or _has_control_chars(token):
                raise ValueError("Vault token must be a non-empty string without control characters.")
        elif token and (not isinstance(token, str) or _has_control_chars(token)):
            raise ValueError("Vault token must be a string without control characters.")

        clean_namespace: str | None = None
        if namespace is not None:
            clean_namespace = _validate_secret_key(namespace, label="Vault namespace")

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
        self._token_provider = token_provider
        self._namespace = clean_namespace
        self._mount = encoded_mount
        self._client = build_hardened_async_client(
            timeout=httpx.Timeout(float(timeout_seconds)),
            allow_local=allow_local,
            allowed_cidrs=allowed_cidrs,
            transport=transport,
        )

    async def _resolve_token(self) -> str:
        if self._token_provider is None:
            return self._token
        raw_token = self._token_provider()
        if inspect.isawaitable(raw_token):
            raw_token = await raw_token
        if not isinstance(raw_token, str) or not raw_token.strip() or _has_control_chars(raw_token):
            raise ValueError("Vault token_provider returned an invalid token.")
        return raw_token

    def _scrub_error_text(self, text: str, *, active_token: str = "") -> str:
        snippet = text[:_MAX_ERROR_TEXT_CHARS]
        known = tuple(tok for tok in (self._token, active_token) if tok)
        cleaned = scrub_secrets(snippet, known_secrets=known)
        # scrub_secrets only redacts known_secrets with length >= 8; enforce short token removal here.
        for tok in known:
            if tok in cleaned:
                cleaned = cleaned.replace(tok, "[REDACTED:VAULT_TOKEN]")
        return cleaned

    async def _request_kv_v2(
        self,
        key: str,
        *,
        version: int | None = None,
    ) -> tuple[str | None, dict[str, Any]]:
        if version is not None:
            if isinstance(version, bool) or not isinstance(version, int) or version < 1:
                raise ValueError("Vault secret version must be a positive integer.")

        display_path, encoded_path, field = _parse_vault_key(key)
        url = f"{self._vault_addr}/v1/{self._mount}/data/{encoded_path}"
        if version is not None:
            url = f"{url}?version={version}"

        active_token = await self._resolve_token()
        headers = {
            "X-Vault-Token": active_token,
            "Accept": "application/json",
        }
        if self._namespace is not None:
            headers["X-Vault-Namespace"] = self._namespace

        try:
            response = await self._client.get(url, headers=headers)
        except httpx.HTTPError as exc:
            safe_detail = self._scrub_error_text(str(exc), active_token=active_token)
            raise RuntimeError(
                f"Vault request failed for path {display_path!r}: {safe_detail}"
            ) from None

        if response.status_code == 404:
            return None, {}
        if response.status_code != 200:
            safe_body = self._scrub_error_text(response.text, active_token=active_token)
            raise RuntimeError(
                f"Vault returned HTTP {response.status_code} for path {display_path!r}: {safe_body}"
            )

        try:
            payload = response.json()
        except ValueError:
            safe_body = self._scrub_error_text(response.text, active_token=active_token)
            raise RuntimeError(
                f"Vault returned invalid JSON for path {display_path!r}: {safe_body}"
            ) from None

        if not isinstance(payload, Mapping):
            raise RuntimeError(f"Vault returned unexpected payload type for path {display_path!r}.")
        outer_data = payload.get("data")
        if outer_data is None:
            return None, {}
        if not isinstance(outer_data, Mapping):
            raise RuntimeError(f"Vault KV v2 response missing data object for path {display_path!r}.")

        metadata: dict[str, Any] = {}
        raw_metadata = outer_data.get("metadata")
        if isinstance(raw_metadata, Mapping):
            for meta_key in ("version", "deletion_time", "destroyed"):
                if meta_key in raw_metadata:
                    metadata[meta_key] = raw_metadata[meta_key]

        inner_data = outer_data.get("data")
        if inner_data is None:
            return None, metadata
        if not isinstance(inner_data, Mapping):
            raise RuntimeError(f"Vault KV v2 response missing data.data object for path {display_path!r}.")

        value = inner_data.get(field)
        if value is None:
            return None, metadata
        if not isinstance(value, str):
            raise RuntimeError(
                f"Vault secret field {field!r} at path {display_path!r} must be a string."
            )
        return value, metadata

    async def get_secret(self, key: str, *, version: int | None = None) -> str | None:
        value, _ = await self._request_kv_v2(key, version=version)
        return value

    async def get_secret_with_metadata(
        self,
        key: str,
        *,
        version: int | None = None,
    ) -> tuple[str | None, dict[str, Any]]:
        """Fetch a KV v2 secret value alongside version, deletion_time, and destroyed metadata."""
        return await self._request_kv_v2(key, version=version)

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


def _validate_encryption_context(
    encryption_context: Mapping[str, str],
    *,
    expected_key_id: str,
) -> dict[str, str]:
    if not isinstance(encryption_context, Mapping):
        raise ValueError("encryption_context must be a mapping of non-empty strings.")
    missing = sorted(k for k in _REQUIRED_ENCRYPTION_CONTEXT_KEYS if k not in encryption_context)
    if missing:
        raise ValueError(
            f"encryption_context missing required canonical key(s): {', '.join(missing)}."
        )
    canonical: dict[str, str] = {}
    for ctx_key in sorted(encryption_context.keys()):
        clean_key = _validate_secret_key(ctx_key, label="EncryptionContext key")
        clean_val = _validate_secret_key(encryption_context[ctx_key], label=f"EncryptionContext[{clean_key!r}]")
        canonical[clean_key] = clean_val
    if canonical["key_id"] != expected_key_id:
        raise ValueError(
            f"EncryptionContext key_id {canonical['key_id']!r} does not match requested key_id {expected_key_id!r}."
        )
    return canonical


@runtime_checkable
class EnvelopeKeyProvider(Protocol):
    """Protocol for KMS envelope data-key generation and decryption."""

    async def generate_data_key(
        self,
        key_id: str,
        encryption_context: Mapping[str, str],
    ) -> tuple[bytearray, bytes]:
        """Generate a plaintext DEK bytearray and its KMS-wrapped ciphertext bytes."""
        ...

    async def decrypt_data_key(
        self,
        wrapped_dek: bytes,
        key_id: str,
        encryption_context: Mapping[str, str],
    ) -> bytearray:
        """Decrypt a wrapped DEK under key_id and encryption_context into a mutable bytearray."""
        ...


class KmsEnvelopeKeyProvider:
    """Dependency-free KMS envelope key seam backed by injected sync or async callables.

    # Rationale: Enforces canonical EncryptionContext={'tenant_id', 'provider', 'key_id'}
    # with non-empty values and exact key_id binding on every call to block confused-deputy
    # cross-tenant DEK swaps without importing cloud SDKs.
    """

    def __init__(
        self,
        *,
        generate_key: Callable[
            [str, dict[str, str]],
            tuple[bytes | bytearray, bytes] | Awaitable[tuple[bytes | bytearray, bytes]],
        ],
        decrypt_key: Callable[
            [bytes, str, dict[str, str]],
            bytes | bytearray | Awaitable[bytes | bytearray],
        ],
    ) -> None:
        if not callable(generate_key):
            raise TypeError("generate_key must be callable.")
        if not callable(decrypt_key):
            raise TypeError("decrypt_key must be callable.")
        self._generate_key = generate_key
        self._decrypt_key = decrypt_key

    async def generate_data_key(
        self,
        key_id: str,
        encryption_context: Mapping[str, str],
    ) -> tuple[bytearray, bytes]:
        clean_key_id = _validate_secret_key(key_id, label="KMS key_id")
        canonical_ctx = _validate_encryption_context(
            encryption_context,
            expected_key_id=clean_key_id,
        )
        result = self._generate_key(clean_key_id, dict(canonical_ctx))
        if inspect.isawaitable(result):
            result = await result
        if not isinstance(result, tuple) or len(result) != 2:
            raise TypeError("KMS generate_key must return a (plaintext_dek, wrapped_dek) tuple.")
        plaintext_dek, wrapped_dek = result
        if not isinstance(plaintext_dek, (bytes, bytearray)) or not plaintext_dek:
            raise TypeError("KMS generate_key plaintext_dek must be non-empty bytes or bytearray.")
        if not isinstance(wrapped_dek, (bytes, bytearray)) or not wrapped_dek:
            raise TypeError("KMS generate_key wrapped_dek must be non-empty bytes or bytearray.")
        return bytearray(plaintext_dek), bytes(wrapped_dek)

    async def decrypt_data_key(
        self,
        wrapped_dek: bytes,
        key_id: str,
        encryption_context: Mapping[str, str],
    ) -> bytearray:
        if not isinstance(wrapped_dek, (bytes, bytearray)) or not wrapped_dek:
            raise ValueError("wrapped_dek must be non-empty bytes.")
        clean_key_id = _validate_secret_key(key_id, label="KMS key_id")
        canonical_ctx = _validate_encryption_context(
            encryption_context,
            expected_key_id=clean_key_id,
        )
        result = self._decrypt_key(bytes(wrapped_dek), clean_key_id, dict(canonical_ctx))
        if inspect.isawaitable(result):
            result = await result
        if not isinstance(result, (bytes, bytearray)) or not result:
            raise TypeError("KMS decrypt_key must return non-empty bytes or bytearray.")
        return bytearray(result)


def _zeroize_bytearray(buf: bytearray) -> None:
    for idx in range(len(buf)):
        buf[idx] = 0


@dataclass(slots=True)
class _DekCacheEntry:
    dek: bytearray
    expires_at: float


class InMemoryDekCache:
    """Thread-safe bounded LRU + short-TTL cache storing mutable DEK bytearrays.

    Stores keys in mutable bytearray buffers and zeroes every byte in place upon
    expiry, LRU eviction, shred_tenant(), or clear().

    # Workaround: CPython strings and bytes are immutable and cannot be deterministically
    # wiped from process heap memory once materialized (for example in HTTP headers or
    # decoded API keys). Keep DEKs in mutable bytearray buffers, run with RLIMIT_CORE=0
    # to disable core dumps, and avoid unencrypted swap in production deployments.
    """

    def __init__(
        self,
        *,
        max_entries: int = DEFAULT_DEK_CACHE_MAX_ENTRIES,
        ttl_seconds: float = DEFAULT_DEK_CACHE_TTL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries < 0:
            raise ValueError("max_entries must be a non-negative integer.")
        if (
            isinstance(ttl_seconds, bool)
            or not isinstance(ttl_seconds, (int, float))
            or not math.isfinite(ttl_seconds)
            or ttl_seconds <= 0.0
            or ttl_seconds > MAX_DEK_CACHE_TTL_SECONDS
        ):
            raise ValueError(
                f"ttl_seconds must be a finite number in (0.0, {MAX_DEK_CACHE_TTL_SECONDS}]."
            )

        self._max_entries = max_entries
        self._ttl_seconds = float(ttl_seconds)
        self._clock = clock
        self._lock = threading.Lock()
        self._entries: OrderedDict[tuple[str, str, str], _DekCacheEntry] = OrderedDict()

    def _validate_scope(self, tenant_id: str, provider: str, key_id: str) -> tuple[str, str, str]:
        return (
            _validate_secret_key(tenant_id, label="DEK tenant_id"),
            _validate_secret_key(provider, label="DEK provider"),
            _validate_secret_key(key_id, label="DEK key_id"),
        )

    def _evict_entry_locked(self, cache_key: tuple[str, str, str]) -> None:
        entry = self._entries.pop(cache_key, None)
        if entry is not None:
            _zeroize_bytearray(entry.dek)

    def _purge_expired_locked(self, now: float) -> int:
        expired_keys = [
            cache_key for cache_key, entry in self._entries.items() if now >= entry.expires_at
        ]
        for cache_key in expired_keys:
            self._evict_entry_locked(cache_key)
        return len(expired_keys)

    def put(self, tenant_id: str, provider: str, key_id: str, dek: bytearray) -> None:
        """Store a mutable bytearray copy of dek under (tenant_id, provider, key_id)."""
        if not isinstance(dek, bytearray) or not dek:
            raise TypeError("dek must be a non-empty mutable bytearray.")
        cache_key = self._validate_scope(tenant_id, provider, key_id)
        if self._max_entries == 0:
            return
        with self._lock:
            now = self._clock()
            self._purge_expired_locked(now)
            if cache_key in self._entries:
                self._evict_entry_locked(cache_key)
            while len(self._entries) >= self._max_entries:
                oldest_key = next(iter(self._entries))
                self._evict_entry_locked(oldest_key)
            self._entries[cache_key] = _DekCacheEntry(
                dek=bytearray(dek),
                expires_at=now + self._ttl_seconds,
            )

    def get(self, tenant_id: str, provider: str, key_id: str) -> bytearray | None:
        """Return a mutable bytearray copy of the cached DEK, or None if missing/expired."""
        cache_key = self._validate_scope(tenant_id, provider, key_id)
        with self._lock:
            now = self._clock()
            entry = self._entries.get(cache_key)
            if entry is None:
                return None
            if now >= entry.expires_at:
                self._evict_entry_locked(cache_key)
                return None
            self._entries.move_to_end(cache_key)
            return bytearray(entry.dek)

    def shred_tenant(self, tenant_id: str) -> int:
        """Zeroize and evict all cached DEKs belonging to tenant_id."""
        clean_tenant = _validate_secret_key(tenant_id, label="DEK tenant_id")
        with self._lock:
            tenant_keys = [key for key in self._entries if key[0] == clean_tenant]
            for cache_key in tenant_keys:
                self._evict_entry_locked(cache_key)
            return len(tenant_keys)

    def clear(self) -> int:
        """Zeroize and evict all cached DEKs."""
        with self._lock:
            count = len(self._entries)
            for entry in self._entries.values():
                _zeroize_bytearray(entry.dek)
            self._entries.clear()
            return count

    def size(self) -> int:
        """Purge expired entries and return the live DEK count."""
        with self._lock:
            self._purge_expired_locked(self._clock())
            return len(self._entries)
