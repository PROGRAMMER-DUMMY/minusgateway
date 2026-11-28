"""Live upstream model catalog discovery and resolution across all configured providers."""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Iterable
from typing import Any

import httpx

from minusgateway.models import AccountSlot, CatalogModel, ProviderSpec
from minusgateway.providers.registry import ProviderRegistry

logger = logging.getLogger("minusgateway.catalog")

FAILURE_BACKOFF_SECONDS = 5.0


class ModelCatalog:
    """Caches and exposes the full live /models catalog per provider with stale-while-revalidate."""

    def __init__(
        self,
        ttl_seconds: float = 300.0,
        fetch_timeout_seconds: float = 6.0,
        *,
        registry: ProviderRegistry | None = None,
    ) -> None:
        self._ttl_seconds = max(0.0, float(ttl_seconds))
        self._fetch_timeout_seconds = max(0.01, float(fetch_timeout_seconds))
        self._registry = registry or ProviderRegistry.builtin()
        self._lock = asyncio.Lock()
        self._provider_models: dict[str, list[CatalogModel]] = {}
        self._models: dict[str, CatalogModel] = {}
        self._last_refresh_ts: float = 0.0
        self._last_attempt_ts: float = 0.0
        self._last_attempt_failed: bool = False
        self._refresh_task: asyncio.Task[None] | None = None

    @property
    def is_stale(self) -> bool:
        """Return True when cached models are empty or past configured TTL."""
        if not self._models:
            return True
        return (time.monotonic() - self._last_refresh_ts) >= self._ttl_seconds

    def _in_failure_backoff(self) -> bool:
        if not self._last_attempt_failed or self._last_attempt_ts <= 0.0:
            return False
        return (time.monotonic() - self._last_attempt_ts) < FAILURE_BACKOFF_SECONDS

    def _spec_for_provider(
        self,
        provider: str,
        protocol: str,
        providers: dict[str, ProviderSpec] | None = None,
    ) -> ProviderSpec:
        if providers:
            spec = providers.get(provider.lower()) or providers.get(provider)
            if spec is not None:
                return spec
        reg_spec = self._registry.get_spec(provider)
        if reg_spec is not None:
            return reg_spec
        return ProviderSpec(slug=provider, protocol=protocol)

    def _normalize_for_provider(
        self,
        provider: str,
        model: str,
        providers: dict[str, ProviderSpec] | None = None,
    ) -> str:
        if providers:
            spec = providers.get(provider.lower()) or providers.get(provider)
            if spec is not None:
                adapter = self._registry.get_adapter(spec.protocol)
                return adapter.normalize_model_id(model, spec)
        return self._registry.normalize_model(provider, model)

    def _infer_provider(
        self,
        model: str,
        available_providers: set[str],
        providers: dict[str, ProviderSpec] | None = None,
    ) -> str | None:
        if providers:
            try:
                override_reg = ProviderRegistry(specs=providers)
                return override_reg.infer_provider(model, available_providers)
            except ValueError:
                pass
        return self._registry.infer_provider(model, available_providers)

    async def ensure_fresh(
        self,
        accounts: list[AccountSlot],
        http_client: httpx.AsyncClient,
        *,
        force: bool = False,
    ) -> dict[str, CatalogModel]:
        """Return cached catalog, refreshing in background on expiry or foreground when empty/forced."""
        if not force:
            if not self.is_stale:
                return self._models
            if self._models:
                if not self._in_failure_backoff():
                    self._schedule_background_refresh(accounts, http_client)
                return self._models
            if self._in_failure_backoff():
                return self._models

        async with self._lock:
            if not force:
                if not self.is_stale:
                    return self._models
                if self._models:
                    if not self._in_failure_backoff():
                        self._schedule_background_refresh(accounts, http_client)
                    return self._models
                if self._in_failure_backoff():
                    return self._models
            await self._refresh_locked(accounts, http_client)
            return self._models

    def _schedule_background_refresh(
        self,
        accounts: list[AccountSlot],
        http_client: httpx.AsyncClient,
    ) -> None:
        if self._refresh_task is not None and not self._refresh_task.done():
            return
        accounts_snapshot = list(accounts)

        async def _bg() -> None:
            try:
                async with self._lock:
                    if not self.is_stale:
                        return
                    if self._in_failure_backoff():
                        return
                    await self._refresh_locked(accounts_snapshot, http_client)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.debug("Background catalog refresh failed: %s", exc)

        task = asyncio.create_task(_bg(), name="catalog-background-refresh")
        self._refresh_task = task
        task.add_done_callback(self._clear_refresh_task)

    def _clear_refresh_task(self, task: asyncio.Task[None]) -> None:
        if self._refresh_task is task:
            self._refresh_task = None
        if not task.cancelled():
            exc = task.exception()
            if exc is not None:
                logger.debug("Catalog background task finished with error: %s", exc)

    async def aclose(self) -> None:
        """Cancel and await any pending background catalog refresh task."""
        task = self._refresh_task
        if task is not None and not task.done():
            task.cancel()
            try:
                await task
            except (asyncio.CancelledError, Exception):
                pass
        self._refresh_task = None

    async def _fetch_provider_models(
        self,
        provider: str,
        slots: list[AccountSlot],
        http_client: httpx.AsyncClient,
    ) -> list[CatalogModel] | None:
        for slot in slots:
            spec = self._spec_for_provider(provider, slot.protocol)
            adapter = self._registry.get_adapter(slot.protocol)
            upstream_req = adapter.build_models_request(slot, spec)
            try:
                resp = await http_client.request(
                    upstream_req.method,
                    upstream_req.url,
                    headers=upstream_req.headers,
                )
                if resp.status_code != 200:
                    continue
                payload = resp.json()
                if not isinstance(payload, dict):
                    continue
                if isinstance(payload.get("data"), list):
                    return adapter.parse_models_response(payload, spec)
                parsed = adapter.parse_models_response(payload, spec)
                if parsed or isinstance(payload.get("result"), list):
                    return parsed
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.debug("Catalog fetch failed for %s (%s): %s", slot.id, upstream_req.url, exc)
        return None

    def _rebuild_merged_models(self) -> dict[str, CatalogModel]:
        merged: dict[str, CatalogModel] = {}
        for entries in self._provider_models.values():
            for entry in entries:
                existing = merged.get(entry.id)
                if existing is None:
                    merged[entry.id] = CatalogModel(
                        id=entry.id,
                        providers=list(entry.providers),
                        owned_by=entry.owned_by,
                        created=entry.created,
                        metadata=dict(entry.metadata),
                    )
                else:
                    for prov in entry.providers:
                        if prov not in existing.providers:
                            existing.providers.append(prov)
        return merged

    async def _refresh_locked(
        self,
        accounts: list[AccountSlot],
        http_client: httpx.AsyncClient,
    ) -> None:
        by_provider: dict[str, list[AccountSlot]] = {}
        for acc in accounts:
            if acc.enabled:
                by_provider.setdefault(acc.provider, []).append(acc)

        if not by_provider:
            return

        providers = list(by_provider.keys())
        coros = [
            asyncio.wait_for(
                self._fetch_provider_models(provider, by_provider[provider], http_client),
                timeout=self._fetch_timeout_seconds,
            )
            for provider in providers
        ]
        results = await asyncio.gather(*coros, return_exceptions=True)

        active_providers = set(providers)
        for stale_provider in list(self._provider_models.keys()):
            if stale_provider not in active_providers:
                self._provider_models.pop(stale_provider, None)

        any_success = False
        for provider, result in zip(providers, results):
            if isinstance(result, list):
                self._provider_models[provider] = result
                any_success = True
            elif isinstance(result, Exception):
                logger.debug("Catalog refresh skipped failed/timed-out provider %s: %s", provider, result)

        now_mono = time.monotonic()
        self._last_attempt_ts = now_mono
        if any_success:
            self._models = self._rebuild_merged_models()
            self._last_refresh_ts = now_mono
            self._last_attempt_failed = False
        else:
            self._last_attempt_failed = True
            if self._provider_models:
                self._models = self._rebuild_merged_models()

    def _serialize_model(self, entry: CatalogModel, active_providers: list[str]) -> dict[str, Any]:
        return {
            "id": entry.id,
            "object": "model",
            "created": entry.created,
            "owned_by": entry.owned_by,
            "providers": active_providers,
            **entry.metadata,
        }

    def resolve(
        self,
        requested_model: str,
        accounts: list[AccountSlot],
        providers: dict[str, ProviderSpec] | None = None,
    ) -> list[tuple[str, str]]:
        """Resolve a user-chosen model ID into [(provider, canonical_model_id), ...]."""
        available_providers = {acc.provider for acc in accounts if acc.enabled}
        if not available_providers:
            return []

        if ":" in requested_model:
            prefix, rest = requested_model.split(":", 1)
            plower = prefix.lower()
            if plower in available_providers and rest:
                return [(plower, self._normalize_for_provider(plower, rest, providers))]

        if requested_model in self._models:
            entry = self._models[requested_model]
            matches = [(p, requested_model) for p in entry.providers if p in available_providers]
            if matches:
                return matches

        if not requested_model.startswith("models/"):
            prefixed = f"models/{requested_model}"
            if prefixed in self._models:
                entry = self._models[prefixed]
                matches = [(p, prefixed) for p in entry.providers if p in available_providers]
                if matches:
                    return matches

        specs_source = providers if providers is not None else self._registry.specs_dict()
        for prov in available_providers:
            spec = specs_source.get(prov)
            if spec and spec.required_prefix and not requested_model.startswith(spec.required_prefix):
                candidate_id = f"{spec.required_prefix}{requested_model}"
                entry = self._models.get(candidate_id)
                if entry is not None and prov in entry.providers:
                    return [(prov, candidate_id)]

        inferred = self._infer_provider(requested_model, available_providers, providers)
        if not inferred:
            return []
        return [(inferred, self._normalize_for_provider(inferred, requested_model, providers))]

    def get_model(self, model_id: str, accounts: list[AccountSlot]) -> dict[str, Any] | None:
        """Lookup a single model by exact id or models/{id} shorthand for GET /v1/models/{model_id:path}."""
        clean_id = model_id.strip()
        if not clean_id:
            return None

        available_providers = {acc.provider for acc in accounts if acc.enabled}
        if not available_providers:
            return None

        candidates = [clean_id]
        if not clean_id.startswith("models/"):
            candidates.append(f"models/{clean_id}")

        for candidate in candidates:
            entry = self._models.get(candidate)
            if entry is None:
                continue
            active = [p for p in entry.providers if p in available_providers]
            if active:
                return self._serialize_model(entry, active)
        return None

    def list_openai_payload(
        self,
        accounts: list[AccountSlot],
        fallback_models: Iterable[str],
        allowed_models: Iterable[str] | None = None,
    ) -> dict[str, Any]:
        """Serialize exposed model catalog in OpenAI /v1/models format with optional ACL filter."""
        available = {acc.provider for acc in accounts if acc.enabled}
        allowed_set = set(allowed_models) if allowed_models is not None else None
        data: list[dict[str, Any]] = []

        if self._models:
            for entry in self._models.values():
                if allowed_set is not None and entry.id not in allowed_set:
                    continue
                active_providers = [p for p in entry.providers if p in available]
                if not active_providers:
                    continue
                data.append(self._serialize_model(entry, active_providers))
        else:
            for model_id in fallback_models:
                if allowed_set is not None and model_id not in allowed_set:
                    continue
                provider = self._infer_provider(model_id, available) or "unknown"
                data.append(
                    {
                        "id": model_id,
                        "object": "model",
                        "created": 1700000000,
                        "owned_by": provider,
                    }
                )
        return {"object": "list", "data": data}

    def tracked_pairs(
        self,
        fallback_models: dict[str, Any] | Iterable[str],
        accounts: list[AccountSlot],
        providers: dict[str, ProviderSpec] | None = None,
    ) -> list[tuple[str, str]]:
        """Return deduplicated (provider, model_id) pairs for quota snapshot reporting."""
        available = {acc.provider for acc in accounts if acc.enabled}
        pairs: list[tuple[str, str]] = []
        seen: set[tuple[str, str]] = set()

        for entry in self._models.values():
            for prov in entry.providers:
                if prov not in available:
                    continue
                pair = (prov, entry.id)
                if pair not in seen:
                    seen.add(pair)
                    pairs.append(pair)

        for model_id in fallback_models:
            provider = self._infer_provider(model_id, available, providers)
            if provider and (provider, model_id) not in seen:
                seen.add((provider, model_id))
                pairs.append((provider, model_id))
        return pairs
