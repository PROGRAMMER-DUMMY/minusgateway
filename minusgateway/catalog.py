"""Live upstream model catalog discovery and resolution across all configured providers."""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any

import httpx

from minusgateway.config import infer_provider_for_model, normalize_model_for_provider
from minusgateway.models import AccountSlot, CatalogModel

logger = logging.getLogger("minusgateway.catalog")


class ModelCatalog:
    """Caches and exposes the full live /models catalog across all configured providers."""

    def __init__(self, ttl_seconds: float = 300.0) -> None:
        self._ttl_seconds = ttl_seconds
        self._lock = asyncio.Lock()
        self._models: dict[str, CatalogModel] = {}
        self._last_refresh_ts: float = 0.0

    @property
    def is_stale(self) -> bool:
        if not self._models:
            return True
        return (time.monotonic() - self._last_refresh_ts) >= self._ttl_seconds

    async def ensure_fresh(
        self,
        accounts: list[AccountSlot],
        http_client: httpx.AsyncClient,
        *,
        force: bool = False,
    ) -> dict[str, CatalogModel]:
        """Refresh the live upstream model catalog when stale or forced."""
        if not force and not self.is_stale:
            return self._models

        async with self._lock:
            if not force and not self.is_stale:
                return self._models
            await self._refresh_locked(accounts, http_client)
            return self._models

    async def _refresh_locked(
        self,
        accounts: list[AccountSlot],
        http_client: httpx.AsyncClient,
    ) -> None:
        by_provider_url: dict[tuple[str, str], list[AccountSlot]] = {}
        for acc in accounts:
            if acc.enabled:
                by_provider_url.setdefault((acc.provider, acc.base_url.rstrip("/")), []).append(acc)

        discovered: dict[str, CatalogModel] = {}

        async def _fetch_provider(provider: str, base_url: str, slots: list[AccountSlot]) -> list[dict[str, Any]]:
            url = f"{base_url}/models"
            for slot in slots:
                try:
                    resp = await http_client.get(
                        url,
                        headers={"Authorization": f"Bearer {slot.api_key}"},
                    )
                    if resp.status_code == 200:
                        data = resp.json().get("data", [])
                        if isinstance(data, list):
                            return data
                except Exception as exc:
                    logger.debug("Catalog fetch failed for %s (%s): %s", slot.id, url, exc)
            return []

        tasks = [
            (provider, _fetch_provider(provider, base_url, slots))
            for (provider, base_url), slots in by_provider_url.items()
        ]
        results = await asyncio.gather(*(coro for _, coro in tasks), return_exceptions=True)

        for (provider, _), items in zip(tasks, results):
            if isinstance(items, BaseException):
                continue
            for item in items:
                if not isinstance(item, dict):
                    continue
                model_id = str(item.get("id") or "").strip()
                if not model_id:
                    continue
                if model_id in discovered:
                    if provider not in discovered[model_id].providers:
                        discovered[model_id].providers.append(provider)
                else:
                    metadata = {
                        k: v
                        for k, v in item.items()
                        if k not in {"id", "object", "created", "owned_by"}
                    }
                    discovered[model_id] = CatalogModel(
                        id=model_id,
                        providers=[provider],
                        owned_by=str(item.get("owned_by") or provider),
                        created=int(item.get("created") or 1700000000),
                        metadata=metadata,
                    )

        if discovered:
            self._models = discovered
            self._last_refresh_ts = time.monotonic()

    def resolve(
        self,
        requested_model: str,
        accounts: list[AccountSlot],
    ) -> list[tuple[str, str]]:
        """Resolve a user-chosen model ID into [(provider, canonical_model_id), ...]."""
        available_providers = {acc.provider for acc in accounts if acc.enabled}
        if not available_providers:
            return []

        if ":" in requested_model:
            prefix, rest = requested_model.split(":", 1)
            plower = prefix.lower()
            if plower in available_providers and rest:
                return [(plower, normalize_model_for_provider(plower, rest))]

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

        inferred = infer_provider_for_model(requested_model, available_providers)
        if not inferred:
            return []
        return [(inferred, normalize_model_for_provider(inferred, requested_model))]

    def list_openai_payload(self, accounts: list[AccountSlot], fallback_models: list[str]) -> dict[str, Any]:
        """Serialize the entire exposed model catalog in OpenAI /v1/models format."""
        data: list[dict[str, Any]] = []
        if self._models:
            for entry in self._models.values():
                item: dict[str, Any] = {
                    "id": entry.id,
                    "object": "model",
                    "created": entry.created,
                    "owned_by": entry.owned_by,
                    "providers": entry.providers,
                    **entry.metadata,
                }
                data.append(item)
        else:
            available = {acc.provider for acc in accounts if acc.enabled}
            for model_id in fallback_models:
                provider = infer_provider_for_model(model_id, available) or "unknown"
                data.append(
                    {
                        "id": model_id,
                        "object": "model",
                        "created": 1700000000,
                        "owned_by": provider,
                    }
                )
        return {"object": "list", "data": data}

    def tracked_pairs(self, fallback_models: dict[str, Any], accounts: list[AccountSlot]) -> list[tuple[str, str]]:
        """Return (provider, model_id) pairs for quota snapshot reporting."""
        pairs: list[tuple[str, str]] = []
        seen: set[tuple[str, str]] = set()
        for entry in self._models.values():
            for p in entry.providers:
                pair = (p, entry.id)
                if pair not in seen:
                    seen.add(pair)
                    pairs.append(pair)
        available = {acc.provider for acc in accounts if acc.enabled}
        for model_id in fallback_models:
            provider = infer_provider_for_model(model_id, available)
            if provider and (provider, model_id) not in seen:
                seen.add((provider, model_id))
                pairs.append((provider, model_id))
        return pairs
