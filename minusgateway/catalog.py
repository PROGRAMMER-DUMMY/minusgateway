"""Live upstream model catalog discovery and resolution across all configured providers."""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Iterable
from typing import Any

import httpx

from minusgateway.models import AccountSlot, CatalogModel, GatewayConfig, ProviderSpec
from minusgateway.providers.registry import ProviderRegistry, resolve_provider_alias

logger = logging.getLogger("minusgateway.catalog")

FAILURE_BACKOFF_SECONDS = 5.0


def filter_targets_for_acl(
    targets: list[tuple[str, str]],
    *,
    allowed_models: Iterable[str] | None = None,
    allowed_providers: Iterable[str] | None = None,
    registry: ProviderRegistry | None = None,
    known_specs: Iterable[str] = (),
) -> tuple[list[tuple[str, str]], str | None]:
    """Filter candidate (provider, canonical_model) pairs against optional token ACLs.

    Returns `(matching_targets, denial_reason)` where `denial_reason` is
    `'provider_not_allowed'` or `'model_not_allowed'` when blocked, else `None`.
    """
    active_registry = registry or ProviderRegistry.builtin()
    known = set(known_specs) | set(active_registry.specs_dict().keys())

    filtered = list(targets)
    if allowed_providers is not None:
        allowed_prov_set = {
            resolve_provider_alias(str(item), known)
            for item in allowed_providers
            if str(item).strip()
        }
        filtered = [pair for pair in filtered if pair[0].lower() in allowed_prov_set]
        if not filtered:
            return [], "provider_not_allowed"

    if allowed_models is not None:
        allowed_raw = [str(item).strip() for item in allowed_models if str(item).strip()]
        model_matched: list[tuple[str, str]] = []
        for prov, canonical_model in filtered:
            canonical_norm = active_registry.normalize_model(prov, canonical_model)
            canonical_bare = canonical_model.removeprefix("models/")
            matched = False
            for rule in allowed_raw:
                if ":" in rule:
                    rule_prov, rule_rest = rule.split(":", 1)
                    resolved_rule_prov = resolve_provider_alias(rule_prov, known)
                    if resolved_rule_prov == prov.lower() and rule_rest.strip():
                        rule_norm = active_registry.normalize_model(prov, rule_rest.strip())
                        if rule_norm == canonical_norm or rule_rest.strip() == canonical_model:
                            matched = True
                            break
                    continue
                rule_norm = active_registry.normalize_model(prov, rule)
                if (
                    rule == canonical_model
                    or rule == canonical_bare
                    or rule_norm == canonical_norm
                    or rule.removeprefix("models/") == canonical_bare
                ):
                    matched = True
                    break
            if matched:
                model_matched.append((prov, canonical_model))
        if not model_matched:
            return [], "model_not_allowed"
        filtered = model_matched

    return filtered, None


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

    def _serialize_model(
        self,
        entry: CatalogModel,
        active_providers: list[str],
        *,
        config: GatewayConfig | None = None,
    ) -> dict[str, Any]:
        result = {
            "id": entry.id,
            "object": "model",
            "created": entry.created,
            "owned_by": entry.owned_by,
            "providers": active_providers,
            **entry.metadata,
        }
        if "context_window" not in result and config is not None:
            provider = active_providers[0] if active_providers else ""
            spec = config.spec_for(provider, entry.id)
            result["context_window"] = spec.context_window
        return result

    def resolve(
        self,
        requested_model: str,
        accounts: list[AccountSlot],
        providers: dict[str, ProviderSpec] | None = None,
        aliases: dict[str, tuple[str, ...]] | None = None,
    ) -> list[tuple[str, str]]:
        """Resolve a user-chosen model ID or virtual alias into [(provider, canonical_model_id), ...]."""
        if aliases and requested_model in aliases:
            expanded: list[tuple[str, str]] = []
            seen_pairs: set[tuple[str, str]] = set()
            for target_model in aliases[requested_model]:
                if target_model == requested_model:
                    continue
                for pair in self.resolve(target_model, accounts, providers=providers, aliases=None):
                    if pair not in seen_pairs:
                        seen_pairs.add(pair)
                        expanded.append(pair)
            return expanded

        available_providers = {acc.provider for acc in accounts if acc.enabled}
        if not available_providers:
            return []

        specs_source = providers if providers is not None else self._registry.specs_dict()
        known_slugs = set(specs_source.keys()) | available_providers

        if ":" in requested_model:
            prefix, rest = requested_model.split(":", 1)
            plower = resolve_provider_alias(prefix, known_slugs)
            if plower in available_providers and rest.strip():
                return [(plower, self._normalize_for_provider(plower, rest.strip(), providers))]
            if plower in specs_source:
                # Explicit known provider prefix without an enabled slot must not
                # silently fall back to another provider.
                return []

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

        for prov in available_providers:
            spec = specs_source.get(prov)
            if spec and spec.required_prefix and not requested_model.startswith(spec.required_prefix):
                candidate_id = f"{spec.required_prefix}{requested_model}"
                candidate_entry = self._models.get(candidate_id)
                if candidate_entry is not None and prov in candidate_entry.providers:
                    return [(prov, candidate_id)]

        inferred = self._infer_provider(requested_model, available_providers, providers)
        if not inferred:
            return []
        return [(inferred, self._normalize_for_provider(inferred, requested_model, providers))]

    def get_model(
        self,
        model_id: str,
        accounts: list[AccountSlot],
        *,
        allowed_models: Iterable[str] | None = None,
        allowed_providers: Iterable[str] | None = None,
        config: GatewayConfig | None = None,
    ) -> dict[str, Any] | None:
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
            if not active:
                continue
            filtered_pairs, _ = filter_targets_for_acl(
                [(p, entry.id) for p in active],
                allowed_models=allowed_models,
                allowed_providers=allowed_providers,
                registry=self._registry,
            )
            allowed_active = [p for p, _ in filtered_pairs]
            if allowed_active:
                return self._serialize_model(entry, allowed_active, config=config)
        return None

    def list_openai_payload(
        self,
        accounts: list[AccountSlot],
        fallback_models: Iterable[str],
        allowed_models: Iterable[str] | None = None,
        allowed_providers: Iterable[str] | None = None,
        config: GatewayConfig | None = None,
    ) -> dict[str, Any]:
        """Serialize exposed model catalog in OpenAI /v1/models format with optional ACL filter."""
        available = {acc.provider for acc in accounts if acc.enabled}
        data: list[dict[str, Any]] = []

        if self._models:
            for entry in self._models.values():
                active_providers = [p for p in entry.providers if p in available]
                if not active_providers:
                    continue
                filtered_pairs, _ = filter_targets_for_acl(
                    [(p, entry.id) for p in active_providers],
                    allowed_models=allowed_models,
                    allowed_providers=allowed_providers,
                    registry=self._registry,
                )
                allowed_active = [p for p, _ in filtered_pairs]
                if not allowed_active:
                    continue
                data.append(self._serialize_model(entry, allowed_active, config=config))
        else:
            for model_id in fallback_models:
                provider = self._infer_provider(model_id, available) or "unknown"
                filtered_pairs, _ = filter_targets_for_acl(
                    [(provider, model_id)],
                    allowed_models=allowed_models,
                    allowed_providers=allowed_providers,
                    registry=self._registry,
                )
                if not filtered_pairs:
                    continue
                fallback_entry: dict[str, Any] = {
                    "id": model_id,
                    "object": "model",
                    "created": 1700000000,
                    "owned_by": provider,
                }
                if config is not None:
                    spec = config.spec_for(provider, model_id)
                    fallback_entry["context_window"] = spec.context_window
                data.append(fallback_entry)
        if config is not None and config.model_aliases:
            existing_ids = {str(item.get("id") or "") for item in data}
            for alias_name, target_chain in config.model_aliases.items():
                if alias_name in existing_ids:
                    continue
                resolved = self.resolve(alias_name, accounts, providers=config.providers, aliases=config.model_aliases)
                if not resolved:
                    continue
                filtered_pairs, _ = filter_targets_for_acl(
                    resolved,
                    allowed_models=allowed_models,
                    allowed_providers=allowed_providers,
                    registry=self._registry,
                )
                if not filtered_pairs:
                    continue
                alias_providers = list(dict.fromkeys(p for p, _ in filtered_pairs))
                data.append(
                    {
                        "id": alias_name,
                        "object": "model",
                        "created": 1700000000,
                        "owned_by": "alias",
                        "providers": alias_providers,
                        "alias_targets": list(target_chain),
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
