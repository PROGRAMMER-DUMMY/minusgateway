"""Cloudflare Workers AI Tier 1 adapter (/ai/models/search + OpenAI /ai/v1 inference)."""

from __future__ import annotations

from typing import Any

from minusgateway.models import AccountSlot, CatalogModel, ProviderSpec
from minusgateway.providers.adapters.openai_compat import OpenAICompatAdapter
from minusgateway.providers.base import UpstreamRequest


class CloudflareAIAdapter(OpenAICompatAdapter):
    """Adapter supporting Cloudflare Workers AI catalog search and OpenAI-compatible inference."""

    protocol_name: str = "cloudflare-ai"

    def build_models_request(self, slot: AccountSlot, spec: ProviderSpec) -> UpstreamRequest:
        """Construct GET /ai/models/search for Cloudflare REST URLs, falling back to /models."""
        base = slot.base_url.rstrip("/")
        if base.endswith("/ai/v1"):
            url = f"{base[:-3]}/models/search?per_page=100"
        elif base.endswith("/ai"):
            url = f"{base}/models/search?per_page=100"
        else:
            url = f"{base}/models"

        return UpstreamRequest(
            method="GET",
            url=url,
            headers=self.build_headers(slot, spec),
            json_body=None,
        )

    def parse_models_response(self, payload: dict[str, Any], spec: ProviderSpec) -> list[CatalogModel]:
        """Parse Cloudflare /ai/models/search envelopes as well as OpenAI /models payloads."""
        if isinstance(payload.get("data"), list):
            return super().parse_models_response(payload, spec)

        items = payload.get("result")
        if not isinstance(items, list):
            return []

        models: list[CatalogModel] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            model_id = str(item.get("name") or item.get("id") or "").strip()
            if not model_id:
                continue

            metadata: dict[str, Any] = {}
            description = item.get("description")
            if isinstance(description, str) and description.strip():
                metadata["description"] = description.strip()

            task_obj = item.get("task")
            if isinstance(task_obj, dict) and task_obj.get("name"):
                metadata["task"] = str(task_obj["name"])

            properties = item.get("properties")
            if isinstance(properties, list):
                for prop in properties:
                    if not isinstance(prop, dict):
                        continue
                    if prop.get("property_id") == "context_window":
                        try:
                            ctx_val = int(prop.get("value"))
                        except (TypeError, ValueError):
                            ctx_val = 0
                        if ctx_val > 0:
                            metadata["context_window"] = ctx_val
                        break

            models.append(
                CatalogModel(
                    id=model_id,
                    providers=[spec.slug],
                    owned_by=spec.slug,
                    created=1700000000,
                    metadata=metadata,
                )
            )
        return models
