"""OpenAI-compatible upstream adapter implementation."""

from __future__ import annotations

from typing import Any

from minusgateway.models import AccountSlot, CatalogModel, ProviderSpec
from minusgateway.providers.base import UpstreamRequest

_SSRF_OVERRIDE_PAYLOAD_KEYS = frozenset(
    {"api_base", "base_url", "proxy", "http_proxy", "https_proxy"}
)


def _sanitize_payload(payload: dict[str, Any], spec: ProviderSpec) -> dict[str, Any]:
    """Copy payload while stripping SSRF override keys and unsupported provider params."""
    out: dict[str, Any] = {}
    for key, value in payload.items():
        if isinstance(key, str) and key.lower() in _SSRF_OVERRIDE_PAYLOAD_KEYS:
            continue
        out[key] = value
    for param in spec.drop_params:
        out.pop(param, None)
    return out


def _safe_created_ts(raw_created: Any) -> int:
    """Coerce model created timestamp safely to an integer."""
    if raw_created is None:
        return 1700000000
    try:
        return int(raw_created)
    except (TypeError, ValueError):
        return 1700000000


class OpenAICompatAdapter:
    """ProviderAdapter implementation for OpenAI-compatible HTTP APIs."""

    protocol_name: str = "openai-compat"

    def build_headers(self, slot: AccountSlot, spec: ProviderSpec) -> dict[str, str]:
        """Build outbound auth, static, slot, and loop-detection headers."""
        headers: dict[str, str] = {}
        headers.update(spec.static_headers)
        headers.update(slot.headers)

        auth_type = spec.auth_type.strip().lower()
        if auth_type == "bearer":
            if slot.api_key:
                headers["Authorization"] = f"Bearer {slot.api_key}"
        elif auth_type == "x-api-key":
            if slot.api_key:
                headers["x-api-key"] = slot.api_key
        elif auth_type == "api-key":
            if slot.api_key:
                headers["api-key"] = slot.api_key
        elif auth_type == "none":
            pass
        else:
            raise ValueError(f"Unsupported auth_type '{spec.auth_type}' for provider '{spec.slug}'")

        headers["X-MinusGateway-Hop"] = "1"
        return headers

    def normalize_model_id(self, model: str, spec: ProviderSpec) -> str:
        """Strip optional 'provider:' prefix and enforce spec.required_prefix."""
        normalized = model.strip()
        if ":" in normalized:
            prefix, rest = normalized.split(":", 1)
            if prefix.lower() == spec.slug.lower() and rest:
                normalized = rest

        if spec.strip_provider_prefix:
            slash_prefix = f"{spec.slug.lower()}/"
            if normalized.lower().startswith(slash_prefix):
                stripped = normalized[len(slash_prefix) :]
                if stripped:
                    normalized = stripped

        if spec.required_prefix and not normalized.startswith(spec.required_prefix):
            return f"{spec.required_prefix}{normalized}"
        return normalized

    def build_models_request(self, slot: AccountSlot, spec: ProviderSpec) -> UpstreamRequest:
        """Construct GET /models request for catalog discovery."""
        url = f"{slot.base_url.rstrip('/')}/models"
        return UpstreamRequest(
            method="GET",
            url=url,
            headers=self.build_headers(slot, spec),
            json_body=None,
        )

    def parse_models_response(self, payload: dict[str, Any], spec: ProviderSpec) -> list[CatalogModel]:
        """Parse OpenAI-format /models JSON payload into CatalogModel objects."""
        items = payload.get("data")
        if not isinstance(items, list):
            return []

        models: list[CatalogModel] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            model_id = str(item.get("id") or "").strip()
            if not model_id:
                continue
            metadata = {
                k: v
                for k, v in item.items()
                if k not in {"id", "object", "created", "owned_by"}
            }
            limit_info = item.get("limit")
            if isinstance(limit_info, dict) and "context" in limit_info and "context_window" not in metadata:
                metadata["context_window"] = limit_info["context"]
            models.append(
                CatalogModel(
                    id=model_id,
                    providers=[spec.slug],
                    owned_by=str(item.get("owned_by") or spec.slug),
                    created=_safe_created_ts(item.get("created")),
                    metadata=metadata,
                )
            )
        return models

    def build_chat_request(
        self,
        payload: dict[str, Any],
        slot: AccountSlot,
        spec: ProviderSpec,
        canonical_model: str,
        *,
        include_stream_usage: bool,
    ) -> UpstreamRequest:
        """Construct POST /chat/completions request with payload sanitization."""
        out = _sanitize_payload(payload, spec)
        out["model"] = canonical_model

        if not include_stream_usage or not spec.supports_stream_options:
            out.pop("stream_options", None)
        elif out.get("stream") and "stream_options" not in out:
            out["stream_options"] = {"include_usage": True}

        headers = self.build_headers(slot, spec)
        headers.setdefault("Content-Type", "application/json")
        url = f"{slot.base_url.rstrip('/')}/chat/completions"
        return UpstreamRequest(method="POST", url=url, headers=headers, json_body=out)

    def build_embeddings_request(
        self,
        payload: dict[str, Any],
        slot: AccountSlot,
        spec: ProviderSpec,
        canonical_model: str,
    ) -> UpstreamRequest:
        """Construct POST /embeddings request with payload sanitization."""
        out = _sanitize_payload(payload, spec)
        out["model"] = canonical_model

        headers = self.build_headers(slot, spec)
        headers.setdefault("Content-Type", "application/json")
        url = f"{slot.base_url.rstrip('/')}/embeddings"
        return UpstreamRequest(method="POST", url=url, headers=headers, json_body=out)

    def build_rerank_request(
        self,
        payload: dict[str, Any],
        slot: AccountSlot,
        spec: ProviderSpec,
        canonical_model: str,
    ) -> UpstreamRequest:
        """Construct POST /rerank request with payload sanitization."""
        out = _sanitize_payload(payload, spec)
        out["model"] = canonical_model

        headers = self.build_headers(slot, spec)
        headers.setdefault("Content-Type", "application/json")
        url = f"{slot.base_url.rstrip('/')}/rerank"
        return UpstreamRequest(method="POST", url=url, headers=headers, json_body=out)

    def build_images_request(
        self,
        payload: dict[str, Any],
        slot: AccountSlot,
        spec: ProviderSpec,
        canonical_model: str,
    ) -> UpstreamRequest:
        """Construct POST /images/generations request with payload sanitization."""
        out = _sanitize_payload(payload, spec)
        out["model"] = canonical_model

        headers = self.build_headers(slot, spec)
        headers.setdefault("Content-Type", "application/json")
        url = f"{slot.base_url.rstrip('/')}/images/generations"
        return UpstreamRequest(method="POST", url=url, headers=headers, json_body=out)

    def build_audio_transcription_request(
        self,
        slot: AccountSlot,
        spec: ProviderSpec,
    ) -> UpstreamRequest:
        """Construct POST /audio/transcriptions metadata/headers for multipart upload forwarding."""
        headers = self.build_headers(slot, spec)
        url = f"{slot.base_url.rstrip('/')}/audio/transcriptions"
        return UpstreamRequest(method="POST", url=url, headers=headers, json_body=None)
