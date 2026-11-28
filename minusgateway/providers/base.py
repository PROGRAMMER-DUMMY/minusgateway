"""Base protocol and request dataclass for gateway provider adapters."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

from minusgateway.models import AccountSlot, CatalogModel, ProviderSpec


@dataclass(slots=True)
class UpstreamRequest:
    """Serialized upstream HTTP request descriptor constructed by a ProviderAdapter."""

    method: str
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    json_body: dict[str, Any] | None = None


@runtime_checkable
class ProviderAdapter(Protocol):
    """Protocol implemented by compile-time allowlisted upstream adapters."""

    protocol_name: str

    def build_headers(self, slot: AccountSlot, spec: ProviderSpec) -> dict[str, str]:
        """Build outbound upstream HTTP headers for a provider slot."""
        ...

    def normalize_model_id(self, model: str, spec: ProviderSpec) -> str:
        """Normalize a requested model identifier into the provider's canonical format."""
        ...

    def build_models_request(self, slot: AccountSlot, spec: ProviderSpec) -> UpstreamRequest:
        """Construct the GET /models discovery request for this provider."""
        ...

    def parse_models_response(self, payload: dict[str, Any], spec: ProviderSpec) -> list[CatalogModel]:
        """Parse an upstream /models payload into CatalogModel records."""
        ...

    def build_chat_request(
        self,
        payload: dict[str, Any],
        slot: AccountSlot,
        spec: ProviderSpec,
        canonical_model: str,
        *,
        include_stream_usage: bool,
    ) -> UpstreamRequest:
        """Construct an upstream chat completion request."""
        ...

    def build_embeddings_request(
        self,
        payload: dict[str, Any],
        slot: AccountSlot,
        spec: ProviderSpec,
        canonical_model: str,
    ) -> UpstreamRequest:
        """Construct an upstream embeddings request."""
        ...
