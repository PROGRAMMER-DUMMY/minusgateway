"""Provider registry, protocol contracts, and allowlisted adapter exports."""

from __future__ import annotations

from minusgateway.providers.adapters import CloudflareAIAdapter, OpenAICompatAdapter
from minusgateway.providers.base import ProviderAdapter, UpstreamRequest
from minusgateway.providers.registry import (
    BUILTIN_ADAPTERS,
    BUILTIN_PROVIDER_SPECS,
    GatewayYamlSchema,
    ProviderRegistry,
)

__all__ = [
    "BUILTIN_ADAPTERS",
    "BUILTIN_PROVIDER_SPECS",
    "CloudflareAIAdapter",
    "GatewayYamlSchema",
    "OpenAICompatAdapter",
    "ProviderAdapter",
    "ProviderRegistry",
    "UpstreamRequest",
]
