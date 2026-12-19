"""Built-in provider protocol adapter implementations."""

from __future__ import annotations

from minusgateway.providers.adapters.bedrock import BedrockOpenAIAdapter
from minusgateway.providers.adapters.cloudflare import CloudflareAIAdapter
from minusgateway.providers.adapters.openai_compat import OpenAICompatAdapter

__all__ = ["BedrockOpenAIAdapter", "CloudflareAIAdapter", "OpenAICompatAdapter"]
