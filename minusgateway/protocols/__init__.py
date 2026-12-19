"""Protocol translation helpers for Anthropic Messages and OpenAI Responses APIs."""

from __future__ import annotations

from minusgateway.protocols.anthropic_messages import (
    ChatToAnthropicStreamTranslator,
    anthropic_to_chat_request,
    chat_to_anthropic_response,
)
from minusgateway.protocols.openai_responses import (
    ChatToResponsesStreamTranslator,
    chat_to_responses_response,
    responses_to_chat_request,
)

__all__ = [
    "ChatToAnthropicStreamTranslator",
    "ChatToResponsesStreamTranslator",
    "anthropic_to_chat_request",
    "chat_to_anthropic_response",
    "chat_to_responses_response",
    "responses_to_chat_request",
]
