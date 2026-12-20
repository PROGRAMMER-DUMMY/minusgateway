"""Pure helper functions and routing constants shared by the request router."""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import HTTPException, Request

from minusgateway.models import GatewayConfig
from minusgateway.quota_ledger import is_model_scoped_403, is_per_account_model_404

RETRYABLE_STATUS_CODES = {401, 403, 408, 429, 500, 502, 503, 504, 529}
STREAM_KEEPALIVE_INTERVAL_SECONDS = 15.0
STREAM_LEASE_HEARTBEAT_INTERVAL_SECONDS = 45.0
STREAM_OPTIONS_CACHE_MAXLEN = 2048
STREAM_OPTIONS_CACHE_TTL_SECONDS = 3600.0

_STREAM_OPTIONS_ERROR_MARKERS = (
    "stream_options",
    "include_usage",
    "extra_forbidden",
    "unknown field",
)
_HEAVY_PAYLOAD_CHARS_THRESHOLD = 8192
_HEAVY_PAYLOAD_ITEMS_THRESHOLD = 16
_MEDIA_BLOCK_KEYS = frozenset(
    {
        "image_url",
        "input_image",
        "image",
        "input_audio",
        "file_data",
        "document",
        "input_file",
        "inlineData",
        "inline_data",
    }
)
_MEDIA_BLOCK_TYPES = frozenset(
    {"image_url", "input_image", "image", "input_audio", "document", "input_file", "file"}
)


def _obj_is_heavy_for_estimation(obj: Any, *, depth: int = 0) -> bool:
    if depth > 4:
        return True
    if isinstance(obj, str):
        return (
            len(obj) > _HEAVY_PAYLOAD_CHARS_THRESHOLD
            or obj.startswith("data:")
            or "data:" in obj[:64]
        )
    if isinstance(obj, (list, tuple)):
        if len(obj) > _HEAVY_PAYLOAD_ITEMS_THRESHOLD:
            return True
        return any(_obj_is_heavy_for_estimation(item, depth=depth + 1) for item in obj)
    if isinstance(obj, dict):
        if any(key in _MEDIA_BLOCK_KEYS for key in obj):
            return True
        block_type = obj.get("type")
        if isinstance(block_type, str) and block_type.lower() in _MEDIA_BLOCK_TYPES:
            return True
        if ("mimeType" in obj or "mime_type" in obj) and "data" in obj:
            return True
        if len(obj) > _HEAVY_PAYLOAD_ITEMS_THRESHOLD:
            return True
        return any(_obj_is_heavy_for_estimation(val, depth=depth + 1) for val in obj.values())
    return False


def _is_heavy_token_estimation_payload(payload: dict[str, Any]) -> bool:
    """Cheap structural check deciding whether token estimation should offload to a worker thread."""
    tools = payload.get("tools")
    if isinstance(tools, (list, tuple)) and len(tools) > 4:
        return True
    for key in ("system", "instructions", "systemInstruction", "messages", "input", "contents", "tools"):
        val = payload.get(key)
        if val is not None and _obj_is_heavy_for_estimation(val):
            return True
    return False


def _is_stream_options_rejection(status_code: int, error_text: str) -> bool:
    if status_code not in (400, 422):
        return False
    lower = error_text.lower()
    return any(marker in lower for marker in _STREAM_OPTIONS_ERROR_MARKERS)


def collect_known_secrets(config: GatewayConfig) -> tuple[str, ...]:
    """Gather all configured provider, client, admin, and telemetry secrets for scrubbing."""
    secrets_list: list[str] = [acc.api_key for acc in config.accounts if acc.api_key]
    secrets_list.extend(k for k in config.client_keys if k)
    secrets_list.extend(k for k in config.admin_keys if k)
    if config.langfuse.public_key:
        secrets_list.append(config.langfuse.public_key)
    if config.langfuse.secret_key:
        secrets_list.append(config.langfuse.secret_key)
    return tuple(dict.fromkeys(secrets_list))


_collect_known_secrets = collect_known_secrets


def _request_id_from(request: Request | None) -> str:
    if request is not None:
        state_id = getattr(request.state, "request_id", None)
        if isinstance(state_id, str) and state_id.strip():
            return state_id.strip()[:64]
        header_id = request.headers.get("x-request-id")
        if header_id and header_id.strip():
            return header_id.strip()[:64]
    return uuid.uuid4().hex[:16]


def _validate_inference_payload(payload: dict[str, Any], *, require_model: bool = True) -> str:
    requested_model = str(payload.get("model", "")).strip() if require_model else ""
    if require_model and not requested_model:
        raise HTTPException(
            status_code=400,
            detail={
                "error": {
                    "message": "Missing required field 'model'.",
                    "type": "invalid_request_error",
                    "code": "invalid_request_body",
                }
            },
        )
    if "messages" in payload and payload["messages"] is not None and not isinstance(payload["messages"], list):
        raise HTTPException(
            status_code=400,
            detail={
                "error": {
                    "message": "Field 'messages' must be a list.",
                    "type": "invalid_request_error",
                    "code": "invalid_request_body",
                }
            },
        )
    if "tools" in payload and payload["tools"] is not None and not isinstance(payload["tools"], list):
        raise HTTPException(
            status_code=400,
            detail={
                "error": {
                    "message": "Field 'tools' must be a list.",
                    "type": "invalid_request_error",
                    "code": "invalid_request_body",
                }
            },
        )
    if "input" in payload and payload["input"] is not None and not isinstance(payload["input"], (str, list)):
        raise HTTPException(
            status_code=400,
            detail={
                "error": {
                    "message": "Field 'input' must be a string or list.",
                    "type": "invalid_request_error",
                    "code": "invalid_request_body",
                }
            },
        )
    if "contents" in payload and payload["contents"] is not None and not isinstance(payload["contents"], (list, dict)):
        raise HTTPException(
            status_code=400,
            detail={
                "error": {
                    "message": "Field 'contents' must be a list or object.",
                    "type": "invalid_request_error",
                    "code": "invalid_request_body",
                }
            },
        )
    return requested_model


def _classify_retryable_failure(status_code: int, error_text: str) -> tuple[bool, bool, str]:
    """Return (should_retry, account_wide, reason) for an upstream HTTP failure."""
    if status_code == 403 and is_model_scoped_403(error_text):
        return True, False, "model_access_403"
    if is_per_account_model_404(status_code, error_text):
        return True, False, "model_unavailable_404"
    if status_code in RETRYABLE_STATUS_CODES:
        return True, status_code in (401, 403), f"http_{status_code}"
    return False, False, f"http_{status_code}"
