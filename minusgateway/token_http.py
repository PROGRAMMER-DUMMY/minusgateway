"""HTTP payload validation helpers for dynamic API token management."""

from __future__ import annotations

import math
from typing import Any

from fastapi import HTTPException

from minusgateway.security import (
    LONG_TOKEN_MAX_TTL_SECONDS,
    SHORT_TOKEN_MAX_TTL_SECONDS,
    SHORT_TOKEN_MIN_TTL_SECONDS,
    _normalize_constraint_strings,
    normalize_token_constraints,
)

SHORT_TOKEN_DEFAULT_TTL_SECONDS = 3600

__all__ = [
    "SHORT_TOKEN_DEFAULT_TTL_SECONDS",
    "parse_create_token_payload",
    "validation_error",
]


def validation_error(message: str) -> HTTPException:
    """Build a 422 HTTPException using the gateway validation error payload shape."""
    return HTTPException(
        status_code=422,
        detail={
            "error": {
                "message": message,
                "type": "invalid_request_error",
                "code": "validation_error",
            }
        },
    )


def _parse_token_ttl(payload: dict[str, Any], lifetime: str) -> int | None:
    if "ttl_seconds" not in payload:
        return SHORT_TOKEN_DEFAULT_TTL_SECONDS if lifetime == "short" else None

    raw_ttl = payload["ttl_seconds"]
    if raw_ttl is None:
        if lifetime == "short":
            raise validation_error("Short-lived tokens require an integer ttl_seconds.")
        return None

    if isinstance(raw_ttl, bool) or not isinstance(raw_ttl, int):
        raise validation_error("ttl_seconds must be an integer or null for long-lived tokens.")
    if raw_ttl < SHORT_TOKEN_MIN_TTL_SECONDS:
        raise validation_error(
            f"ttl_seconds must be at least {SHORT_TOKEN_MIN_TTL_SECONDS} seconds."
        )
    if lifetime == "short" and raw_ttl > SHORT_TOKEN_MAX_TTL_SECONDS:
        raise validation_error(
            f"Short-lived token ttl_seconds cannot exceed {SHORT_TOKEN_MAX_TTL_SECONDS} seconds."
        )
    if lifetime == "long" and raw_ttl > LONG_TOKEN_MAX_TTL_SECONDS:
        raise validation_error(
            f"Long-lived token ttl_seconds cannot exceed {LONG_TOKEN_MAX_TTL_SECONDS} seconds."
        )
    return raw_ttl


def parse_create_token_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Validate and normalize a POST /v1/tokens JSON request object."""
    raw_name = payload.get("name")
    if not isinstance(raw_name, str):
        raise validation_error("Token name must be a non-empty string.")
    name = raw_name.strip()
    if not name or len(name) > 80 or any(ord(ch) < 32 or ord(ch) == 127 for ch in name):
        raise validation_error("Token name must be 1 to 80 printable characters.")

    raw_lifetime = payload.get("lifetime", "short")
    if not isinstance(raw_lifetime, str):
        raise validation_error("lifetime must be 'short' or 'long'.")
    lifetime = raw_lifetime.strip()
    if lifetime not in ("short", "long"):
        raise validation_error("lifetime must be 'short' or 'long'.")

    raw_role = payload.get("role", "inference")
    if not isinstance(raw_role, str):
        raise validation_error("role must be 'inference' or 'admin'.")
    role = raw_role.strip()
    if role not in ("inference", "admin"):
        raise validation_error("role must be 'inference' or 'admin'.")

    ttl_seconds = _parse_token_ttl(payload, lifetime)

    try:
        constraints = normalize_token_constraints(
            allowed_models=payload.get("allowed_models"),
            allowed_providers=payload.get("allowed_providers"),
            rpm_limit=payload.get("rpm_limit"),
            rpd_limit=payload.get("rpd_limit"),
            max_tokens_budget=payload.get("max_tokens_budget"),
        )
        allowed_mcp_tools = _normalize_constraint_strings(
            payload.get("allowed_mcp_tools"),
            field_name="allowed_mcp_tools",
            lowercase=False,
            max_len=128,
        )
    except ValueError as exc:
        raise validation_error(str(exc)) from exc

    raw_dlp_enabled = payload.get("dlp_enabled", False)
    if raw_dlp_enabled is None:
        dlp_enabled = False
    elif isinstance(raw_dlp_enabled, bool):
        dlp_enabled = raw_dlp_enabled
    else:
        raise validation_error("dlp_enabled must be a boolean or null.")

    raw_metadata = payload.get("metadata")
    if raw_metadata is not None and not isinstance(raw_metadata, dict):
        raise validation_error("metadata must be a JSON object or null.")

    max_usd_budget: float | None = None
    if "max_usd_budget" in payload and payload["max_usd_budget"] is not None:
        raw_usd = payload["max_usd_budget"]
        if (
            isinstance(raw_usd, bool)
            or not isinstance(raw_usd, (int, float))
            or not math.isfinite(float(raw_usd))
            or float(raw_usd) <= 0
        ):
            raise validation_error("max_usd_budget must be a positive number or null.")
        max_usd_budget = float(raw_usd)

    return {
        "name": name,
        "lifetime": lifetime,
        "role": role,
        "ttl_seconds": ttl_seconds,
        "allowed_models": (
            list(constraints["allowed_models"]) if constraints["allowed_models"] is not None else None
        ),
        "allowed_providers": (
            list(constraints["allowed_providers"]) if constraints["allowed_providers"] is not None else None
        ),
        "allowed_mcp_tools": (
            list(allowed_mcp_tools) if allowed_mcp_tools is not None else None
        ),
        "dlp_enabled": dlp_enabled,
        "rpm_limit": constraints["rpm_limit"],
        "rpd_limit": constraints["rpd_limit"],
        "max_tokens_budget": constraints["max_tokens_budget"],
        "max_usd_budget": max_usd_budget,
        "metadata": dict(raw_metadata) if raw_metadata is not None else None,
    }
