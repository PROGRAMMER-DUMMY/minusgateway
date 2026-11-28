"""Bearer token verification for unified gateway client keys."""

from __future__ import annotations

import hmac

from fastapi import Header, HTTPException, Request


def _extract_bearer(authorization: str | None, x_api_key: str | None) -> str | None:
    if authorization:
        parts = authorization.strip().split(" ", 1)
        if len(parts) == 2 and parts[0].lower() == "bearer":
            return parts[1].strip()
    if x_api_key:
        return x_api_key.strip()
    return None


def verify_gateway_key(
    request: Request,
    authorization: str | None = Header(default=None),
    x_api_key: str | None = Header(default=None),
) -> str:
    """Validate incoming client Bearer or x-api-key credentials against GATEWAY_API_KEY."""
    token = _extract_bearer(authorization, x_api_key)
    allowed_keys: set[str] = request.app.state.config.client_keys
    if not token:
        raise HTTPException(
            status_code=401,
            detail={
                "error": {
                    "message": "Missing Authorization Bearer key.",
                    "type": "authentication_error",
                    "code": "missing_api_key",
                }
            },
        )
    if not any(hmac.compare_digest(token, valid) for valid in allowed_keys):
        raise HTTPException(
            status_code=401,
            detail={
                "error": {
                    "message": "Invalid gateway API key.",
                    "type": "authentication_error",
                    "code": "invalid_api_key",
                }
            },
        )
    return token
