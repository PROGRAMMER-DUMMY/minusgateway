"""Hashed client and admin token verification for minusgateway."""

from __future__ import annotations

from typing import Annotated

from fastapi import Depends, Header, HTTPException, Request

from minusgateway.security import ClientKeyStore, ClientPrincipal


def _extract_bearer(authorization: str | None, x_api_key: str | None) -> str | None:
    if authorization:
        parts = authorization.strip().split(" ", 1)
        if len(parts) == 2 and parts[0].lower() == "bearer":
            token = parts[1].strip()
            if token:
                return token
    if x_api_key:
        token = x_api_key.strip()
        if token:
            return token
    return None


def _get_key_store(request: Request) -> ClientKeyStore | None:
    runtime = getattr(request.app.state, "runtime", None)
    if runtime is None:
        return None
    store = getattr(runtime, "key_store", None)
    if store is not None and callable(getattr(store, "verify", None)):
        return store
    return None


def try_verify_gateway_key(
    request: Request,
    authorization: Annotated[str | None, Header()] = None,
    x_api_key: Annotated[str | None, Header()] = None,
) -> ClientPrincipal | None:
    """Attempt Bearer or x-api-key verification without raising on missing or invalid tokens."""
    auth_header = authorization if authorization is not None else request.headers.get("authorization")
    api_key_header = x_api_key if x_api_key is not None else request.headers.get("x-api-key")
    token = _extract_bearer(auth_header, api_key_header)
    if not token:
        return None
    key_store = _get_key_store(request)
    if key_store is None:
        return None
    return key_store.verify(token)


def verify_gateway_key(
    request: Request,
    authorization: Annotated[str | None, Header()] = None,
    x_api_key: Annotated[str | None, Header()] = None,
) -> ClientPrincipal:
    """Validate incoming client Bearer or x-api-key credentials against ClientKeyStore."""
    auth_header = authorization if authorization is not None else request.headers.get("authorization")
    api_key_header = x_api_key if x_api_key is not None else request.headers.get("x-api-key")
    token = _extract_bearer(auth_header, api_key_header)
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
    key_store = _get_key_store(request)
    principal = key_store.verify(token) if key_store is not None else None
    if principal is None:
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
    return principal


def verify_admin_key(
    principal: ClientPrincipal = Depends(verify_gateway_key),
) -> ClientPrincipal:
    """Require an authenticated caller possessing the admin role."""
    if principal.role != "admin":
        raise HTTPException(
            status_code=403,
            detail={
                "error": {
                    "message": "Admin privileges required for this endpoint.",
                    "type": "authentication_error",
                    "code": "admin_required",
                }
            },
        )
    return principal
