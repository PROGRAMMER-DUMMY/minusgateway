"""Multi-tenant RBAC policy resolution and pure-stdlib HS256 JWT verification."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import math
import re
import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any, Literal, TypeVar

_MAX_JWT_LENGTH = 8192
_B64URL_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_NumericT = TypeVar("_NumericT", int, float)


@dataclass(frozen=True)
class TenantScopePolicy:
    """Restrictive policy scope applied at an org, team, project, or token layer."""

    allowed_models: tuple[str, ...] | None = None
    allowed_providers: tuple[str, ...] | None = None
    allowed_mcp_tools: tuple[str, ...] | None = None
    rpm_limit: int | None = None
    rpd_limit: int | None = None
    max_tokens_budget: int | None = None
    max_usd_budget: float | None = None
    dlp_enabled: bool = False


@dataclass(frozen=True)
class Organization:
    """Top-level tenant organization."""

    org_id: str
    name: str
    policy: TenantScopePolicy = TenantScopePolicy()


@dataclass(frozen=True)
class Team:
    """Team belonging to an organization."""

    team_id: str
    org_id: str
    name: str
    policy: TenantScopePolicy = TenantScopePolicy()


@dataclass(frozen=True)
class Project:
    """Project belonging to a team within an organization."""

    project_id: str
    team_id: str
    org_id: str
    name: str
    policy: TenantScopePolicy = TenantScopePolicy()


@dataclass(frozen=True)
class EffectiveTenantPolicy:
    """Resolved policy after intersecting allowlists, taking min caps, and OR-ing DLP."""

    org_id: str
    team_id: str
    project_id: str
    role: str
    allowed_models: tuple[str, ...] | None
    allowed_providers: tuple[str, ...] | None
    allowed_mcp_tools: tuple[str, ...] | None
    rpm_limit: int | None
    rpd_limit: int | None
    max_tokens_budget: int | None
    max_usd_budget: float | None
    dlp_enabled: bool


def _intersect_allowlists(allowlists: Iterable[tuple[str, ...] | None]) -> tuple[str, ...] | None:
    effective: tuple[str, ...] | None = None
    for allowlist in allowlists:
        if allowlist is None:
            continue
        if effective is None:
            effective = tuple(dict.fromkeys(allowlist))
        else:
            allowed_set = frozenset(allowlist)
            effective = tuple(item for item in effective if item in allowed_set)
    return effective


def _min_optional(values: Iterable[_NumericT | None]) -> _NumericT | None:
    present = [value for value in values if value is not None]
    return min(present) if present else None


def resolve_effective_policy(
    *,
    org: Organization,
    team: Team,
    project: Project,
    token_policy: TenantScopePolicy | None = None,
    role: str = "inference",
) -> EffectiveTenantPolicy:
    """Resolve the effective policy across org, team, project, and optional token scope.

    # Rationale: Child scopes may only tighten permissions; allowlists intersect
    # (with an empty tuple denying all entries), numeric caps take the minimum,
    # and DLP stays enabled if any ancestor or token requires it.
    """
    if team.org_id != org.org_id:
        raise ValueError(
            f"Team {team.team_id!r} belongs to org {team.org_id!r}, expected {org.org_id!r}."
        )
    if project.team_id != team.team_id:
        raise ValueError(
            f"Project {project.project_id!r} belongs to team {project.team_id!r}, expected {team.team_id!r}."
        )
    if project.org_id != org.org_id:
        raise ValueError(
            f"Project {project.project_id!r} belongs to org {project.org_id!r}, expected {org.org_id!r}."
        )

    policies: list[TenantScopePolicy] = [org.policy, team.policy, project.policy]
    if token_policy is not None:
        policies.append(token_policy)

    return EffectiveTenantPolicy(
        org_id=org.org_id,
        team_id=team.team_id,
        project_id=project.project_id,
        role=role,
        allowed_models=_intersect_allowlists(policy.allowed_models for policy in policies),
        allowed_providers=_intersect_allowlists(policy.allowed_providers for policy in policies),
        allowed_mcp_tools=_intersect_allowlists(policy.allowed_mcp_tools for policy in policies),
        rpm_limit=_min_optional(policy.rpm_limit for policy in policies),
        rpd_limit=_min_optional(policy.rpd_limit for policy in policies),
        max_tokens_budget=_min_optional(policy.max_tokens_budget for policy in policies),
        max_usd_budget=_min_optional(policy.max_usd_budget for policy in policies),
        dlp_enabled=any(policy.dlp_enabled for policy in policies),
    )


class JwtVerificationError(ValueError):
    """Raised when an HS256 JWT fails structure, algorithm, signature, or claim checks."""


@dataclass(frozen=True)
class OidcJwtClaims:
    """Verified claims extracted from an HS256 OIDC JWT."""

    subject: str
    issuer: str
    audience: tuple[str, ...]
    expires_at: int
    not_before: int | None
    org_id: str
    team_id: str
    roles: tuple[str, ...]
    raw: dict[str, Any]


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str, label: str) -> bytes:
    if not segment or not _B64URL_SEGMENT_RE.fullmatch(segment):
        raise JwtVerificationError(f"Malformed base64url encoding in JWT {label}.")
    remainder = len(segment) % 4
    if remainder == 1:
        raise JwtVerificationError(f"Invalid base64url length in JWT {label}.")
    padded = segment + ("=" * ((4 - remainder) % 4))
    try:
        return base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError) as exc:
        raise JwtVerificationError(f"Malformed base64url encoding in JWT {label}.") from exc


def _decode_json_object(raw_bytes: bytes, label: str) -> dict[str, Any]:
    try:
        decoded = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise JwtVerificationError(f"Malformed JSON in JWT {label}.") from exc
    if not isinstance(decoded, dict):
        raise JwtVerificationError(f"JWT {label} must be a JSON object.")
    return decoded


def _parse_numeric_claim(value: Any, name: str) -> int | float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise JwtVerificationError(f"JWT {name!r} claim must be a finite number.")
    return value


def _parse_optional_str_claim(payload: Mapping[str, Any], name: str) -> str:
    value = payload.get(name)
    if value is None:
        return ""
    if not isinstance(value, str):
        raise JwtVerificationError(f"JWT {name!r} claim must be a string.")
    return value


def _parse_str_list_claim(value: Any, name: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return tuple(value)
    raise JwtVerificationError(f"JWT {name!r} claim must be a string or list of strings.")


def sign_hs256_jwt(payload: Mapping[str, Any], *, secret: str) -> str:
    """Sign a JSON payload as a compact HS256 JWT for internal services and tests."""
    if not isinstance(secret, str) or not secret:
        raise JwtVerificationError("JWT signing secret must be non-empty.")
    header = {"alg": "HS256", "typ": "JWT"}
    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    payload_b64 = _b64url_encode(json.dumps(dict(payload), separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    signature = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{header_b64}.{payload_b64}.{_b64url_encode(signature)}"


def verify_hs256_jwt(
    token: str,
    *,
    secret: str,
    issuer: str | None = None,
    audience: str | None = None,
    leeway_seconds: int = 30,
    now_ts: float | None = None,
) -> OidcJwtClaims:
    """Verify an HS256 JWT signature and standard/tenant claims using only stdlib.

    # Rationale: Signature verification with hmac.compare_digest executes before
    # parsing or trusting the payload, and header.alg is pinned to HS256 to block
    # alg=none and asymmetric-to-HMAC confusion attacks.
    """
    if not isinstance(secret, str) or not secret:
        raise JwtVerificationError("JWT verification secret must be non-empty.")
    if isinstance(leeway_seconds, bool) or leeway_seconds < 0:
        raise JwtVerificationError("JWT leeway_seconds must be a non-negative integer.")
    if not isinstance(token, str) or not token:
        raise JwtVerificationError("JWT token must be a non-empty string.")
    if len(token) > _MAX_JWT_LENGTH:
        raise JwtVerificationError(f"JWT token exceeds maximum length of {_MAX_JWT_LENGTH} characters.")

    parts = token.split(".")
    if len(parts) != 3 or not all(parts):
        raise JwtVerificationError("JWT must have exactly three non-empty dot-separated segments.")
    header_b64, payload_b64, signature_b64 = parts

    header = _decode_json_object(_b64url_decode(header_b64, "header"), "header")
    alg = header.get("alg")
    if not isinstance(alg, str) or alg != "HS256":
        raise JwtVerificationError(f"Unsupported JWT algorithm {alg!r}; only 'HS256' is accepted.")

    actual_signature = _b64url_decode(signature_b64, "signature")
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected_signature = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    if not hmac.compare_digest(actual_signature, expected_signature):
        raise JwtVerificationError("Invalid JWT signature.")

    payload = _decode_json_object(_b64url_decode(payload_b64, "payload"), "payload")
    now = time.time() if now_ts is None else now_ts

    if "exp" not in payload or payload["exp"] is None:
        raise JwtVerificationError("JWT missing required 'exp' claim.")
    exp_num = _parse_numeric_claim(payload["exp"], "exp")
    if exp_num <= now - leeway_seconds:
        raise JwtVerificationError("JWT has expired.")

    not_before: int | None = None
    if "nbf" in payload and payload["nbf"] is not None:
        nbf_num = _parse_numeric_claim(payload["nbf"], "nbf")
        if nbf_num > now + leeway_seconds:
            raise JwtVerificationError("JWT is not yet valid.")
        not_before = int(nbf_num)

    claim_issuer = _parse_optional_str_claim(payload, "iss")
    if issuer is not None and claim_issuer != issuer:
        raise JwtVerificationError(f"JWT issuer mismatch: got {claim_issuer!r}, expected {issuer!r}.")

    audiences = _parse_str_list_claim(payload.get("aud"), "aud")
    if audience is not None and audience not in audiences:
        raise JwtVerificationError(f"JWT audience mismatch: expected {audience!r}.")

    return OidcJwtClaims(
        subject=_parse_optional_str_claim(payload, "sub"),
        issuer=claim_issuer,
        audience=audiences,
        expires_at=int(exp_num),
        not_before=not_before,
        org_id=_parse_optional_str_claim(payload, "org_id"),
        team_id=_parse_optional_str_claim(payload, "team_id"),
        roles=_parse_str_list_claim(payload.get("roles"), "roles"),
        raw=dict(payload),
    )


def map_claims_to_role(
    claims: OidcJwtClaims,
    *,
    admin_roles: Iterable[str] = ("admin", "gateway_admin"),
) -> Literal["admin", "inference"]:
    """Map verified JWT role claims to a minusgateway role."""
    allowed_admin = frozenset(admin_roles)
    if any(role in allowed_admin for role in claims.roles):
        return "admin"
    return "inference"
