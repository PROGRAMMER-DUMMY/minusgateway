"""Multi-tenant RBAC policy resolution, HS256 JWT, and RFC 9068 asymmetric JWT verification."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import math
import re
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any, Literal, TypeVar

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa
    from cryptography.hazmat.primitives.hashes import SHA256

    _CRYPTOGRAPHY_AVAILABLE = True
except ImportError:
    _CRYPTOGRAPHY_AVAILABLE = False

_MAX_JWT_LENGTH = 8192
_B64URL_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_RFC9068_ALLOWED_TYPS = frozenset({"at+jwt", "application/at+jwt"})
_RFC9068_ALLOWED_ALGS = frozenset({"RS256", "EdDSA"})
_RFC8725_FORBIDDEN_HEADERS = frozenset({"jku", "jwk", "x5u", "x5c", "crit"})
_MIN_RSA_KEY_BITS = 2048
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
    status: str = "active"
    auth_epoch: int = 1


@dataclass(frozen=True)
class Team:
    """Team belonging to an organization."""

    team_id: str
    org_id: str
    name: str
    policy: TenantScopePolicy = TenantScopePolicy()
    status: str = "active"
    auth_epoch: int = 1


@dataclass(frozen=True)
class Project:
    """Project belonging to a team within an organization."""

    project_id: str
    team_id: str
    org_id: str
    name: str
    policy: TenantScopePolicy = TenantScopePolicy()
    status: str = "active"
    auth_epoch: int = 1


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

    for label, entity_id, status, auth_epoch in (
        ("Organization", org.org_id, org.status, org.auth_epoch),
        ("Team", team.team_id, team.status, team.auth_epoch),
        ("Project", project.project_id, project.status, project.auth_epoch),
    ):
        if status != "active":
            raise ValueError(f"{label} {entity_id!r} is not active (status={status!r}).")
        if isinstance(auth_epoch, bool) or not isinstance(auth_epoch, int) or auth_epoch < 1:
            raise ValueError(
                f"{label} {entity_id!r} has invalid auth_epoch={auth_epoch!r}; expected integer >= 1."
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
    """Verified claims extracted from an HS256 or RFC 9068 OIDC JWT."""

    subject: str
    issuer: str
    audience: tuple[str, ...]
    expires_at: int
    not_before: int | None
    org_id: str
    team_id: str
    roles: tuple[str, ...]
    raw: dict[str, Any]
    project_id: str = ""
    jti: str = ""
    client_id: str = ""
    iat: int | None = None
    cnf_x5t_s256: str = ""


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


def _require_cryptography() -> None:
    if not _CRYPTOGRAPHY_AVAILABLE:
        raise JwtVerificationError(
            "Asymmetric RFC 9068 JWT verification requires the optional 'cryptography' package."
        )


def _decode_b64url_uint(value: Any, label: str) -> int:
    if not isinstance(value, str) or not value:
        raise JwtVerificationError(f"JWK {label!r} must be a non-empty base64url string.")
    raw = _b64url_decode(value, f"JWK {label}")
    if not raw:
        raise JwtVerificationError(f"JWK {label!r} must not be empty.")
    return int.from_bytes(raw, byteorder="big", signed=False)


def _parse_jwk_entry(jwk: Mapping[str, Any]) -> tuple[str, rsa.RSAPublicKey | ed25519.Ed25519PublicKey, str | None]:
    _require_cryptography()
    kid = jwk.get("kid")
    if not isinstance(kid, str) or not kid.strip():
        raise JwtVerificationError("JWK entry missing required non-empty 'kid'.")
    clean_kid = kid.strip()

    use = jwk.get("use")
    if use is not None and (not isinstance(use, str) or use != "sig"):
        raise JwtVerificationError(f"JWK {clean_kid!r} has unsupported 'use' value {use!r}.")

    alg = jwk.get("alg")
    if alg is not None:
        if not isinstance(alg, str) or alg not in _RFC9068_ALLOWED_ALGS:
            raise JwtVerificationError(
                f"JWK {clean_kid!r} has unsupported 'alg' value {alg!r}; expected RS256 or EdDSA."
            )

    kty = jwk.get("kty")
    if kty == "RSA":
        if alg is not None and alg != "RS256":
            raise JwtVerificationError(f"RSA JWK {clean_kid!r} cannot use algorithm {alg!r}.")
        modulus = _decode_b64url_uint(jwk.get("n"), "n")
        exponent = _decode_b64url_uint(jwk.get("e"), "e")
        if modulus.bit_length() < _MIN_RSA_KEY_BITS:
            raise JwtVerificationError(
                f"RSA JWK {clean_kid!r} key size {modulus.bit_length()} is below minimum {_MIN_RSA_KEY_BITS} bits."
            )
        if exponent < 3 or exponent % 2 == 0:
            raise JwtVerificationError(f"RSA JWK {clean_kid!r} has invalid public exponent.")
        try:
            public_key: rsa.RSAPublicKey | ed25519.Ed25519PublicKey = rsa.RSAPublicNumbers(
                exponent, modulus
            ).public_key()
        except ValueError as exc:
            raise JwtVerificationError(f"Invalid RSA JWK {clean_kid!r}: {exc}") from exc
        return clean_kid, public_key, alg

    if kty == "OKP":
        if alg is not None and alg != "EdDSA":
            raise JwtVerificationError(f"OKP JWK {clean_kid!r} cannot use algorithm {alg!r}.")
        crv = jwk.get("crv")
        if crv != "Ed25519":
            raise JwtVerificationError(f"OKP JWK {clean_kid!r} has unsupported curve {crv!r}.")
        x_val = jwk.get("x")
        if not isinstance(x_val, str) or not x_val:
            raise JwtVerificationError(f"OKP JWK {clean_kid!r} missing required 'x' coordinate.")
        x_bytes = _b64url_decode(x_val, "JWK x")
        if len(x_bytes) != 32:
            raise JwtVerificationError(f"Ed25519 JWK {clean_kid!r} must have a 32-byte 'x' coordinate.")
        try:
            public_key = ed25519.Ed25519PublicKey.from_public_bytes(x_bytes)
        except ValueError as exc:
            raise JwtVerificationError(f"Invalid Ed25519 JWK {clean_kid!r}: {exc}") from exc
        return clean_kid, public_key, alg

    raise JwtVerificationError(f"JWK {clean_kid!r} has unsupported key type {kty!r}.")


@dataclass(frozen=True, slots=True)
class _CachedJwk:
    public_key: rsa.RSAPublicKey | ed25519.Ed25519PublicKey
    alg: str | None


class JwksKeyCache:
    """Thread-safe bounded JWKS cache with single-flight refresh and unknown-kid cooldown.

    # Rationale: A single-flight refresh lock paired with refresh_cooldown_seconds
    # prevents bogus-kid token floods from triggering unbounded IdP JWKS fetches.
    """

    def __init__(
        self,
        *,
        jwks_fetcher: Callable[[], Mapping[str, Any]] | None = None,
        initial_jwks: Mapping[str, Any] | None = None,
        ttl_seconds: float = 300.0,
        refresh_cooldown_seconds: float = 30.0,
        max_keys: int = 64,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if (
            isinstance(ttl_seconds, bool)
            or not isinstance(ttl_seconds, (int, float))
            or not math.isfinite(ttl_seconds)
            or ttl_seconds <= 0.0
        ):
            raise ValueError("ttl_seconds must be a finite positive number.")
        if (
            isinstance(refresh_cooldown_seconds, bool)
            or not isinstance(refresh_cooldown_seconds, (int, float))
            or not math.isfinite(refresh_cooldown_seconds)
            or refresh_cooldown_seconds < 0.0
        ):
            raise ValueError("refresh_cooldown_seconds must be a finite non-negative number.")
        if isinstance(max_keys, bool) or not isinstance(max_keys, int) or max_keys < 1:
            raise ValueError("max_keys must be an integer >= 1.")

        self._jwks_fetcher = jwks_fetcher
        self._ttl_seconds = float(ttl_seconds)
        self._refresh_cooldown_seconds = float(refresh_cooldown_seconds)
        self._max_keys = max_keys
        self._clock = clock
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._keys: dict[str, _CachedJwk] = {}
        self._expires_at = float("-inf")
        self._last_refresh_at = float("-inf")
        self._has_loaded = False
        self._refreshing = False
        self._refresh_count = 0

        if initial_jwks is not None:
            self.update_from_jwks(initial_jwks)

    @property
    def refresh_count(self) -> int:
        """Number of times jwks_fetcher has been invoked."""
        with self._lock:
            return self._refresh_count

    def _parse_jwks_doc(self, jwks: Mapping[str, Any]) -> dict[str, _CachedJwk]:
        if not isinstance(jwks, Mapping):
            raise JwtVerificationError("JWKS document must be a JSON object.")
        raw_keys = jwks.get("keys")
        if not isinstance(raw_keys, list):
            raise JwtVerificationError("JWKS document missing 'keys' list.")
        parsed: dict[str, _CachedJwk] = {}
        for item in raw_keys:
            if not isinstance(item, Mapping):
                continue
            kid, public_key, alg = _parse_jwk_entry(item)
            if len(parsed) >= self._max_keys and kid not in parsed:
                raise JwtVerificationError(f"JWKS exceeds max_keys limit of {self._max_keys}.")
            parsed[kid] = _CachedJwk(public_key=public_key, alg=alg)
        return parsed

    def update_from_jwks(self, jwks: Mapping[str, Any]) -> int:
        """Parse and atomically replace cached keys from a JWKS document."""
        parsed = self._parse_jwks_doc(jwks)
        with self._lock:
            now = self._clock()
            self._keys = parsed
            self._expires_at = now + self._ttl_seconds
            self._last_refresh_at = now
            self._has_loaded = True
            return len(parsed)

    def get_key(self, kid: str) -> tuple[rsa.RSAPublicKey | ed25519.Ed25519PublicKey, str | None]:
        """Look up a cached key by kid, triggering at most one single-flight refresh if needed."""
        _require_cryptography()
        clean_kid = kid.strip() if isinstance(kid, str) else ""
        if not clean_kid:
            raise JwtVerificationError("JWT header missing required non-empty 'kid'.")

        while True:
            with self._cond:
                now = self._clock()
                is_expired = now >= self._expires_at
                cached = self._keys.get(clean_kid)
                if not is_expired and cached is not None:
                    return cached.public_key, cached.alg

                if self._jwks_fetcher is None:
                    if is_expired and self._has_loaded:
                        raise JwtVerificationError("JWKS cache has expired.")
                    raise JwtVerificationError(f"Unknown JWT key id {clean_kid!r}.")

                if self._refreshing:
                    self._cond.wait()
                    cached_after = self._keys.get(clean_kid)
                    if self._clock() < self._expires_at and cached_after is not None:
                        return cached_after.public_key, cached_after.alg
                    if self._clock() - self._last_refresh_at < self._refresh_cooldown_seconds:
                        raise JwtVerificationError(f"Unknown or unavailable JWT key id {clean_kid!r}.")
                    continue

                if self._has_loaded and (now - self._last_refresh_at) < self._refresh_cooldown_seconds:
                    raise JwtVerificationError(
                        f"JWT key id {clean_kid!r} not found and JWKS refresh cooldown is active."
                    )

                self._refreshing = True
                self._last_refresh_at = now
                self._has_loaded = True
                self._refresh_count += 1
                fetcher = self._jwks_fetcher

            refreshed_keys: dict[str, _CachedJwk] | None = None
            fetch_error: Exception | None = None
            try:
                doc = fetcher()
                refreshed_keys = self._parse_jwks_doc(doc)
            except Exception as exc:
                fetch_error = exc

            with self._cond:
                try:
                    if refreshed_keys is not None:
                        self._keys = refreshed_keys
                        self._expires_at = self._clock() + self._ttl_seconds
                finally:
                    self._refreshing = False
                    self._cond.notify_all()

                if fetch_error is not None:
                    if isinstance(fetch_error, JwtVerificationError):
                        raise fetch_error
                    raise JwtVerificationError(f"Failed to refresh JWKS: {fetch_error}") from fetch_error

                found = self._keys.get(clean_kid)
                if found is None:
                    raise JwtVerificationError(f"Unknown JWT key id {clean_kid!r}.")
                return found.public_key, found.alg


def _require_non_empty_str_claim(payload: Mapping[str, Any], name: str) -> str:
    value = payload.get(name)
    if not isinstance(value, str) or not value.strip():
        raise JwtVerificationError(f"JWT missing required non-empty {name!r} claim.")
    return value


def verify_rfc9068_jwt(
    token: str,
    *,
    jwks_cache: JwksKeyCache,
    issuer: str,
    audience: str,
    leeway_seconds: int = 30,
    max_ttl_seconds: int = 300,
    require_org_id: bool = True,
    expected_cert_thumbprint: str | None = None,
    revoked_jtis: Iterable[str] | None = None,
    is_jti_revoked: Callable[[str], bool] | None = None,
    now_ts: float | None = None,
) -> OidcJwtClaims:
    """Verify an asymmetric RFC 9068 OAuth 2.0 JWT access token (at+jwt).

    # Rationale: Pins typ to at+jwt / application/at+jwt, restricts alg to RS256/EdDSA,
    # rejects header key-injection parameters (jku, jwk, x5u, x5c, crit) per RFC 8725,
    # verifies the signature before trusting payload claims, enforces all 7 required
    # RFC 9068 Section 2.2 claims, bounds exp - iat, and supports RFC 8705 mTLS
    # cnf.x5t#S256 sender-constraining.
    """
    _require_cryptography()

    if not isinstance(issuer, str) or not issuer:
        raise JwtVerificationError("Expected issuer must be a non-empty string.")
    if not isinstance(audience, str) or not audience:
        raise JwtVerificationError("Expected audience must be a non-empty string.")
    if isinstance(leeway_seconds, bool) or not isinstance(leeway_seconds, int) or leeway_seconds < 0:
        raise JwtVerificationError("JWT leeway_seconds must be a non-negative integer.")
    if isinstance(max_ttl_seconds, bool) or not isinstance(max_ttl_seconds, int) or max_ttl_seconds <= 0:
        raise JwtVerificationError("JWT max_ttl_seconds must be a positive integer.")
    if not isinstance(token, str) or not token:
        raise JwtVerificationError("JWT token must be a non-empty string.")
    if len(token) > _MAX_JWT_LENGTH:
        raise JwtVerificationError(f"JWT token exceeds maximum length of {_MAX_JWT_LENGTH} characters.")

    parts = token.split(".")
    if len(parts) != 3 or not all(parts):
        raise JwtVerificationError("JWT must have exactly three non-empty dot-separated segments.")
    header_b64, payload_b64, signature_b64 = parts

    header = _decode_json_object(_b64url_decode(header_b64, "header"), "header")
    forbidden_present = [name for name in _RFC8725_FORBIDDEN_HEADERS if name in header]
    if forbidden_present:
        raise JwtVerificationError(
            f"Forbidden JWT header parameter(s) present: {', '.join(sorted(forbidden_present))}."
        )

    typ = header.get("typ")
    if not isinstance(typ, str) or typ.lower() not in _RFC9068_ALLOWED_TYPS:
        raise JwtVerificationError(
            f"Invalid JWT typ {typ!r}; expected 'at+jwt' or 'application/at+jwt'."
        )

    alg = header.get("alg")
    if not isinstance(alg, str) or alg not in _RFC9068_ALLOWED_ALGS:
        raise JwtVerificationError(
            f"Unsupported JWT algorithm {alg!r}; only 'RS256' and 'EdDSA' are accepted."
        )

    kid = header.get("kid")
    if not isinstance(kid, str) or not kid.strip():
        raise JwtVerificationError("JWT header missing required non-empty 'kid'.")

    public_key, jwk_alg = jwks_cache.get_key(kid)
    if jwk_alg is not None and jwk_alg != alg:
        raise JwtVerificationError(
            f"JWT algorithm {alg!r} does not match JWK algorithm {jwk_alg!r}."
        )

    actual_signature = _b64url_decode(signature_b64, "signature")
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    try:
        if alg == "RS256":
            if not isinstance(public_key, rsa.RSAPublicKey):
                raise JwtVerificationError("RS256 JWT requires an RSA public key.")
            public_key.verify(actual_signature, signing_input, padding.PKCS1v15(), SHA256())
        else:
            if not isinstance(public_key, ed25519.Ed25519PublicKey):
                raise JwtVerificationError("EdDSA JWT requires an Ed25519 public key.")
            public_key.verify(actual_signature, signing_input)
    except InvalidSignature as exc:
        raise JwtVerificationError("Invalid JWT signature.") from exc

    payload = _decode_json_object(_b64url_decode(payload_b64, "payload"), "payload")
    now = time.time() if now_ts is None else now_ts

    claim_issuer = _require_non_empty_str_claim(payload, "iss")
    if claim_issuer != issuer:
        raise JwtVerificationError(f"JWT issuer mismatch: got {claim_issuer!r}, expected {issuer!r}.")

    if "exp" not in payload or payload["exp"] is None:
        raise JwtVerificationError("JWT missing required 'exp' claim.")
    exp_num = _parse_numeric_claim(payload["exp"], "exp")
    if exp_num <= now - leeway_seconds:
        raise JwtVerificationError("JWT has expired.")

    if "iat" not in payload or payload["iat"] is None:
        raise JwtVerificationError("JWT missing required 'iat' claim.")
    iat_num = _parse_numeric_claim(payload["iat"], "iat")
    if iat_num > now + leeway_seconds:
        raise JwtVerificationError("JWT 'iat' claim is in the future.")
    if exp_num <= iat_num:
        raise JwtVerificationError("JWT 'exp' must be greater than 'iat'.")
    if (exp_num - iat_num) > max_ttl_seconds:
        raise JwtVerificationError(
            f"JWT lifetime exceeds maximum allowed TTL of {max_ttl_seconds} seconds."
        )

    not_before: int | None = None
    if "nbf" in payload and payload["nbf"] is not None:
        nbf_num = _parse_numeric_claim(payload["nbf"], "nbf")
        if nbf_num > now + leeway_seconds:
            raise JwtVerificationError("JWT is not yet valid.")
        not_before = int(nbf_num)

    if "aud" not in payload or payload["aud"] is None:
        raise JwtVerificationError("JWT missing required 'aud' claim.")
    audiences = _parse_str_list_claim(payload["aud"], "aud")
    if not audiences or audience not in audiences:
        raise JwtVerificationError(f"JWT audience mismatch: expected {audience!r}.")

    subject = _require_non_empty_str_claim(payload, "sub")
    client_id = _require_non_empty_str_claim(payload, "client_id")
    jti = _require_non_empty_str_claim(payload, "jti")

    if revoked_jtis is not None:
        revoked_set = revoked_jtis if isinstance(revoked_jtis, (set, frozenset)) else frozenset(revoked_jtis)
        if jti in revoked_set:
            raise JwtVerificationError(f"JWT jti {jti!r} has been revoked.")
    if is_jti_revoked is not None and bool(is_jti_revoked(jti)):
        raise JwtVerificationError(f"JWT jti {jti!r} has been revoked.")

    org_id = _parse_optional_str_claim(payload, "org_id").strip()
    if require_org_id and not org_id:
        raise JwtVerificationError("JWT missing required 'org_id' claim.")

    team_id = _parse_optional_str_claim(payload, "team_id").strip()
    project_id = _parse_optional_str_claim(payload, "project_id").strip()

    cnf_x5t_s256 = ""
    raw_cnf = payload.get("cnf")
    if raw_cnf is not None:
        if not isinstance(raw_cnf, Mapping):
            raise JwtVerificationError("JWT 'cnf' claim must be a JSON object.")
        raw_thumbprint = raw_cnf.get("x5t#S256")
        if raw_thumbprint is not None:
            if not isinstance(raw_thumbprint, str):
                raise JwtVerificationError("JWT 'cnf.x5t#S256' claim must be a string.")
            cnf_x5t_s256 = raw_thumbprint

    if expected_cert_thumbprint is not None:
        if not isinstance(expected_cert_thumbprint, str) or not expected_cert_thumbprint.strip():
            raise JwtVerificationError("expected_cert_thumbprint must be a non-empty string.")
        if not cnf_x5t_s256 or not hmac.compare_digest(cnf_x5t_s256, expected_cert_thumbprint):
            raise JwtVerificationError("JWT mTLS certificate thumbprint (cnf.x5t#S256) mismatch.")

    return OidcJwtClaims(
        subject=subject,
        issuer=claim_issuer,
        audience=audiences,
        expires_at=int(exp_num),
        not_before=not_before,
        org_id=org_id,
        team_id=team_id,
        roles=_parse_str_list_claim(payload.get("roles"), "roles"),
        raw=dict(payload),
        project_id=project_id,
        jti=jti,
        client_id=client_id,
        iat=int(iat_num),
        cnf_x5t_s256=cnf_x5t_s256,
    )
