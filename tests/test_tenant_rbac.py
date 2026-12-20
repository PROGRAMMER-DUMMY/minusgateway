"""Unit tests for multi-tenant RBAC policy resolution and HS256 JWT verification."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from dataclasses import FrozenInstanceError

import pytest

from minusgateway.tenant_rbac import (
    EffectiveTenantPolicy,
    JwtVerificationError,
    OidcJwtClaims,
    Organization,
    Project,
    Team,
    TenantScopePolicy,
    map_claims_to_role,
    resolve_effective_policy,
    sign_hs256_jwt,
    verify_hs256_jwt,
)

_SECRET = "test-shared-secret-value-for-hs256"
_BASE_NOW = 1_700_000_000.0


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _forge_jwt(header: dict[str, object], payload: dict[str, object], secret: str = _SECRET) -> str:
    header_b64 = _b64url(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    payload_b64 = _b64url(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{header_b64}.{payload_b64}.{_b64url(sig)}"


def _base_payload(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "sub": "user-123",
        "iss": "https://idp.example.com",
        "aud": "minusgateway",
        "exp": int(_BASE_NOW) + 300,
        "nbf": int(_BASE_NOW) - 10,
        "org_id": "org-1",
        "team_id": "team-1",
        "roles": ["developer"],
    }
    payload.update(overrides)
    return payload


def test_dataclasses_are_frozen() -> None:
    policy = TenantScopePolicy(allowed_models=("gpt-4o",))
    org = Organization(org_id="org-1", name="Acme", policy=policy)
    team = Team(team_id="team-1", org_id="org-1", name="Platform", policy=policy)
    project = Project(project_id="proj-1", team_id="team-1", org_id="org-1", name="Search", policy=policy)
    effective = resolve_effective_policy(org=org, team=team, project=project)

    assert isinstance(effective, EffectiveTenantPolicy)
    with pytest.raises(FrozenInstanceError):
        policy.dlp_enabled = True  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        org.name = "Other"  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        team.name = "Other"  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        project.name = "Other"  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        effective.role = "admin"  # type: ignore[misc]


def test_resolve_effective_policy_validates_ownership_chain() -> None:
    org = Organization(org_id="org-1", name="Acme")
    wrong_org_team = Team(team_id="team-1", org_id="org-2", name="Platform")
    valid_project = Project(project_id="proj-1", team_id="team-1", org_id="org-1", name="Search")

    with pytest.raises(ValueError, match="belongs to org"):
        resolve_effective_policy(org=org, team=wrong_org_team, project=valid_project)

    valid_team = Team(team_id="team-1", org_id="org-1", name="Platform")
    wrong_team_project = Project(project_id="proj-1", team_id="team-2", org_id="org-1", name="Search")
    with pytest.raises(ValueError, match="belongs to team"):
        resolve_effective_policy(org=org, team=valid_team, project=wrong_team_project)

    wrong_org_project = Project(project_id="proj-1", team_id="team-1", org_id="org-2", name="Search")
    with pytest.raises(ValueError, match="belongs to org"):
        resolve_effective_policy(org=org, team=valid_team, project=wrong_org_project)


def test_resolve_effective_policy_unrestricted_defaults() -> None:
    org = Organization(org_id="org-1", name="Acme")
    team = Team(team_id="team-1", org_id="org-1", name="Platform")
    project = Project(project_id="proj-1", team_id="team-1", org_id="org-1", name="Search")

    effective = resolve_effective_policy(org=org, team=team, project=project)
    assert effective.org_id == "org-1"
    assert effective.team_id == "team-1"
    assert effective.project_id == "proj-1"
    assert effective.role == "inference"
    assert effective.allowed_models is None
    assert effective.allowed_providers is None
    assert effective.allowed_mcp_tools is None
    assert effective.rpm_limit is None
    assert effective.rpd_limit is None
    assert effective.max_tokens_budget is None
    assert effective.max_usd_budget is None
    assert effective.dlp_enabled is False


def test_resolve_effective_policy_intersects_allowlists_and_denies_disjoint() -> None:
    org = Organization(
        org_id="org-1",
        name="Acme",
        policy=TenantScopePolicy(
            allowed_models=("a", "b", "c", "a"),
            allowed_providers=("openai", "anthropic"),
            allowed_mcp_tools=("search",),
        ),
    )
    team = Team(
        team_id="team-1",
        org_id="org-1",
        name="Platform",
        policy=TenantScopePolicy(
            allowed_models=("b", "c", "d"),
            allowed_providers=None,
            allowed_mcp_tools=("calc",),
        ),
    )
    project = Project(
        project_id="proj-1",
        team_id="team-1",
        org_id="org-1",
        name="Search",
        policy=TenantScopePolicy(
            allowed_models=("c", "b", "e"),
            allowed_providers=("anthropic", "bedrock"),
            allowed_mcp_tools=None,
        ),
    )
    token_policy = TenantScopePolicy(allowed_models=("b", "z"))

    effective = resolve_effective_policy(
        org=org,
        team=team,
        project=project,
        token_policy=token_policy,
        role="admin",
    )
    assert effective.role == "admin"
    assert effective.allowed_models == ("b",)
    assert effective.allowed_providers == ("anthropic",)
    assert effective.allowed_mcp_tools == ()


def test_resolve_effective_policy_empty_parent_allowlist_stays_deny_all() -> None:
    org = Organization(org_id="org-1", name="Acme", policy=TenantScopePolicy(allowed_models=()))
    team = Team(team_id="team-1", org_id="org-1", name="Platform", policy=TenantScopePolicy(allowed_models=("a",)))
    project = Project(
        project_id="proj-1",
        team_id="team-1",
        org_id="org-1",
        name="Search",
        policy=TenantScopePolicy(allowed_models=("a", "b")),
    )

    effective = resolve_effective_policy(org=org, team=team, project=project)
    assert effective.allowed_models == ()


def test_resolve_effective_policy_numeric_caps_take_min_including_zero() -> None:
    org = Organization(
        org_id="org-1",
        name="Acme",
        policy=TenantScopePolicy(rpm_limit=100, rpd_limit=1000, max_tokens_budget=50_000, max_usd_budget=25.0),
    )
    team = Team(
        team_id="team-1",
        org_id="org-1",
        name="Platform",
        policy=TenantScopePolicy(rpm_limit=60, rpd_limit=None, max_tokens_budget=100_000, max_usd_budget=10.5),
    )
    project = Project(
        project_id="proj-1",
        team_id="team-1",
        org_id="org-1",
        name="Search",
        policy=TenantScopePolicy(rpm_limit=80, rpd_limit=500, max_tokens_budget=10_000, max_usd_budget=0.0),
    )
    token_policy = TenantScopePolicy(rpm_limit=0, max_usd_budget=5.0)

    effective = resolve_effective_policy(org=org, team=team, project=project, token_policy=token_policy)
    assert effective.rpm_limit == 0
    assert effective.rpd_limit == 500
    assert effective.max_tokens_budget == 10_000
    assert effective.max_usd_budget == 0.0


def test_resolve_effective_policy_dlp_or_cannot_be_disabled_by_child() -> None:
    org = Organization(org_id="org-1", name="Acme", policy=TenantScopePolicy(dlp_enabled=True))
    team = Team(team_id="team-1", org_id="org-1", name="Platform", policy=TenantScopePolicy(dlp_enabled=False))
    project = Project(
        project_id="proj-1",
        team_id="team-1",
        org_id="org-1",
        name="Search",
        policy=TenantScopePolicy(dlp_enabled=False),
    )
    token_policy = TenantScopePolicy(dlp_enabled=False)

    effective = resolve_effective_policy(org=org, team=team, project=project, token_policy=token_policy)
    assert effective.dlp_enabled is True


def test_sign_and_verify_hs256_round_trip() -> None:
    payload = _base_payload(roles=["viewer", "gateway_admin"], custom_claim="ok")
    token = sign_hs256_jwt(payload, secret=_SECRET)
    claims = verify_hs256_jwt(
        token,
        secret=_SECRET,
        issuer="https://idp.example.com",
        audience="minusgateway",
        now_ts=_BASE_NOW,
    )

    assert isinstance(claims, OidcJwtClaims)
    assert claims.subject == "user-123"
    assert claims.issuer == "https://idp.example.com"
    assert claims.audience == ("minusgateway",)
    assert claims.expires_at == int(_BASE_NOW) + 300
    assert claims.not_before == int(_BASE_NOW) - 10
    assert claims.org_id == "org-1"
    assert claims.team_id == "team-1"
    assert claims.roles == ("viewer", "gateway_admin")
    assert claims.raw["custom_claim"] == "ok"


def test_verify_hs256_rejects_empty_secret() -> None:
    with pytest.raises(JwtVerificationError, match="secret"):
        sign_hs256_jwt(_base_payload(), secret="")
    token = sign_hs256_jwt(_base_payload(), secret=_SECRET)
    with pytest.raises(JwtVerificationError, match="secret"):
        verify_hs256_jwt(token, secret="", now_ts=_BASE_NOW)


def test_verify_hs256_rejects_alg_none_and_rs256() -> None:
    alg_none_signed = _forge_jwt({"alg": "none", "typ": "JWT"}, _base_payload())
    with pytest.raises(JwtVerificationError, match="Unsupported JWT algorithm"):
        verify_hs256_jwt(alg_none_signed, secret=_SECRET, now_ts=_BASE_NOW)

    header_b64 = _b64url(json.dumps({"alg": "none", "typ": "JWT"}).encode("utf-8"))
    payload_b64 = _b64url(json.dumps(_base_payload()).encode("utf-8"))
    alg_none_empty_sig = f"{header_b64}.{payload_b64}."
    with pytest.raises(JwtVerificationError, match="three non-empty"):
        verify_hs256_jwt(alg_none_empty_sig, secret=_SECRET, now_ts=_BASE_NOW)

    alg_rs256 = _forge_jwt({"alg": "RS256", "typ": "JWT"}, _base_payload())
    with pytest.raises(JwtVerificationError, match="Unsupported JWT algorithm"):
        verify_hs256_jwt(alg_rs256, secret=_SECRET, now_ts=_BASE_NOW)


def test_verify_hs256_rejects_wrong_secret_and_tampered_payload() -> None:
    token = sign_hs256_jwt(_base_payload(), secret=_SECRET)
    with pytest.raises(JwtVerificationError, match="Invalid JWT signature"):
        verify_hs256_jwt(token, secret="wrong-secret", now_ts=_BASE_NOW)

    header_b64, _payload_b64, sig_b64 = token.split(".")
    tampered_payload_b64 = _b64url(json.dumps(_base_payload(roles=["admin"])).encode("utf-8"))
    with pytest.raises(JwtVerificationError, match="Invalid JWT signature"):
        verify_hs256_jwt(f"{header_b64}.{tampered_payload_b64}.{sig_b64}", secret=_SECRET, now_ts=_BASE_NOW)

    with pytest.raises(JwtVerificationError, match="Invalid JWT signature"):
        verify_hs256_jwt(f"{header_b64}.notjson.{sig_b64}", secret=_SECRET, now_ts=_BASE_NOW)


def test_verify_hs256_checks_exp_nbf_and_leeway() -> None:
    missing_exp = _base_payload()
    del missing_exp["exp"]
    with pytest.raises(JwtVerificationError, match="missing required 'exp'"):
        verify_hs256_jwt(sign_hs256_jwt(missing_exp, secret=_SECRET), secret=_SECRET, now_ts=_BASE_NOW)

    bool_exp = sign_hs256_jwt(_base_payload(exp=True), secret=_SECRET)
    with pytest.raises(JwtVerificationError, match="finite number"):
        verify_hs256_jwt(bool_exp, secret=_SECRET, now_ts=_BASE_NOW)

    expired_boundary = sign_hs256_jwt(_base_payload(exp=int(_BASE_NOW) - 30), secret=_SECRET)
    with pytest.raises(JwtVerificationError, match="expired"):
        verify_hs256_jwt(expired_boundary, secret=_SECRET, leeway_seconds=30, now_ts=_BASE_NOW)

    within_exp_leeway = sign_hs256_jwt(_base_payload(exp=int(_BASE_NOW) - 29), secret=_SECRET)
    claims = verify_hs256_jwt(within_exp_leeway, secret=_SECRET, leeway_seconds=30, now_ts=_BASE_NOW)
    assert claims.expires_at == int(_BASE_NOW) - 29

    premature = sign_hs256_jwt(_base_payload(nbf=int(_BASE_NOW) + 31), secret=_SECRET)
    with pytest.raises(JwtVerificationError, match="not yet valid"):
        verify_hs256_jwt(premature, secret=_SECRET, leeway_seconds=30, now_ts=_BASE_NOW)

    within_nbf_leeway = sign_hs256_jwt(_base_payload(nbf=int(_BASE_NOW) + 30), secret=_SECRET)
    claims_nbf = verify_hs256_jwt(within_nbf_leeway, secret=_SECRET, leeway_seconds=30, now_ts=_BASE_NOW)
    assert claims_nbf.not_before == int(_BASE_NOW) + 30

    with pytest.raises(JwtVerificationError, match="leeway_seconds"):
        verify_hs256_jwt(within_nbf_leeway, secret=_SECRET, leeway_seconds=-1, now_ts=_BASE_NOW)


def test_verify_hs256_checks_issuer_and_audience_str_or_list() -> None:
    token_str_aud = sign_hs256_jwt(_base_payload(aud="minusgateway"), secret=_SECRET)
    with pytest.raises(JwtVerificationError, match="issuer mismatch"):
        verify_hs256_jwt(token_str_aud, secret=_SECRET, issuer="https://other.example.com", now_ts=_BASE_NOW)
    with pytest.raises(JwtVerificationError, match="audience mismatch"):
        verify_hs256_jwt(token_str_aud, secret=_SECRET, audience="other-api", now_ts=_BASE_NOW)

    token_list_aud = sign_hs256_jwt(_base_payload(aud=["service-a", "minusgateway"]), secret=_SECRET)
    claims = verify_hs256_jwt(token_list_aud, secret=_SECRET, audience="minusgateway", now_ts=_BASE_NOW)
    assert claims.audience == ("service-a", "minusgateway")
    with pytest.raises(JwtVerificationError, match="audience mismatch"):
        verify_hs256_jwt(token_list_aud, secret=_SECRET, audience="service-b", now_ts=_BASE_NOW)

    token_bad_aud = sign_hs256_jwt(_base_payload(aud=["minusgateway", 123]), secret=_SECRET)
    with pytest.raises(JwtVerificationError, match="'aud' claim"):
        verify_hs256_jwt(token_bad_aud, secret=_SECRET, audience="minusgateway", now_ts=_BASE_NOW)


def test_verify_hs256_rejects_oversized_and_malformed_tokens() -> None:
    oversized = "a" * 8193
    with pytest.raises(JwtVerificationError, match="exceeds maximum length"):
        verify_hs256_jwt(oversized, secret=_SECRET, now_ts=_BASE_NOW)

    with pytest.raises(JwtVerificationError, match="three non-empty"):
        verify_hs256_jwt("only.two", secret=_SECRET, now_ts=_BASE_NOW)

    with pytest.raises(JwtVerificationError, match="Malformed base64url"):
        verify_hs256_jwt("bad+char.payload.sig", secret=_SECRET, now_ts=_BASE_NOW)

    non_obj_header = _b64url(b'["HS256"]')
    with pytest.raises(JwtVerificationError, match="JSON object"):
        verify_hs256_jwt(f"{non_obj_header}.payload.sig", secret=_SECRET, now_ts=_BASE_NOW)


def test_map_claims_to_role() -> None:
    base_claims = verify_hs256_jwt(
        sign_hs256_jwt(_base_payload(roles=["viewer"]), secret=_SECRET),
        secret=_SECRET,
        now_ts=_BASE_NOW,
    )
    assert map_claims_to_role(base_claims) == "inference"

    admin_claims = verify_hs256_jwt(
        sign_hs256_jwt(_base_payload(roles=["viewer", "admin"]), secret=_SECRET),
        secret=_SECRET,
        now_ts=_BASE_NOW,
    )
    assert map_claims_to_role(admin_claims) == "admin"

    gateway_admin_claims = verify_hs256_jwt(
        sign_hs256_jwt(_base_payload(roles=["gateway_admin"]), secret=_SECRET),
        secret=_SECRET,
        now_ts=_BASE_NOW,
    )
    assert map_claims_to_role(gateway_admin_claims) == "admin"

    no_role_claims = verify_hs256_jwt(
        sign_hs256_jwt(_base_payload(roles=[]), secret=_SECRET),
        secret=_SECRET,
        now_ts=_BASE_NOW,
    )
    assert map_claims_to_role(no_role_claims) == "inference"

    custom_role_claims = verify_hs256_jwt(
        sign_hs256_jwt(_base_payload(roles=["org_owner"]), secret=_SECRET),
        secret=_SECRET,
        now_ts=_BASE_NOW,
    )
    assert map_claims_to_role(custom_role_claims, admin_roles=(r for r in ("org_owner",))) == "admin"
    assert map_claims_to_role(admin_claims, admin_roles=("org_owner",)) == "inference"
