"""Fail-closed compliance tagging, policy filtering, and request header parsing."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

COMPLIANCE_HEADER_NAME = "X-MinusGateway-Compliance"
_COMPLIANCE_HEADER_LOWER = COMPLIANCE_HEADER_NAME.lower()


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


@dataclass(frozen=True)
class AccountComplianceTags:
    """Compliance metadata attached to a provider account."""

    zero_data_retention: bool = False
    no_training: bool = False
    region: str = "global"
    tier: str = "standard"


@dataclass(frozen=True)
class CompliancePolicy:
    """Active compliance constraints required for target account selection."""

    require_zdr: bool = False
    require_no_training: bool = False
    allowed_regions: tuple[str, ...] | None = None
    deny_free_tier: bool = False


def _is_policy_active(policy: CompliancePolicy) -> bool:
    return (
        policy.require_zdr
        or policy.require_no_training
        or policy.allowed_regions is not None
        or policy.deny_free_tier
    )


def is_account_compliant(tags: AccountComplianceTags, policy: CompliancePolicy) -> bool:
    """Return True when tags satisfy every active constraint in policy."""
    if policy.require_zdr and not tags.zero_data_retention:
        return False
    if policy.require_no_training and not tags.no_training:
        return False
    if policy.deny_free_tier and tags.tier.strip().lower() == "free":
        return False
    if policy.allowed_regions is not None:
        allowed = {region.strip().lower() for region in policy.allowed_regions if region.strip()}
        account_region = tags.region.strip().lower()
        if not allowed or not account_region or account_region not in allowed:
            return False
    return True


def filter_targets_by_compliance(
    candidates: Sequence[tuple[str, str]],
    *,
    account_tags: Mapping[str, AccountComplianceTags],
    policy: CompliancePolicy,
) -> list[tuple[str, str]]:
    """Filter (account_id, model) pairs preserving order with fail-closed untagged handling."""
    if not _is_policy_active(policy):
        return list(candidates)

    filtered: list[tuple[str, str]] = []
    for account_id, model in candidates:
        tags = account_tags.get(account_id)
        if tags is None:
            continue
        if is_account_compliant(tags, policy):
            filtered.append((account_id, model))
    return filtered


def parse_compliance_header(headers: Mapping[str, str] | None) -> CompliancePolicy:
    """Parse optional X-MinusGateway-Compliance tokens into a CompliancePolicy.

    Recognized comma-separated tokens: "zdr", "no-training", "no-free", and "region=<value>".
    An empty "region=" token fails closed by setting allowed_regions=().
    """
    if not headers:
        return CompliancePolicy()

    raw_values = [
        value
        for name, value in headers.items()
        if isinstance(name, str) and name.strip().lower() == _COMPLIANCE_HEADER_LOWER and isinstance(value, str)
    ]
    if not raw_values:
        return CompliancePolicy()

    require_zdr = False
    require_no_training = False
    deny_free_tier = False
    region_constraint_seen = False
    regions: list[str] = []
    seen_regions: set[str] = set()

    for raw_value in raw_values:
        if _has_control_chars(raw_value):
            continue
        for token_raw in raw_value.split(","):
            token = token_raw.strip().lower()
            if not token:
                continue
            if token == "zdr":
                require_zdr = True
            elif token == "no-training":
                require_no_training = True
            elif token == "no-free":
                deny_free_tier = True
            elif token.startswith("region="):
                region_constraint_seen = True
                region_value = token[len("region=") :].strip()
                if region_value and region_value not in seen_regions:
                    seen_regions.add(region_value)
                    regions.append(region_value)

    return CompliancePolicy(
        require_zdr=require_zdr,
        require_no_training=require_no_training,
        allowed_regions=tuple(regions) if region_constraint_seen else None,
        deny_free_tier=deny_free_tier,
    )
