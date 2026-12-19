"""Tamper-evident SHA-256 and HMAC-SHA256 hash-chained audit log helpers."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import time
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from minusgateway.security import scrub_structure

GENESIS_HASH = "0" * 64
_REQUIRED_ENTRY_KEYS = ("prev_hash", "entry_hash", "ts", "actor", "action", "target", "detail_json")


def _validate_hmac_key(hmac_key: bytes | None) -> bytes | None:
    if hmac_key is None:
        return None
    if not isinstance(hmac_key, (bytes, bytearray)) or len(hmac_key) == 0:
        raise ValueError("hmac_key must be non-empty bytes or None.")
    return bytes(hmac_key)


def _validate_timestamp(ts: float | int) -> float:
    if isinstance(ts, bool) or not isinstance(ts, (int, float)):
        raise ValueError("ts must be a finite int or float.")
    ts_float = float(ts)
    if not math.isfinite(ts_float):
        raise ValueError("ts must be a finite number.")
    return ts_float


def compute_audit_hash(
    *,
    prev_hash: str,
    ts: float,
    actor: str,
    action: str,
    target: str,
    detail_json: str,
    hmac_key: bytes | None = None,
) -> str:
    """Compute SHA-256 or HMAC-SHA256 digest over canonical JSON array of audit fields."""
    key_bytes = _validate_hmac_key(hmac_key)
    ts_float = _validate_timestamp(ts)
    for field_name, value in (
        ("prev_hash", prev_hash),
        ("actor", actor),
        ("action", action),
        ("target", target),
        ("detail_json", detail_json),
    ):
        if not isinstance(value, str):
            raise ValueError(f"{field_name} must be a string.")

    canonical = json.dumps(
        [prev_hash, ts_float, actor, action, target, detail_json],
        ensure_ascii=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")

    if key_bytes is not None:
        return hmac.new(key_bytes, canonical, hashlib.sha256).hexdigest()
    return hashlib.sha256(canonical).hexdigest()


def prepare_audit_record(
    *,
    prev_hash: str,
    actor: str,
    action: str,
    target: str,
    detail: dict[str, Any] | None = None,
    known_secrets: Iterable[str] = (),
    hmac_key: bytes | None = None,
    ts: float | None = None,
) -> dict[str, Any]:
    """Scrub secrets from detail, serialize canonically, and compute the chained audit hash."""
    if not isinstance(prev_hash, str) or not prev_hash:
        raise ValueError("prev_hash must be a non-empty string.")
    if detail is not None and not isinstance(detail, dict):
        raise ValueError("detail must be a dict or None.")

    ts_float = _validate_timestamp(time.time() if ts is None else ts)
    scrubbed_detail = scrub_structure(detail or {}, known_secrets=known_secrets)
    detail_json = json.dumps(
        scrubbed_detail,
        sort_keys=True,
        ensure_ascii=True,
        separators=(",", ":"),
        allow_nan=False,
    )
    entry_hash = compute_audit_hash(
        prev_hash=prev_hash,
        ts=ts_float,
        actor=actor,
        action=action,
        target=target,
        detail_json=detail_json,
        hmac_key=hmac_key,
    )
    return {
        "ts": ts_float,
        "actor": actor,
        "action": action,
        "target": target,
        "detail_json": detail_json,
        "prev_hash": prev_hash,
        "entry_hash": entry_hash,
    }


def verify_audit_chain(
    entries: Sequence[Mapping[str, Any]],
    *,
    hmac_key: bytes | None = None,
) -> tuple[bool, int | None]:
    """Verify hash-chain continuity and entry digests; return (True, None) or (False, index)."""
    key_bytes = _validate_hmac_key(hmac_key)
    expected_prev = GENESIS_HASH

    for idx, entry in enumerate(entries):
        if not isinstance(entry, Mapping):
            return False, idx
        if any(key not in entry for key in _REQUIRED_ENTRY_KEYS):
            return False, idx

        prev_hash = entry["prev_hash"]
        entry_hash = entry["entry_hash"]
        ts = entry["ts"]
        actor = entry["actor"]
        action = entry["action"]
        target = entry["target"]
        detail_json = entry["detail_json"]

        if not all(
            isinstance(v, str)
            for v in (prev_hash, entry_hash, actor, action, target, detail_json)
        ):
            return False, idx
        if isinstance(ts, bool) or not isinstance(ts, (int, float)) or not math.isfinite(float(ts)):
            return False, idx
        if not hmac.compare_digest(prev_hash, expected_prev):
            return False, idx

        expected_hash = compute_audit_hash(
            prev_hash=prev_hash,
            ts=float(ts),
            actor=actor,
            action=action,
            target=target,
            detail_json=detail_json,
            hmac_key=key_bytes,
        )
        if not hmac.compare_digest(entry_hash, expected_hash):
            return False, idx
        expected_prev = entry_hash

    return True, None
