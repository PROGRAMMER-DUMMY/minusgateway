"""Tamper-evident SHA-256 and HMAC-SHA256 hash-chained audit log and RFC 9162 Merkle helpers."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from minusgateway.security import scrub_structure

GENESIS_HASH = "0" * 64
_REQUIRED_ENTRY_KEYS = ("prev_hash", "entry_hash", "ts", "actor", "action", "target", "detail_json")
_MERKLE_LEAF_PREFIX = b"\x00"
_MERKLE_NODE_PREFIX = b"\x01"
_SHA256_DIGEST_SIZE = 32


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


def _coerce_digest_bytes(value: bytes | str, *, field_name: str) -> bytes:
    if isinstance(value, bytes):
        if len(value) != _SHA256_DIGEST_SIZE:
            raise ValueError(f"{field_name} must be exactly {_SHA256_DIGEST_SIZE} bytes.")
        return value
    if isinstance(value, str):
        try:
            decoded = bytes.fromhex(value)
        except ValueError as exc:
            raise ValueError(f"{field_name} must be valid hex.") from exc
        if len(decoded) != _SHA256_DIGEST_SIZE:
            raise ValueError(f"{field_name} hex must decode to {_SHA256_DIGEST_SIZE} bytes.")
        return decoded
    raise ValueError(f"{field_name} must be bytes or hex str.")


def merkle_leaf_hash(payload: bytes) -> bytes:
    """Compute RFC 9162 domain-separated leaf hash SHA-256(0x00 || payload)."""
    if not isinstance(payload, bytes):
        raise ValueError("payload must be bytes.")
    return hashlib.sha256(_MERKLE_LEAF_PREFIX + payload).digest()


def merkle_node_hash(left: bytes, right: bytes) -> bytes:
    """Compute RFC 9162 domain-separated internal node hash SHA-256(0x01 || left || right)."""
    if not isinstance(left, bytes) or len(left) != _SHA256_DIGEST_SIZE:
        raise ValueError(f"left must be {_SHA256_DIGEST_SIZE} bytes.")
    if not isinstance(right, bytes) or len(right) != _SHA256_DIGEST_SIZE:
        raise ValueError(f"right must be {_SHA256_DIGEST_SIZE} bytes.")
    return hashlib.sha256(_MERKLE_NODE_PREFIX + left + right).digest()


def _largest_power_of_two_less_than(n: int) -> int:
    return 1 << ((n - 1).bit_length() - 1)


def compute_merkle_root(leaves: Sequence[bytes]) -> bytes:
    """Compute the RFC 9162 Merkle Tree Hash over raw leaf payloads."""
    count = len(leaves)
    if count == 0:
        return hashlib.sha256(b"").digest()
    if count == 1:
        return merkle_leaf_hash(leaves[0])
    split = _largest_power_of_two_less_than(count)
    left = compute_merkle_root(leaves[:split])
    right = compute_merkle_root(leaves[split:])
    return merkle_node_hash(left, right)


def _merkle_path(index: int, leaves: Sequence[bytes]) -> list[bytes]:
    count = len(leaves)
    if count <= 1:
        return []
    split = _largest_power_of_two_less_than(count)
    if index < split:
        return _merkle_path(index, leaves[:split]) + [compute_merkle_root(leaves[split:])]
    return _merkle_path(index - split, leaves[split:]) + [compute_merkle_root(leaves[:split])]


def merkle_inclusion_proof(leaves: Sequence[bytes], index: int) -> list[bytes]:
    """Build an RFC 9162 Merkle inclusion audit path for leaves[index]."""
    if isinstance(index, bool) or not isinstance(index, int):
        raise ValueError("index must be an int.")
    count = len(leaves)
    if count == 0 or index < 0 or index >= count:
        raise ValueError("index must be within [0, len(leaves)).")
    return _merkle_path(index, leaves)


def verify_merkle_inclusion_proof(
    leaf_payload: bytes,
    index: int,
    tree_size: int,
    proof: Sequence[bytes],
    expected_root: bytes,
) -> bool:
    """Verify an RFC 9162 inclusion proof against expected_root."""
    if isinstance(index, bool) or isinstance(tree_size, bool):
        return False
    if not isinstance(index, int) or not isinstance(tree_size, int):
        return False
    if tree_size <= 0 or index < 0 or index >= tree_size:
        return False
    if not isinstance(leaf_payload, bytes) or not isinstance(expected_root, bytes):
        return False
    if len(expected_root) != _SHA256_DIGEST_SIZE:
        return False
    if tree_size == 1:
        return len(proof) == 0 and hmac.compare_digest(
            merkle_leaf_hash(leaf_payload),
            expected_root,
        )

    fn = index
    sn = tree_size - 1
    current = merkle_leaf_hash(leaf_payload)
    for sibling in proof:
        if not isinstance(sibling, bytes) or len(sibling) != _SHA256_DIGEST_SIZE or sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            current = merkle_node_hash(sibling, current)
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            current = merkle_node_hash(current, sibling)
        fn >>= 1
        sn >>= 1
    return sn == 0 and hmac.compare_digest(current, expected_root)


@dataclass(frozen=True)
class SignedTreeHead:
    """Signed Merkle tree head checkpoint matching RFC 9162 metadata."""

    org_id: str
    tree_size: int
    root_hash: str
    issued_at: float
    key_id: str
    algorithm: str
    signature: str

    def canonical_bytes(self) -> bytes:
        """Serialize unsigned tree head fields deterministically for signing/verification."""
        return json.dumps(
            [
                self.org_id,
                self.tree_size,
                self.root_hash,
                self.issued_at,
                self.key_id,
                self.algorithm,
            ],
            ensure_ascii=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")


def sign_tree_head(
    *,
    org_id: str,
    tree_size: int,
    root_hash: bytes | str,
    hmac_key: bytes | None = None,
    kms_signer: Callable[[bytes], bytes] | None = None,
    key_id: str = "default",
    algorithm: str | None = None,
    issued_at: float | None = None,
) -> SignedTreeHead:
    """Sign a Merkle tree head using either HMAC-SHA256 or an injected KMS signer callable."""
    if not isinstance(org_id, str) or not org_id:
        raise ValueError("org_id must be a non-empty string.")
    if isinstance(tree_size, bool) or not isinstance(tree_size, int) or tree_size < 0:
        raise ValueError("tree_size must be a non-negative integer.")
    if not isinstance(key_id, str) or not key_id:
        raise ValueError("key_id must be a non-empty string.")
    if (hmac_key is None) == (kms_signer is None):
        raise ValueError("Provide exactly one of hmac_key or kms_signer.")

    root_hex = _coerce_digest_bytes(root_hash, field_name="root_hash").hex()
    ts_float = _validate_timestamp(time.time() if issued_at is None else issued_at)
    alg = algorithm if algorithm is not None else ("hmac-sha256" if hmac_key is not None else "kms")
    if not isinstance(alg, str) or not alg:
        raise ValueError("algorithm must be a non-empty string.")

    unsigned = SignedTreeHead(
        org_id=org_id,
        tree_size=tree_size,
        root_hash=root_hex,
        issued_at=ts_float,
        key_id=key_id,
        algorithm=alg,
        signature="",
    )
    message = unsigned.canonical_bytes()
    if hmac_key is not None:
        key_bytes = _validate_hmac_key(hmac_key)
        assert key_bytes is not None
        sig_bytes = hmac.new(key_bytes, message, hashlib.sha256).digest()
    else:
        assert kms_signer is not None
        sig_bytes = kms_signer(message)
        if not isinstance(sig_bytes, bytes) or len(sig_bytes) == 0:
            raise ValueError("kms_signer must return non-empty bytes.")

    return SignedTreeHead(
        org_id=org_id,
        tree_size=tree_size,
        root_hash=root_hex,
        issued_at=ts_float,
        key_id=key_id,
        algorithm=alg,
        signature=sig_bytes.hex(),
    )


def verify_tree_head(
    sth: SignedTreeHead,
    *,
    hmac_key: bytes | None = None,
    kms_verifier: Callable[[bytes, bytes], bool] | None = None,
) -> bool:
    """Verify a SignedTreeHead using either HMAC-SHA256 or an injected KMS verifier callable."""
    if not isinstance(sth, SignedTreeHead):
        return False
    if (hmac_key is None) == (kms_verifier is None):
        raise ValueError("Provide exactly one of hmac_key or kms_verifier.")
    try:
        _coerce_digest_bytes(sth.root_hash, field_name="root_hash")
        _validate_timestamp(sth.issued_at)
        sig_bytes = bytes.fromhex(sth.signature)
    except ValueError:
        return False
    if len(sig_bytes) == 0:
        return False

    message = sth.canonical_bytes()
    if hmac_key is not None:
        key_bytes = _validate_hmac_key(hmac_key)
        assert key_bytes is not None
        expected = hmac.new(key_bytes, message, hashlib.sha256).digest()
        return hmac.compare_digest(sig_bytes, expected)

    assert kms_verifier is not None
    return bool(kms_verifier(message, sig_bytes))


def build_worm_checkpoint_payload(
    sth: SignedTreeHead,
    *,
    metadata: Mapping[str, Any] | None = None,
    known_secrets: Iterable[str] = (),
    previous_root_hash: str | None = None,
) -> dict[str, Any]:
    """Construct a PII-free, secret-scrubbed WORM checkpoint payload from a SignedTreeHead."""
    payload: dict[str, Any] = {
        "org_id": sth.org_id,
        "tree_size": sth.tree_size,
        "root_hash": sth.root_hash,
        "issued_at": sth.issued_at,
        "key_id": sth.key_id,
        "algorithm": sth.algorithm,
        "signature": sth.signature,
    }
    if previous_root_hash is not None:
        payload["previous_root_hash"] = previous_root_hash
    if metadata is not None:
        payload["metadata"] = dict(metadata)
    scrubbed: dict[str, Any] = scrub_structure(
        payload,
        known_secrets=known_secrets,
        include_pii=True,
    )
    return scrubbed
