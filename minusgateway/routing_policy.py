"""Deterministic routing strategies, affinity hashing, loop detection, and complexity hints."""

from __future__ import annotations

import hashlib
import json
import math
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal, TypeGuard

SUPPORTED_ROUTING_STRATEGIES: tuple[str, ...] = (
    "headroom",
    "strict_priority",
    "free_then_paid",
    "cheapest_within_slo",
    "lowest_ewma_ttft",
)

RoutingStrategy = Literal[
    "headroom",
    "strict_priority",
    "free_then_paid",
    "cheapest_within_slo",
    "lowest_ewma_ttft",
]
RequestComplexity = Literal["simple", "standard", "complex"]

_COMPLEX_REASONING_EFFORTS = frozenset({"high", "xhigh", "medium"})
_LEADING_PREFIX_ROLES = frozenset({"system", "developer"})
_IMAGE_BLOCK_KEYS = frozenset({"image_url", "input_image", "image"})
_IMAGE_BLOCK_TYPES = frozenset({"image_url", "input_image", "image"})
_SCHEMA_CONTAINER_KEYS = (
    "items",
    "additionalProperties",
    "anyOf",
    "oneOf",
    "allOf",
    "prefixItems",
)
_SCHEMA_DEFS_KEYS = ("$defs", "definitions")
_MAX_SCHEMA_DEPTH = 16
_MAX_MEDIA_SCAN_DEPTH = 12


@dataclass(frozen=True)
class CandidateScoreMeta:
    """Immutable routing metadata for a single provider/model/account candidate."""

    account_id: str
    provider: str
    model: str
    priority: int = 1
    is_free_tier: bool = False
    estimated_cost_per_1m: float | None = None
    ewma_ttft_ms: float | None = None
    headroom_score: float = 0.0


def _canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _is_sequence_value(value: Any) -> TypeGuard[Sequence[Any]]:
    return isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray))


def _finite_float_or_none(value: float | None) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    converted = float(value)
    if not math.isfinite(converted):
        return None
    return converted


def _normalize_ttft_ms(value: float | None) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    converted = float(value)
    if math.isnan(converted) or converted == float("-inf"):
        return None
    return converted


def _safe_headroom(value: float) -> float:
    converted = _finite_float_or_none(value)
    if converted is None:
        return float("-inf")
    return converted


def _rendezvous_digest(affinity_key: str, candidate: CandidateScoreMeta) -> bytes:
    material = f"{affinity_key}|{candidate.account_id}|{candidate.provider}|{candidate.model}"
    return hashlib.sha256(material.encode("utf-8")).digest()


def _is_slo_violating(candidate: CandidateScoreMeta, max_ttft_ms: float | None) -> bool:
    if max_ttft_ms is None:
        return False
    ttft = _normalize_ttft_ms(candidate.ewma_ttft_ms)
    return ttft is not None and ttft > max_ttft_ms


def _sort_key_for_strategy(
    candidate: CandidateScoreMeta,
    strategy: str,
    max_ttft_ms: float | None,
) -> tuple[Any, ...]:
    headroom = _safe_headroom(candidate.headroom_score)
    identity = (candidate.priority, candidate.account_id, candidate.provider, candidate.model)
    if strategy == "headroom":
        return (-headroom, *identity)
    if strategy == "strict_priority":
        return (candidate.priority, -headroom, candidate.account_id, candidate.provider, candidate.model)
    if strategy == "free_then_paid":
        return (
            0 if candidate.is_free_tier else 1,
            candidate.priority,
            -headroom,
            candidate.account_id,
            candidate.provider,
            candidate.model,
        )
    if strategy == "cheapest_within_slo":
        ttft = _normalize_ttft_ms(candidate.ewma_ttft_ms)
        if max_ttft_ms is not None and ttft is not None and ttft > max_ttft_ms:
            return (1, 0, ttft, -headroom, *identity)
        cost = _finite_float_or_none(candidate.estimated_cost_per_1m)
        return (
            0,
            0 if cost is not None else 1,
            cost if cost is not None else 0.0,
            -headroom,
            *identity,
        )
    if strategy == "lowest_ewma_ttft":
        ttft = _normalize_ttft_ms(candidate.ewma_ttft_ms)
        if ttft is not None:
            return (0, ttft, -headroom, *identity)
        return (1, 0.0, -headroom, *identity)
    raise ValueError(
        f"Unsupported routing strategy: {strategy!r}. Expected one of {SUPPORTED_ROUTING_STRATEGIES}."
    )


def _eligible_affinity_indices(
    ranked: list[CandidateScoreMeta],
    strategy: str,
    max_ttft_ms: float | None,
) -> list[int]:
    top = ranked[0]
    if strategy == "strict_priority":
        return [idx for idx, candidate in enumerate(ranked) if candidate.priority == top.priority]
    if strategy == "free_then_paid":
        return [idx for idx, candidate in enumerate(ranked) if candidate.is_free_tier == top.is_free_tier]
    if strategy == "cheapest_within_slo":
        top_violates = _is_slo_violating(top, max_ttft_ms)
        return [
            idx
            for idx, candidate in enumerate(ranked)
            if _is_slo_violating(candidate, max_ttft_ms) == top_violates
        ]
    return list(range(len(ranked)))


def rank_candidates(
    candidates: Sequence[CandidateScoreMeta],
    *,
    strategy: str = "headroom",
    max_ttft_ms: float | None = None,
    affinity_key: str | None = None,
) -> list[CandidateScoreMeta]:
    """Deterministically rank routing candidates without mutating the input sequence.

    Strategies:
    - "headroom": headroom_score descending, then priority ascending.
    - "strict_priority": priority ascending, then headroom_score descending.
    - "free_then_paid": is_free_tier True before False, then priority ascending,
      then headroom_score descending.
    - "cheapest_within_slo": candidates with ewma_ttft_ms None or <= max_ttft_ms
      (when max_ttft_ms is set) come first ordered by estimated_cost_per_1m ascending
      (None after known costs) and headroom_score descending; SLO-violating candidates
      follow ordered by ewma_ttft_ms ascending.
    - "lowest_ewma_ttft": candidates with known ewma_ttft_ms sorted ascending, followed
      by cold candidates (None) sorted by headroom_score descending.

    All strategies use deterministic tie-breaks on priority, account_id, provider, and model.

    When affinity_key is non-empty after stripping whitespace, rendezvous hashing (SHA-256
    of "{affinity_key}|{account_id}|{provider}|{model}") pins the highest-scoring eligible
    candidate to index 0 while preserving the strategy ordering for fallback entries:
    - For "strict_priority", pinning is restricted to candidates sharing the lowest priority.
    - For "free_then_paid", pinning is restricted to candidates sharing the top is_free_tier
      tier so affinity never jumps from free to paid.
    - For "cheapest_within_slo", pinning is restricted to the top candidate's SLO bucket so
      affinity does not promote an SLO-violating candidate ahead of a within-SLO candidate.
    - For "headroom" and "lowest_ewma_ttft", all supplied candidates are eligible.
    """
    if not isinstance(strategy, str):
        raise ValueError(
            f"Unsupported routing strategy: {strategy!r}. Expected one of {SUPPORTED_ROUTING_STRATEGIES}."
        )
    normalized_strategy = strategy.strip().lower()
    if normalized_strategy not in SUPPORTED_ROUTING_STRATEGIES:
        raise ValueError(
            f"Unsupported routing strategy: {strategy!r}. Expected one of {SUPPORTED_ROUTING_STRATEGIES}."
        )
    validated_max_ttft: float | None = None
    if max_ttft_ms is not None:
        if (
            isinstance(max_ttft_ms, bool)
            or not isinstance(max_ttft_ms, (int, float))
            or not math.isfinite(max_ttft_ms)
            or max_ttft_ms < 0.0
        ):
            raise ValueError("max_ttft_ms must be a finite non-negative number or None.")
        validated_max_ttft = float(max_ttft_ms)

    if not candidates:
        return []

    ranked = sorted(
        candidates,
        key=lambda candidate: _sort_key_for_strategy(
            candidate,
            normalized_strategy,
            validated_max_ttft,
        ),
    )

    normalized_affinity = affinity_key.strip() if isinstance(affinity_key, str) else ""
    if not normalized_affinity or len(ranked) == 1:
        return ranked

    eligible_indices = _eligible_affinity_indices(ranked, normalized_strategy, validated_max_ttft)
    if len(eligible_indices) <= 1:
        return ranked

    winner_idx = max(
        eligible_indices,
        key=lambda idx: (_rendezvous_digest(normalized_affinity, ranked[idx]), -idx),
    )
    if winner_idx == 0:
        return ranked
    return [ranked[winner_idx], *ranked[:winner_idx], *ranked[winner_idx + 1 :]]


def compute_affinity_key(
    payload: Mapping[str, Any],
    *,
    session_id: str | None = None,
    tenant_id: str = "",
) -> str | None:
    """Compute a privacy-preserving cache/routing affinity key for a request payload.

    When session_id is non-empty after stripping whitespace, returns "sess:<sha256[:24]>"
    so raw session identifiers are never exposed in logs or cache keys. Otherwise extracts
    leading system/developer messages and payload.get("tools"), serializes them as canonical
    sorted-key JSON, and returns "pfx:<sha256[:24]>" when non-empty, else None.

    When tenant_id is non-empty after stripping whitespace, it salts the SHA-256 input
    so distinct tenants never collide or poison each other's session/prefix affinity.
    """
    tenant_salt = tenant_id.strip() if isinstance(tenant_id, str) else ""
    salt_prefix = f"tenant:{tenant_salt}\x00" if tenant_salt else ""

    if isinstance(session_id, str):
        cleaned_session = session_id.strip()
        if cleaned_session:
            return f"sess:{_sha256_hex(f'{salt_prefix}{cleaned_session}')[:24]}"

    leading_messages: list[Mapping[str, Any]] = []
    messages = payload.get("messages")
    if _is_sequence_value(messages):
        for message in messages:
            if not isinstance(message, Mapping):
                break
            role = message.get("role")
            if isinstance(role, str) and role.strip().lower() in _LEADING_PREFIX_ROLES:
                leading_messages.append(message)
            else:
                break

    tools = payload.get("tools")
    has_tools = (
        (_is_sequence_value(tools) and len(tools) > 0)
        or (isinstance(tools, Mapping) and len(tools) > 0)
    )

    if not leading_messages and not has_tools:
        return None

    prefix_doc: dict[str, Any] = {}
    if leading_messages:
        prefix_doc["leading_messages"] = leading_messages
    if has_tools:
        prefix_doc["tools"] = tools

    return f"pfx:{_sha256_hex(f'{salt_prefix}{_canonical_json(prefix_doc)}')[:24]}"


def _normalize_tool_arguments(raw_args: Any) -> Any:
    if isinstance(raw_args, str):
        stripped = raw_args.strip()
        if stripped.startswith(("{", "[")):
            try:
                return json.loads(stripped)
            except (TypeError, ValueError):
                return raw_args
    return raw_args


def _extract_last_tool_call(message: Mapping[str, Any]) -> dict[str, Any] | None:
    tool_calls = message.get("tool_calls")
    if _is_sequence_value(tool_calls) and len(tool_calls) > 0:
        last_call = tool_calls[-1]
        if isinstance(last_call, Mapping):
            fn = last_call.get("function")
            if isinstance(fn, Mapping):
                return {
                    "kind": "tool_call",
                    "name": fn.get("name"),
                    "arguments": _normalize_tool_arguments(fn.get("arguments")),
                }
            raw_args = last_call.get("arguments")
            if raw_args is None and "input" in last_call:
                raw_args = last_call.get("input")
            elif raw_args is None and "args" in last_call:
                raw_args = last_call.get("args")
            return {
                "kind": "tool_call",
                "name": last_call.get("name"),
                "arguments": _normalize_tool_arguments(raw_args),
            }

    function_call = message.get("function_call")
    if isinstance(function_call, Mapping):
        return {
            "kind": "tool_call",
            "name": function_call.get("name"),
            "arguments": _normalize_tool_arguments(function_call.get("arguments")),
        }
    return None


@dataclass(slots=True)
class _SessionWindow:
    events: deque[tuple[float, str]]
    counts: dict[str, int]


def _decrement_fingerprint_count(counts: dict[str, int], fingerprint: str) -> None:
    remaining = counts.get(fingerprint, 0) - 1
    if remaining <= 0:
        counts.pop(fingerprint, None)
    else:
        counts[fingerprint] = remaining


class SessionLoopDetector:
    """Thread-safe bounded LRU sliding-window detector for repeated agent turns.

    Scoped by (tenant_id, session_id) with a bounded per-session deque and incremental
    fingerprint count map for amortized O(1) checks under lock. Only SHA-256 hex
    fingerprints and monotonic timestamps are retained in memory; raw message or tool
    argument text is never stored.
    """

    def __init__(
        self,
        *,
        max_repeats: int = 4,
        window_seconds: float = 60.0,
        max_sessions: int = 1024,
        max_events_per_session: int = 256,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if isinstance(max_repeats, bool) or not isinstance(max_repeats, int) or max_repeats < 1:
            raise ValueError("max_repeats must be an integer >= 1.")
        if (
            isinstance(window_seconds, bool)
            or not isinstance(window_seconds, (int, float))
            or not math.isfinite(window_seconds)
            or window_seconds < 0.0
        ):
            raise ValueError("window_seconds must be a finite non-negative number.")
        if isinstance(max_sessions, bool) or not isinstance(max_sessions, int) or max_sessions < 0:
            raise ValueError("max_sessions must be an integer >= 0.")
        if (
            isinstance(max_events_per_session, bool)
            or not isinstance(max_events_per_session, int)
            or max_events_per_session < 1
        ):
            raise ValueError("max_events_per_session must be an integer >= 1.")

        self._max_repeats = max_repeats
        self._window_seconds = float(window_seconds)
        self._max_sessions = max_sessions
        self._max_events_per_session = max_events_per_session
        self._clock = clock
        self._lock = threading.Lock()
        self._sessions: OrderedDict[tuple[str, str], _SessionWindow] = OrderedDict()

    @staticmethod
    def compute_turn_fingerprint(payload: Mapping[str, Any]) -> str:
        """Return a SHA-256 hex digest of the last message or last tool call name+args."""
        messages = payload.get("messages")
        target: Any
        if _is_sequence_value(messages) and len(messages) > 0:
            last_message = messages[-1]
            if isinstance(last_message, Mapping):
                tool_call = _extract_last_tool_call(last_message)
                target = tool_call if tool_call is not None else {"kind": "message", "message": last_message}
            else:
                target = {"kind": "message", "message": last_message}
        elif "input" in payload:
            raw_input = payload.get("input")
            if _is_sequence_value(raw_input) and len(raw_input) > 0:
                target = {"kind": "input", "item": raw_input[-1]}
            else:
                target = {"kind": "input", "item": raw_input}
        else:
            target = {"kind": "empty"}
        return _sha256_hex(_canonical_json(target))

    def check_and_record(
        self,
        session_key: str,
        fingerprint: str,
        *,
        tenant_id: str = "",
    ) -> tuple[bool, int]:
        """Record a turn fingerprint for (tenant_id, session_key) and return (is_loop, repeat_count)."""
        clean_tenant = tenant_id.strip() if isinstance(tenant_id, str) else ""
        scoped_key = (clean_tenant, session_key)
        with self._lock:
            now = self._clock()
            if self._max_sessions == 0:
                return (1 >= self._max_repeats, 1)

            window = self._sessions.get(scoped_key)
            if window is not None:
                while window.events and (now - window.events[0][0]) >= self._window_seconds:
                    _, expired_fp = window.events.popleft()
                    _decrement_fingerprint_count(window.counts, expired_fp)
                while len(window.events) >= self._max_events_per_session:
                    _, evicted_fp = window.events.popleft()
                    _decrement_fingerprint_count(window.counts, evicted_fp)
                self._sessions.move_to_end(scoped_key)
            else:
                window = _SessionWindow(events=deque(), counts={})
                self._sessions[scoped_key] = window

            window.events.append((now, fingerprint))
            repeat_count = window.counts.get(fingerprint, 0) + 1
            window.counts[fingerprint] = repeat_count

            while len(self._sessions) > self._max_sessions:
                self._sessions.popitem(last=False)

            return (repeat_count >= self._max_repeats, repeat_count)


def _extract_reasoning_effort(payload: Mapping[str, Any]) -> str:
    raw_effort = payload.get("reasoning_effort")
    if raw_effort is None and isinstance(payload.get("reasoning"), Mapping):
        raw_effort = payload["reasoning"].get("effort")
    if isinstance(raw_effort, str):
        return raw_effort.strip().lower()
    return ""


def _schema_has_nested_properties(
    node: Any,
    *,
    property_depth: int = 0,
    max_depth: int = _MAX_SCHEMA_DEPTH,
) -> bool:
    if max_depth <= 0:
        return True
    if isinstance(node, Mapping):
        properties = node.get("properties")
        if isinstance(properties, Mapping) and len(properties) > 0:
            if property_depth >= 1:
                return True
            for prop_schema in properties.values():
                if _schema_has_nested_properties(
                    prop_schema,
                    property_depth=property_depth + 1,
                    max_depth=max_depth - 1,
                ):
                    return True
        for key in _SCHEMA_CONTAINER_KEYS:
            if key in node and _schema_has_nested_properties(
                node[key],
                property_depth=property_depth,
                max_depth=max_depth - 1,
            ):
                return True
        for key in _SCHEMA_DEFS_KEYS:
            defs_map = node.get(key)
            if isinstance(defs_map, Mapping):
                for def_schema in defs_map.values():
                    if _schema_has_nested_properties(
                        def_schema,
                        property_depth=property_depth + 1,
                        max_depth=max_depth - 1,
                    ):
                        return True
        return False
    if _is_sequence_value(node):
        return any(
            _schema_has_nested_properties(
                item,
                property_depth=property_depth,
                max_depth=max_depth - 1,
            )
            for item in node
        )
    return False


def _response_format_info(payload: Mapping[str, Any]) -> tuple[bool, bool]:
    response_format = payload.get("response_format")
    if not isinstance(response_format, Mapping):
        return (False, False)
    rf_type = response_format.get("type")
    is_json_schema = isinstance(rf_type, str) and rf_type.strip().lower() == "json_schema"
    if not is_json_schema:
        return (False, False)

    schema_root: Any = response_format.get("json_schema")
    if isinstance(schema_root, Mapping) and isinstance(schema_root.get("schema"), Mapping):
        schema_root = schema_root["schema"]
    elif schema_root is None and isinstance(response_format.get("schema"), Mapping):
        schema_root = response_format["schema"]

    return (True, _schema_has_nested_properties(schema_root))


def _contains_image_block(node: Any, *, depth: int = 0) -> bool:
    if depth > _MAX_MEDIA_SCAN_DEPTH:
        return False
    if isinstance(node, Mapping):
        if any(key in node for key in _IMAGE_BLOCK_KEYS):
            return True
        block_type = node.get("type")
        if isinstance(block_type, str) and block_type.strip().lower() in _IMAGE_BLOCK_TYPES:
            return True
        inline_data = node.get("inlineData") or node.get("inline_data")
        if isinstance(inline_data, Mapping):
            mime = inline_data.get("mimeType") or inline_data.get("mime_type")
            if isinstance(mime, str) and mime.strip().lower().startswith("image/"):
                return True
        return any(_contains_image_block(value, depth=depth + 1) for value in node.values())
    if _is_sequence_value(node):
        return any(_contains_image_block(item, depth=depth + 1) for item in node)
    return False


def classify_request_complexity(
    payload: Mapping[str, Any],
    *,
    estimated_tokens: int = 0,
) -> RequestComplexity:
    """Classify request complexity using pure deterministic heuristics (no LLM call).

    Returns:
    - "complex" when estimated_tokens >= 8000, tools count >= 4, reasoning_effort is in
      ("high", "xhigh", "medium"), response_format is json_schema with nested properties,
      or message count >= 12.
    - "simple" when estimated_tokens <= 400, tools count == 0, message count <= 2, and
      no json_schema response format, image blocks, or active reasoning_effort are present.
    - "standard" otherwise.
    """
    tokens = 0 if isinstance(estimated_tokens, bool) else estimated_tokens
    tools = payload.get("tools")
    tools_count = len(tools) if _is_sequence_value(tools) else 0
    messages = payload.get("messages")
    message_count = len(messages) if _is_sequence_value(messages) else 0

    reasoning_effort = _extract_reasoning_effort(payload)
    has_reasoning_effort = reasoning_effort not in {"", "none"}
    is_json_schema, has_nested_schema = _response_format_info(payload)

    if (
        tokens >= 8000
        or tools_count >= 4
        or reasoning_effort in _COMPLEX_REASONING_EFFORTS
        or has_nested_schema
        or message_count >= 12
    ):
        return "complex"

    has_image = _contains_image_block(messages)
    if (
        tokens <= 400
        and tools_count == 0
        and message_count <= 2
        and not is_json_schema
        and not has_image
        and not has_reasoning_effort
    ):
        return "simple"

    return "standard"


@dataclass(slots=True)
class _ProviderRetryRing:
    epochs: list[int]
    originals: list[int]
    retries: list[int]
    total_originals: int = 0
    total_retries: int = 0
    overflow_count: int = 0


class RetryBudget:
    """Thread-safe Google SRE sliding-window retry budget per upstream provider.

    # Rationale: Caps retries at ratio (default 10%) of original requests across a
    # sliding 10-second ring buffer with a small min_retry_concurrency floor (default 3)
    # so degraded upstreams cannot amplify traffic into retry storms.
    """

    def __init__(
        self,
        *,
        ratio: float = 0.10,
        window_seconds: float = 10.0,
        buckets: int = 10,
        min_retry_concurrency: int = 3,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if (
            isinstance(ratio, bool)
            or not isinstance(ratio, (int, float))
            or not math.isfinite(ratio)
            or ratio < 0.0
            or ratio > 1.0
        ):
            raise ValueError("ratio must be a finite number in [0.0, 1.0].")
        if (
            isinstance(window_seconds, bool)
            or not isinstance(window_seconds, (int, float))
            or not math.isfinite(window_seconds)
            or window_seconds <= 0.0
        ):
            raise ValueError("window_seconds must be a finite positive number.")
        if isinstance(buckets, bool) or not isinstance(buckets, int) or buckets < 1:
            raise ValueError("buckets must be an integer >= 1.")
        if (
            isinstance(min_retry_concurrency, bool)
            or not isinstance(min_retry_concurrency, int)
            or min_retry_concurrency < 0
        ):
            raise ValueError("min_retry_concurrency must be an integer >= 0.")

        self._ratio = float(ratio)
        self._window_seconds = float(window_seconds)
        self._buckets = buckets
        self._bucket_seconds = self._window_seconds / buckets
        self._min_retry_concurrency = min_retry_concurrency
        self._clock = clock
        self._lock = threading.Lock()
        self._rings: dict[str, _ProviderRetryRing] = {}
        self._total_overflow = 0

    def _get_ring_locked(self, provider: str, now: float) -> tuple[_ProviderRetryRing, int]:
        key = provider.strip()
        if not key:
            raise ValueError("provider must not be blank.")
        epoch = math.floor(now / self._bucket_seconds)
        ring = self._rings.get(key)
        if ring is None:
            ring = _ProviderRetryRing(
                epochs=[epoch - self._buckets - 1] * self._buckets,
                originals=[0] * self._buckets,
                retries=[0] * self._buckets,
            )
            self._rings[key] = ring
            return ring, epoch

        min_valid_epoch = epoch - self._buckets + 1
        for idx in range(self._buckets):
            if ring.epochs[idx] < min_valid_epoch:
                ring.total_originals -= ring.originals[idx]
                ring.total_retries -= ring.retries[idx]
                ring.originals[idx] = 0
                ring.retries[idx] = 0
                ring.epochs[idx] = epoch - self._buckets - 1
        return ring, epoch

    def record_original(self, provider: str) -> None:
        """Record one original (non-retry) request for provider."""
        with self._lock:
            ring, epoch = self._get_ring_locked(provider, self._clock())
            slot = epoch % self._buckets
            ring.epochs[slot] = epoch
            ring.originals[slot] += 1
            ring.total_originals += 1

    def record_retry(self, provider: str) -> None:
        """Record one retry attempt for provider."""
        with self._lock:
            ring, epoch = self._get_ring_locked(provider, self._clock())
            slot = epoch % self._buckets
            ring.epochs[slot] = epoch
            ring.retries[slot] += 1
            ring.total_retries += 1

    def allow_retry(self, provider: str) -> bool:
        """Return True if a retry is within provider's budget; otherwise record overflow."""
        with self._lock:
            ring, _ = self._get_ring_locked(provider, self._clock())
            budget_cap = max(
                self._min_retry_concurrency,
                math.floor(ring.total_originals * self._ratio + 1e-12),
            )
            if ring.total_retries < budget_cap:
                return True
            ring.overflow_count += 1
            self._total_overflow += 1
            return False

    @property
    def overflow_count(self) -> int:
        """Total number of rejected retry checks across all providers."""
        with self._lock:
            return self._total_overflow

    def get_overflow_count(self, provider: str) -> int:
        """Number of rejected retry checks recorded for a single provider."""
        key = provider.strip()
        with self._lock:
            ring = self._rings.get(key)
            return ring.overflow_count if ring is not None else 0


class PromptCacheKeySharder:
    """Per-tenant sliding-window prompt_cache_key sharder to mitigate ~15 RPM hot-spotting.

    # Rationale: OpenAI recommends keeping per-key request rates around <=15 RPM to avoid
    # prompt-cache routing contention and misses. Keys are always hashed with tenant_id so
    # distinct tenants never share a prompt_cache_key.
    """

    def __init__(
        self,
        *,
        max_rpm_per_key: int = 15,
        window_seconds: float = 60.0,
        max_tracked_keys: int = 4096,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if isinstance(max_rpm_per_key, bool) or not isinstance(max_rpm_per_key, int) or max_rpm_per_key < 1:
            raise ValueError("max_rpm_per_key must be an integer >= 1.")
        if (
            isinstance(window_seconds, bool)
            or not isinstance(window_seconds, (int, float))
            or not math.isfinite(window_seconds)
            or window_seconds <= 0.0
        ):
            raise ValueError("window_seconds must be a finite positive number.")
        if (
            isinstance(max_tracked_keys, bool)
            or not isinstance(max_tracked_keys, int)
            or max_tracked_keys < 1
        ):
            raise ValueError("max_tracked_keys must be an integer >= 1.")

        self._max_rpm_per_key = max_rpm_per_key
        self._window_seconds = float(window_seconds)
        self._max_tracked_keys = max_tracked_keys
        self._clock = clock
        self._lock = threading.Lock()
        self._shards: OrderedDict[tuple[str, str, str], dict[int, deque[float]]] = OrderedDict()

    def shard_key(
        self,
        *,
        tenant_id: str,
        prefix_hash: str,
        base_cache_key: str = "",
    ) -> str:
        """Return a tenant-isolated prompt_cache_key sharded when a key exceeds max_rpm_per_key."""
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise ValueError("tenant_id must be a non-empty string.")
        if not isinstance(prefix_hash, str) or not prefix_hash.strip():
            raise ValueError("prefix_hash must be a non-empty string.")
        if not isinstance(base_cache_key, str):
            raise ValueError("base_cache_key must be a string.")

        clean_tenant = tenant_id.strip()
        clean_prefix = prefix_hash.strip()
        clean_base = base_cache_key.strip()
        track_key = (clean_tenant, clean_prefix, clean_base)
        digest = _sha256_hex(f"pck:{clean_tenant}\x00{clean_prefix}\x00{clean_base}")[:24]

        with self._lock:
            now = self._clock()
            shard_map = self._shards.get(track_key)
            if shard_map is None:
                shard_map = {}
                self._shards[track_key] = shard_map
            else:
                self._shards.move_to_end(track_key)

            while len(self._shards) > self._max_tracked_keys:
                self._shards.popitem(last=False)

            chosen_shard = 0
            while True:
                dq = shard_map.get(chosen_shard)
                if dq is None:
                    dq = deque()
                    shard_map[chosen_shard] = dq
                while dq and (now - dq[0]) >= self._window_seconds:
                    dq.popleft()
                if len(dq) < self._max_rpm_per_key:
                    dq.append(now)
                    break
                chosen_shard += 1

            empty_shards = [
                shard_idx for shard_idx, timestamps in shard_map.items() if not timestamps
            ]
            for shard_idx in empty_shards:
                del shard_map[shard_idx]

        return f"mgw:{digest}:s{chosen_shard}"
